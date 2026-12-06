// SPDX-License-Identifier: AGPL-3.0-only
// Porté de bimmerkit bk-coding/guard.rs (commit 41dcddc, AGPL-3.0). Même
// doctrine ; seuls changent l'origine de `from_unix_ms` (crate::time) et le
// lecteur injecté des tests.
//! The gate every future write path must go through
//! (docs/SECURITY-ACCESS.md, règle 1 ; CLAUDE.md).
//!
//! A [`WriteGuard`] exists only if a backup bundle of the target ECU is
//! present, intact (`SHA256SUMS`), was verified by a re-read from the ECU,
//! and that verification is recent enough. There is deliberately no way to
//! build one otherwise: no override flag, no constructor without checks.
//! The write itself is then announced in the bundle's manifest as `pending`
//! before anything is sent.
//!
//! A write announced after the last verification (pending, done or failed)
//! closes the guard: the bundle may no longer describe the ECU until a new
//! re-read (`backup verify`) says it still does. Only a write finished as
//! abandoned (nothing sent) does not count.
//!
//! The future write paths of saabkit go through it: guard, announce, send,
//! then [`WriteGuard::finish_with`] with the ECU's answer and the re-read.

use crate::backup::{self, BackupError, Bundle, IntegrityProblem, WriteStatus};
use crate::time::from_unix_ms;
use std::fmt;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// Default maximum age of the last successful verification.
pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(30 * 60);

/// What the guard demands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardPolicy {
    /// The last successful verification must be younger than this.
    pub max_age: Duration,
}

impl Default for GuardPolicy {
    fn default() -> Self {
        GuardPolicy {
            max_age: DEFAULT_MAX_AGE,
        }
    }
}

impl GuardPolicy {
    /// `minutes` minutes; at least one.
    pub fn minutes(minutes: u64) -> Self {
        GuardPolicy {
            max_age: Duration::from_secs(minutes.max(1).saturating_mul(60)),
        }
    }
}

/// Why a write is refused.
#[derive(Debug)]
pub enum Refusal {
    /// No bundle of this ECU under the folder.
    NoBackup { ecu: u8 },
    /// The bundle cannot be read.
    Unreadable(BackupError),
    /// The bundle is of another ECU.
    WrongEcu { expected: u8, found: u8 },
    /// Files of the bundle missing or changed since it was written.
    Damaged(Vec<IntegrityProblem>),
    /// Never re-read from the ECU.
    NotVerified,
    /// The last re-read differed from the bundle (the ECU changed, or the
    /// read jobs do not return stable data).
    VerificationFailed,
    /// The last successful verification is too old.
    TooOld { age: Duration, max: Duration },
    /// The verification is dated in the future, or before the bundle it
    /// verifies was created: the clock cannot be trusted to judge the age.
    FromTheFuture,
    /// A write (`id`, pending, done or failed) was announced after the last
    /// verification: the bundle may no longer describe the ECU. A new
    /// re-read (`backup verify`) must say it still does.
    WrittenSinceVerification { id: u32 },
    /// The intended write could not be recorded in the manifest.
    Record(BackupError),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::NoBackup { ecu } => write!(f, "no backup of ecu {ecu:02X}"),
            Refusal::Unreadable(e) => write!(f, "unreadable backup: {e}"),
            Refusal::WrongEcu { expected, found } => {
                write!(f, "backup of ecu {found:02X}, not {expected:02X}")
            }
            Refusal::Damaged(p) => write!(f, "damaged backup: {p:?}"),
            Refusal::NotVerified => write!(f, "backup never re-read from the ecu"),
            Refusal::VerificationFailed => write!(f, "last re-read differed"),
            Refusal::TooOld { age, max } => write!(
                f,
                "backup verified {} min ago (at most {} min)",
                age.as_secs() / 60,
                max.as_secs() / 60
            ),
            Refusal::FromTheFuture => write!(f, "backup dated in the future"),
            Refusal::WrittenSinceVerification { id } => {
                write!(f, "write {id} announced since the last verification")
            }
            Refusal::Record(e) => write!(f, "write not recorded: {e}"),
        }
    }
}

impl std::error::Error for Refusal {}

/// Permission to write to one ECU, backed by a verified, recent bundle.
#[derive(Debug)]
pub struct WriteGuard {
    bundle: Bundle,
    policy: GuardPolicy,
}

impl WriteGuard {
    /// Guard from the newest bundle of `ecu` under `root`. The newest one
    /// only: an older verified bundle does not describe the current state
    /// if a newer one disagrees.
    ///
    /// A bundle that cannot be read might be that newest one: if one exists
    /// whose folder name is of this ECU (or does not follow the bundle
    /// naming, so its ECU is unknown), the guard refuses rather than fall
    /// back on an older bundle. A folder named as a bundle of this ECU but
    /// without manifest counts as unreadable too.
    pub fn for_ecu(
        root: &Path,
        ecu: u8,
        policy: GuardPolicy,
        now: SystemTime,
    ) -> Result<WriteGuard, Refusal> {
        let listed = backup::list(root).map_err(Refusal::Unreadable)?;
        let mut newest: Option<Bundle> = None;
        for l in listed {
            match l.bundle {
                Ok(b) if b.manifest.ecu == ecu => {
                    // Ties: the later name (list order) wins.
                    if newest
                        .as_ref()
                        .is_none_or(|n| b.manifest.created_unix_ms >= n.manifest.created_unix_ms)
                    {
                        newest = Some(b);
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    if name_ecu(&l.id).is_none_or(|x| x == ecu) {
                        return Err(Refusal::Unreadable(e));
                    }
                }
            }
        }
        if let Some(e) = manifestless_bundle_of(root, ecu) {
            return Err(Refusal::Unreadable(e));
        }
        let newest = newest.ok_or(Refusal::NoBackup { ecu })?;
        Self::check(newest, ecu, policy, now)
    }

    /// Guard from the bundle in `dir`.
    pub fn for_bundle(
        dir: &Path,
        ecu: u8,
        policy: GuardPolicy,
        now: SystemTime,
    ) -> Result<WriteGuard, Refusal> {
        let b = Bundle::open(dir).map_err(Refusal::Unreadable)?;
        Self::check(b, ecu, policy, now)
    }

    fn check(
        bundle: Bundle,
        ecu: u8,
        policy: GuardPolicy,
        now: SystemTime,
    ) -> Result<WriteGuard, Refusal> {
        let m = &bundle.manifest;
        if m.ecu != ecu {
            return Err(Refusal::WrongEcu {
                expected: ecu,
                found: m.ecu,
            });
        }
        let integrity = bundle.check_integrity();
        if !integrity.is_ok() {
            return Err(Refusal::Damaged(integrity.problems));
        }
        let v = m.last_verification().ok_or(Refusal::NotVerified)?;
        if !v.verified {
            return Err(Refusal::VerificationFailed);
        }
        if v.at_unix_ms < m.created_unix_ms {
            // Verified before it existed: one of the two clocks was wrong.
            return Err(Refusal::FromTheFuture);
        }
        let age = now
            .duration_since(from_unix_ms(v.at_unix_ms))
            .map_err(|_| Refusal::FromTheFuture)?;
        if age > policy.max_age {
            return Err(Refusal::TooOld {
                age,
                max: policy.max_age,
            });
        }
        if let Some(w) = m.writes_since_verification().first() {
            return Err(Refusal::WrittenSinceVerification { id: w.id });
        }
        Ok(WriteGuard { bundle, policy })
    }

    /// The bundle that allows the write (source of the values for a
    /// restore).
    pub fn bundle(&self) -> &Bundle {
        &self.bundle
    }

    /// Records the intended write in the bundle's manifest as `pending`
    /// (manifest and `SHA256SUMS` rewritten), before anything is sent.
    /// Returns the id to pass to [`WriteGuard::finish`].
    ///
    /// Every check of the guard is made again first, on the bundle as it
    /// is on disk now: time may have passed since the guard was obtained,
    /// and a write announced since the last verification (by this guard
    /// or another) closes the guard until a new verification. One guard
    /// therefore allows one write per verification, unless the write is
    /// finished as abandoned (nothing sent).
    pub fn announce(&mut self, intent: &str, now: SystemTime) -> Result<u32, Refusal> {
        let ecu = self.bundle.manifest.ecu;
        let fresh = Bundle::open(&self.bundle.dir).map_err(Refusal::Unreadable)?;
        let checked = Self::check(fresh, ecu, self.policy, now)?;
        self.bundle = checked.bundle;
        self.bundle.add_write(intent, now).map_err(Refusal::Record)
    }

    /// Records the outcome of write `id`, in the bundle as it is on disk
    /// now (a verification recorded meanwhile is kept). `Abandoned` means
    /// nothing was sent; it alone reopens the guard without a new
    /// verification.
    pub fn finish(&mut self, id: u32, status: WriteStatus) -> Result<bool, BackupError> {
        let mut fresh = Bundle::open(&self.bundle.dir)?;
        let found = fresh.set_write_status(id, status)?;
        self.bundle = fresh;
        Ok(found)
    }

    /// [`WriteGuard::finish`], recording also how the write ended (the
    /// ECU's answer, the re-read) in the write's `outcome`.
    pub fn finish_with(
        &mut self,
        id: u32,
        status: WriteStatus,
        outcome: &str,
    ) -> Result<bool, BackupError> {
        let mut fresh = Bundle::open(&self.bundle.dir)?;
        let found = fresh.set_write_outcome(id, status, Some(outcome))?;
        self.bundle = fresh;
        Ok(found)
    }
}

/// ECU of a bundle folder name `YYYY-MM-DD_HHMMSS_<ecu>_<label>`
/// ([`backup::bundle_name`], with an optional `-n` suffix on the label);
/// `None` if the name does not follow it.
fn name_ecu(name: &str) -> Option<u8> {
    let mut parts = name.splitn(4, '_');
    let date = parts.next()?;
    let time = parts.next()?;
    let ecu = parts.next()?;
    parts.next()?;
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let date_ok = date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        });
    if !date_ok || !digits(time, 6) || ecu.len() != 2 {
        return None;
    }
    u8::from_str_radix(ecu, 16).ok()
}

/// A folder of `root` named as a bundle of `ecu` but without manifest
/// (manifest deleted, or a copy interrupted): reported as unreadable.
fn manifestless_bundle_of(root: &Path, ecu: u8) -> Option<BackupError> {
    let rd = std::fs::read_dir(root).ok()?;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') || !e.path().is_dir() || name_ecu(&name) != Some(ecu) {
            continue;
        }
        let manifest = e.path().join(backup::MANIFEST_FILE);
        if !manifest.exists() {
            return Some(BackupError::Io {
                path: manifest,
                e: std::io::Error::from(std::io::ErrorKind::NotFound),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::tests::{at, jobs, new_bundle, tmp, FakeReader};
    use crate::backup::WriteRecord;
    use std::fs;

    const T0: u64 = 1_791_037_501;

    fn refusal(r: Result<WriteGuard, Refusal>) -> Refusal {
        r.expect_err("the guard must refuse")
    }

    #[test]
    fn refuses_without_a_backup() {
        let root = tmp("guard-none");
        let p = GuardPolicy::default();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0))),
            Refusal::NoBackup { ecu: 0x12 }
        ));
        // A bundle of another ECU does not count.
        let mut reader = FakeReader::with(&[("R", b"1")]);
        let mut nb = new_bundle(jobs(&["R"]));
        nb.ecu = 0x40;
        let b = Bundle::create(&root, &mut reader, nb, at(T0)).unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0))),
            Refusal::NoBackup { .. }
        ));
        assert!(matches!(
            refusal(WriteGuard::for_bundle(&b.dir, 0x12, p, at(T0))),
            Refusal::WrongEcu {
                expected: 0x12,
                found: 0x40
            }
        ));
        assert!(matches!(
            refusal(WriteGuard::for_bundle(&root.join("nope"), 0x12, p, at(T0))),
            Refusal::Unreadable(_)
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_unverified_failed_old_future_damaged() {
        let root = tmp("guard-paths");
        let p = GuardPolicy::minutes(10);
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        let mut b = Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0)).unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 1))),
            Refusal::NotVerified
        ));

        // A re-read that differs: verification fails.
        reader.set("R", b"abd");
        b.verify(&mut reader, at(T0 + 2)).unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 3))),
            Refusal::VerificationFailed
        ));

        reader.set("R", b"abc");
        b.verify(&mut reader, at(T0 + 60)).unwrap();
        // Fresh: allowed. 10 min later: refused. Before: clock problem.
        WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 60 + 599)).unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 60 + 601))),
            Refusal::TooOld { .. }
        ));
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0))),
            Refusal::FromTheFuture
        ));

        // A changed byte on disk: refused even though verified.
        fs::write(b.dir.join("1_r.bin"), b"\x62\x00\x00abd").unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 61))),
            Refusal::Damaged(_)
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn newest_bundle_decides() {
        let root = tmp("guard-newest");
        let p = GuardPolicy::default();
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        let mut old = Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0)).unwrap();
        old.verify(&mut reader, at(T0 + 1)).unwrap();
        // A newer, unverified bundle of the same ECU: refused.
        let _new =
            Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0 + 5)).unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 6))),
            Refusal::NotVerified
        ));
        // The old one, named explicitly, still passes.
        WriteGuard::for_bundle(&old.dir, 0x12, p, at(T0 + 6)).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn announces_the_write_as_pending() {
        let root = tmp("guard-pending");
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        let mut b = Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0)).unwrap();
        b.verify(&mut reader, at(T0 + 1)).unwrap();
        let mut g = WriteGuard::for_ecu(&root, 0x12, GuardPolicy::default(), at(T0 + 2)).unwrap();
        let id = g.announce("synthetic write", at(T0 + 3)).unwrap();
        assert_eq!(id, 1);
        let m = Bundle::open(&b.dir).unwrap();
        assert_eq!(m.manifest.writes.len(), 1);
        assert_eq!(m.manifest.writes[0].status, WriteStatus::Pending);
        // Manifest rewritten, checksums still right.
        assert!(m.check_integrity().is_ok());
        assert!(fs::read_to_string(b.dir.join("manifest.json"))
            .unwrap()
            .contains("\"pending\""));
        assert!(g.finish(id, WriteStatus::Abandoned).unwrap());
        assert!(!g.finish(9, WriteStatus::Done).unwrap());
        assert_eq!(g.announce("second", at(T0 + 4)).unwrap(), 2);
        // The outcome is kept with the status, checksums still right.
        assert!(g
            .finish_with(2, WriteStatus::Failed, "negative 7F 3B 22")
            .unwrap());
        let m = Bundle::open(&b.dir).unwrap();
        assert!(m.check_integrity().is_ok());
        let w = &m.manifest.writes[1];
        assert_eq!(w.status, WriteStatus::Failed);
        assert_eq!(w.outcome.as_deref(), Some("negative 7F 3B 22"));
        assert_eq!(m.manifest.writes[0].outcome, None);
        // A status alone keeps the recorded outcome.
        assert!(g.finish(2, WriteStatus::Failed).unwrap());
        let m = Bundle::open(&b.dir).unwrap();
        assert_eq!(
            m.manifest.writes[1].outcome.as_deref(),
            Some("negative 7F 3B 22")
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_unreadable_newer_bundle_is_not_skipped() {
        let root = tmp("guard-unreadable");
        let p = GuardPolicy::default();
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        let mut old = Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0)).unwrap();
        old.verify(&mut reader, at(T0 + 1)).unwrap();
        WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 2)).unwrap();
        // A newer bundle of the same ECU whose manifest got corrupted: the
        // old verified one must not be used in its place.
        let new =
            Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0 + 10)).unwrap();
        fs::write(new.dir.join("manifest.json"), b"{ not json").unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 11))),
            Refusal::Unreadable(_)
        ));
        // Manifest deleted: same refusal.
        fs::remove_file(new.dir.join("manifest.json")).unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 11))),
            Refusal::Unreadable(_)
        ));
        // Unreadable bundle of another ECU (by its name): not in the way.
        fs::remove_dir_all(&new.dir).unwrap();
        let other = root.join("2026-10-03_142501_40_x");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("manifest.json"), b"garbage").unwrap();
        WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 11)).unwrap();
        // A folder that does not follow the naming, with a bad manifest:
        // its ECU is unknown, refused.
        let odd = root.join("renamed by hand");
        fs::create_dir_all(&odd).unwrap();
        fs::write(odd.join("manifest.json"), b"garbage").unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 11))),
            Refusal::Unreadable(_)
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn suspicious_times_are_refused_without_panic() {
        let root = tmp("guard-times");
        let p = GuardPolicy::default();
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        // Verified "before" the bundle was created: clock went backwards.
        let mut b =
            Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0 + 100)).unwrap();
        b.verify(&mut reader, at(T0 + 50)).unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_bundle(&b.dir, 0x12, p, at(T0 + 60))),
            Refusal::FromTheFuture
        ));
        // A verification time beyond what the platform clock represents
        // (`SystemTime + Duration` would panic on Windows).
        b.verify(&mut reader, from_unix_ms(u64::MAX)).unwrap();
        assert!(matches!(
            refusal(WriteGuard::for_bundle(&b.dir, 0x12, p, at(T0 + 200))),
            Refusal::FromTheFuture
        ));
        assert!(from_unix_ms(u64::MAX) > at(T0));
        assert_eq!(
            GuardPolicy::minutes(u64::MAX).max_age,
            Duration::from_secs(u64::MAX)
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_write_since_the_last_verification_closes_the_guard() {
        let root = tmp("guard-written");
        let p = GuardPolicy::default();
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        let mut b = Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0)).unwrap();
        b.verify(&mut reader, at(T0 + 1)).unwrap();
        let mut g = WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 2)).unwrap();
        let id = g.announce("synthetic write", at(T0 + 3)).unwrap();
        // Pending, done or failed: closed, for a new guard as for this one.
        for status in [WriteStatus::Pending, WriteStatus::Done, WriteStatus::Failed] {
            assert!(g.finish(id, status).unwrap());
            assert!(matches!(
                refusal(WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 4))),
                Refusal::WrittenSinceVerification { id: 1 }
            ));
            assert!(matches!(
                g.announce("second write", at(T0 + 4)),
                Err(Refusal::WrittenSinceVerification { id: 1 })
            ));
        }
        // A new re-read that still matches the bundle reopens it.
        b = Bundle::open(&b.dir).unwrap();
        b.verify(&mut reader, at(T0 + 5)).unwrap();
        let mut g = WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 6)).unwrap();
        assert_eq!(g.announce("after re-read", at(T0 + 7)).unwrap(), 2);
        // Abandoned (nothing sent): does not count.
        assert!(g.finish(2, WriteStatus::Abandoned).unwrap());
        assert_eq!(g.announce("third", at(T0 + 8)).unwrap(), 3);
        // The verification kept by `finish`, made meanwhile elsewhere.
        let mut other = Bundle::open(&b.dir).unwrap();
        other.verify(&mut reader, at(T0 + 9)).unwrap();
        g.finish(3, WriteStatus::Done).unwrap();
        let m = Bundle::open(&b.dir).unwrap().manifest;
        assert_eq!(m.verifications.len(), 3);
        assert!(m.writes_since_verification().is_empty());
        WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 10)).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn announce_checks_again() {
        let root = tmp("guard-recheck");
        let p = GuardPolicy::minutes(10);
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        let mut b = Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0)).unwrap();
        b.verify(&mut reader, at(T0 + 1)).unwrap();
        let mut g = WriteGuard::for_ecu(&root, 0x12, p, at(T0 + 2)).unwrap();
        // Too late now: refused, nothing recorded.
        assert!(matches!(
            g.announce("late", at(T0 + 1 + 601)),
            Err(Refusal::TooOld { .. })
        ));
        // Damaged meanwhile: refused, nothing recorded.
        fs::write(b.dir.join("1_r.json"), b"{}").unwrap();
        assert!(matches!(
            g.announce("damaged", at(T0 + 3)),
            Err(Refusal::Damaged(_))
        ));
        assert!(Bundle::open(&b.dir).unwrap().manifest.writes.is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn writes_of_an_older_manifest_are_placed_by_time() {
        let root = tmp("guard-old-writes");
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        let mut b = Bundle::create(&root, &mut reader, new_bundle(jobs(&["R"])), at(T0)).unwrap();
        b.verify(&mut reader, at(T0 + 10)).unwrap();
        let record = |at_s: u64, status| WriteRecord {
            id: 1,
            at: String::new(),
            at_unix_ms: at_s * 1000,
            intent: String::new(),
            status,
            after_verifications: None,
            outcome: None,
        };
        let mut m = b.manifest.clone();
        m.writes = vec![record(T0 + 5, WriteStatus::Done)];
        assert!(m.writes_since_verification().is_empty());
        m.writes = vec![record(T0 + 10, WriteStatus::Pending)];
        assert_eq!(m.writes_since_verification().len(), 1, "a tie counts");
        m.writes = vec![record(T0 + 11, WriteStatus::Abandoned)];
        assert!(m.writes_since_verification().is_empty());
        m.verifications.clear();
        m.writes = vec![record(T0, WriteStatus::Failed)];
        assert_eq!(m.writes_since_verification().len(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn bundle_names_give_their_ecu() {
        assert_eq!(name_ecu("2026-10-03_142501_12_backup"), Some(0x12));
        assert_eq!(name_ecu("2026-10-03_142501_A0_my_label-2"), Some(0xA0));
        assert_eq!(name_ecu("2026-10-03_142501_12"), None);
        assert_eq!(name_ecu("notes"), None);
        assert_eq!(name_ecu("2026-10-03_1425_12_x"), None);
        assert_eq!(name_ecu("2026/10/03_142501_12_x"), None);
        assert_eq!(name_ecu("2026-10-03_142501_ZZ_x"), None);
    }
}
