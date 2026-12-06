// SPDX-License-Identifier: AGPL-3.0-only
// Porté de bimmerkit bk-coding/backup.rs (commit 41dcddc, AGPL-3.0), en
// retirant ce qui est propre à BMW/EDIABAS (JobOutput/ResultKind/Value,
// results_json, binary_args, @READ, LineInfo/SourceInfo) et en abstrayant
// la lecture du calculateur derrière le trait injecté `EcuReader`.
//! Backup bundles: the state of an ECU, read through an injected
//! [`EcuReader`], written to a local folder, read back from disk, then read
//! again from the ECU and compared byte for byte (docs/SECURITY-ACCESS.md).
//!
//! ```text
//! backups/<YYYY-MM-DD_HHMMSS>_<ecu-hex>_<label>/
//!     manifest.json      what, when, how (schema `MANIFEST_VERSION`)
//!     1_<kind>.bin       raw bytes received for job 1 (final responses)
//!     1_<kind>.json      typed results of the job, as the reader returned
//!                        them on the user's machine
//!     ...
//!     SHA256SUMS         `sha256sum -c` format, every other file
//! ```
//!
//! A bundle holds names and values read from the user's own car: it stays
//! on the user's machine and is never shared nor committed (CLAUDE.md). The
//! raw bytes are kept exactly as received (a VIN included): a backup whose
//! bytes were altered could not be restored. Only the `vin` field of the
//! manifest, meant for display, is masked by default.
//!
//! Nothing here talks to a cable: the caller supplies an [`EcuReader`], so
//! that sk-coding depends neither on `sk-transport` nor on `sk-gmlan`.
//! Nothing here produces user-facing text either.

use crate::sha256;
use crate::time::{rfc3339, unix_ms};
use crate::vin::{mask_vin, vin_runs, VIN_LEN};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Version of `manifest.json` written by this build.
pub const MANIFEST_VERSION: u32 = 1;
/// Name of the manifest in a bundle.
pub const MANIFEST_FILE: &str = "manifest.json";
/// Name of the checksum file in a bundle.
pub const SUMS_FILE: &str = "SHA256SUMS";
/// Default folder of the bundles, relative to the working directory.
pub const DEFAULT_DIR: &str = "backups";
/// Prefix of a bundle being written (renamed once complete and re-read).
const PARTIAL_PREFIX: &str = ".partial-";

// ---------------------------------------------------------------------------
// Reading the ECU (injected)
// ---------------------------------------------------------------------------

/// One read to perform against an ECU. The name is used in the bundle's
/// file names and matched when the ECU is read again for verification; the
/// argument string is recorded with the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadJob {
    pub name: String,
    pub args: String,
}

impl ReadJob {
    /// A read job named `name`, with argument string `args`.
    pub fn new(name: impl Into<String>, args: impl Into<String>) -> ReadJob {
        ReadJob {
            name: name.into(),
            args: args.into(),
        }
    }
}

/// A read that could not be performed at all (transport or protocol
/// failure, unknown job). Distinct from a [`CaptureProblem`]: a refusal or
/// a silence from the ECU is reported inside the returned [`Capture`] and
/// rejected by [`capture_bytes`], so it is never recorded as state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadError {
    pub job: String,
    pub message: String,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "read {}: {}", self.job, self.message)
    }
}

impl std::error::Error for ReadError {}

/// Reads the state of an ECU. Injected so that sk-coding depends neither on
/// `sk-transport` nor on `sk-gmlan`: the real GMLAN/KWP reader is branched
/// in later, the tests use a fake one.
pub trait EcuReader {
    /// Runs `job` against ECU `ecu` and returns its exchanges and typed
    /// results, or a [`ReadError`] if the read could not be performed.
    ///
    /// A refusal, a silence or an answer from another ECU is **not** a
    /// `ReadError`: it belongs in the returned [`Capture`] and is rejected
    /// later by [`capture_bytes`], so that it is never recorded as state.
    fn read(&mut self, ecu: u8, job: &ReadJob) -> Result<Capture, ReadError>;
}

// ---------------------------------------------------------------------------
// What a read returned
// ---------------------------------------------------------------------------

/// One request sent by a job and the final response it got (intermediate
/// "please wait" answers left out).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawExchange {
    /// Address of the ECU that answered.
    pub ecu: u8,
    pub request: Vec<u8>,
    /// Final response, `None` if nothing came back.
    pub response: Option<Vec<u8>>,
}

/// One read job, run once: its exchanges with the ECU and its typed
/// results. Produced by an [`EcuReader`]; sk-coding treats `results` as
/// opaque JSON (the reader knows the protocol).
#[derive(Debug, Clone, PartialEq)]
pub struct Capture {
    /// Job name as run.
    pub job: String,
    /// Argument string given to the job.
    pub args: String,
    /// Exchanges of the job itself (link-level wake-up and tester present
    /// left out by the reader).
    pub exchanges: Vec<RawExchange>,
    /// Typed results, as JSON.
    pub results: serde_json::Value,
}

/// Why a capture cannot serve as a backup entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "problem", rename_all = "snake_case")]
pub enum CaptureProblem {
    /// The job sent nothing to the ECU: there is nothing to back up.
    NoExchange,
    /// Exchange `exchange` (1-based) was answered by another ECU than the
    /// bundle's.
    OtherEcu { exchange: usize, got: u8 },
    /// Exchange `exchange` got no response.
    NoResponse { exchange: usize },
    /// Exchange `exchange` was refused (`7F sid nrc`).
    Negative { exchange: usize, nrc: u8 },
    /// Exchange `exchange` got a response that is not the positive answer
    /// to its request (`sid + 0x40`).
    Unexpected { exchange: usize },
}

/// The bytes of a capture for a backup of `ecu`: the final responses of
/// its exchanges, concatenated. Every exchange must have gone to `ecu` and
/// been answered positively: a refusal or a silence is not a state.
pub fn capture_bytes(ecu: u8, c: &Capture) -> Result<Vec<u8>, CaptureProblem> {
    if c.exchanges.is_empty() {
        return Err(CaptureProblem::NoExchange);
    }
    let mut out = Vec::new();
    for (i, x) in c.exchanges.iter().enumerate() {
        let exchange = i + 1;
        if x.ecu != ecu {
            return Err(CaptureProblem::OtherEcu {
                exchange,
                got: x.ecu,
            });
        }
        let r = x
            .response
            .as_deref()
            .ok_or(CaptureProblem::NoResponse { exchange })?;
        match (r, x.request.first()) {
            // A response that starts with 7F is a GMLAN negative response
            // (`7F <sid> <nrc>`), never state. A truncated one (`7F` or
            // `7F <sid>`, no NRC byte) is malformed but still rejected here,
            // before the positive arm: otherwise a request whose SID is 3F
            // (3F + 0x40 = 7F) would make `[0x7F, sid]` look like a valid
            // positive answer and be recorded as state.
            // TODO(verify-on-car): exact shape of GMLAN negative responses.
            ([0x7F, _, nrc, ..], _) => {
                return Err(CaptureProblem::Negative {
                    exchange,
                    nrc: *nrc,
                })
            }
            ([0x7F, ..], _) => return Err(CaptureProblem::Unexpected { exchange }),
            ([sid, ..], Some(req)) if *sid == req.wrapping_add(0x40) => {}
            _ => return Err(CaptureProblem::Unexpected { exchange }),
        }
        out.extend_from_slice(r);
    }
    Ok(out)
}

fn hex_upper(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/// One request of an entry, for reading the `.bin` file back: the response
/// bytes of exchange k follow those of exchange k-1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeInfo {
    /// Request bytes, hex.
    pub request: String,
    /// Length of the final response in the `.bin` file.
    pub response_len: usize,
}

/// One read job in the bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// 1-based position, also the prefix of the file names.
    pub n: u32,
    /// File-name form of the job name (`<n>_<kind>.bin`).
    pub kind: String,
    /// Job name as given.
    pub job: String,
    /// Argument string.
    pub args: String,
    pub bin: String,
    pub json: String,
    /// Length of the `.bin` file.
    pub len: usize,
    /// SHA-256 of the `.bin` file.
    pub sha256: String,
    pub exchanges: Vec<ExchangeInfo>,
}

/// Byte comparison of one entry during verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryCheck {
    pub n: u32,
    pub same: bool,
    /// Length now (`None`: the read failed, see `problem`/`read_error`).
    pub len_now: Option<usize>,
    /// Differing byte ranges `[start, end)` over the common length.
    pub ranges: Vec<(usize, usize)>,
    /// The re-read reached the ECU but could not serve as state.
    pub problem: Option<CaptureProblem>,
    /// The re-read could not be performed at all (reader failure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_error: Option<String>,
}

/// A re-read of every entry from the ECU, compared with the bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub at: String,
    pub at_unix_ms: u64,
    /// Every entry re-read and byte-identical.
    pub verified: bool,
    pub entries: Vec<EntryCheck>,
}

/// State of a write recorded by [`crate::guard::WriteGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteStatus {
    /// Announced, not (yet) known to be done.
    Pending,
    /// Written and re-read as intended.
    Done,
    /// Write attempted, re-read differs or the ECU refused.
    Failed,
    /// Given up before anything was sent.
    Abandoned,
}

/// A write announced against this bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteRecord {
    pub id: u32,
    pub at: String,
    pub at_unix_ms: u64,
    /// What the write path intends to do (job, values), in its own words.
    pub intent: String,
    pub status: WriteStatus,
    /// Number of verifications recorded when the write was announced: the
    /// write came after those, and before any later one. `None` in a
    /// manifest written before this field existed (the time then decides).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_verifications: Option<u32>,
    /// How the write ended, in the write path's own words (the ECU's
    /// answer, the re-read). `None` while pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

/// `manifest.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    /// Creation (first read), RFC 3339 UTC.
    pub created: String,
    pub created_unix_ms: u64,
    /// saabkit version that wrote the bundle.
    pub tool_version: String,
    /// ECU address, hex (`12`).
    #[serde(with = "hex_u8")]
    pub ecu: u8,
    pub label: String,
    /// Free-form note on how the ECU was reached (bus, cable), filled by
    /// the binary; absent in older manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
    /// First VIN-like run found in the bytes, for display.
    pub vin: Option<String>,
    /// `vin` is masked (`SK000...`); the `.bin` files never are.
    pub vin_masked: bool,
    pub entries: Vec<Entry>,
    /// Every re-read from the ECU, oldest first.
    pub verifications: Vec<Verification>,
    /// Writes announced against this bundle.
    pub writes: Vec<WriteRecord>,
}

impl Manifest {
    /// The last verification, if any.
    pub fn last_verification(&self) -> Option<&Verification> {
        self.verifications.last()
    }

    /// The last verification succeeded.
    pub fn is_verified(&self) -> bool {
        self.last_verification().is_some_and(|v| v.verified)
    }

    /// Writes that may have changed the ECU since the last verification:
    /// announced after it (all of them if there is none) and not
    /// abandoned. Pending, done or failed, each means the bundle may no
    /// longer describe the ECU until a new re-read says it still does.
    pub fn writes_since_verification(&self) -> Vec<&WriteRecord> {
        let n = self.verifications.len();
        let last = self.last_verification();
        self.writes
            .iter()
            .filter(|w| w.status != WriteStatus::Abandoned)
            .filter(|w| match (w.after_verifications, last) {
                (_, None) => true,
                (Some(k), Some(_)) => k as usize >= n,
                // Older manifest: by time, a tie counting as "after".
                (None, Some(v)) => w.at_unix_ms >= v.at_unix_ms,
            })
            .collect()
    }
}

mod hex_u8 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u8, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{v:02X}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
        let s = String::deserialize(d)?;
        u8::from_str_radix(s.trim_start_matches("0x"), 16).map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors of this module. Display is short technical English for library
/// use; the binaries word each variant from their own catalogue.
#[derive(Debug)]
pub enum BackupError {
    Io {
        path: PathBuf,
        e: std::io::Error,
    },
    /// `manifest.json` unreadable or not a saabkit manifest.
    Manifest {
        path: PathBuf,
        e: String,
    },
    /// Manifest written by a newer saabkit.
    UnsupportedVersion {
        found: u32,
    },
    /// No job given.
    NoEntries,
    /// The reader could not perform read `n` (1-based).
    Read {
        n: usize,
        job: String,
        error: ReadError,
    },
    /// Read `n` (1-based) reached the ECU but cannot be backed up.
    Capture {
        n: usize,
        job: String,
        problem: CaptureProblem,
    },
    /// A file read back from disk differs from what was written.
    ReadBack {
        file: String,
    },
    /// No bundle with this name.
    NotFound {
        id: String,
    },
    /// Several bundles start with this name.
    Ambiguous {
        id: String,
        candidates: Vec<String>,
    },
    /// The bundle on disk no longer matches its checksums: nothing was
    /// rewritten, so that the trace of the damage stays (`SHA256SUMS` is
    /// never recomputed over damaged files).
    Damaged(Vec<IntegrityProblem>),
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackupError::Io { path, e } => write!(f, "{}: {e}", path.display()),
            BackupError::Manifest { path, e } => {
                write!(f, "unreadable manifest {}: {e}", path.display())
            }
            BackupError::UnsupportedVersion { found } => {
                write!(f, "unsupported manifest version {found}")
            }
            BackupError::NoEntries => write!(f, "no read job"),
            BackupError::Read { n, job, error } => {
                write!(f, "read {n} ({job}) failed: {error}")
            }
            BackupError::Capture { n, job, problem } => {
                write!(f, "entry {n} ({job}): {problem:?}")
            }
            BackupError::ReadBack { file } => write!(f, "read-back differed: {file}"),
            BackupError::NotFound { id } => write!(f, "backup not found: {id}"),
            BackupError::Ambiguous { id, candidates } => {
                write!(f, "{id} ambiguous: {}", candidates.join(", "))
            }
            BackupError::Damaged(p) => write!(f, "damaged backup: {p:?}"),
        }
    }
}

impl std::error::Error for BackupError {}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> BackupError + '_ {
    move |e| BackupError::Io {
        path: path.to_path_buf(),
        e,
    }
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/// Keeps ASCII letters, digits, `-` and `_`; anything else becomes `-`;
/// at most `max` characters; `fallback` when nothing is left.
fn file_safe(s: &str, max: usize, fallback: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(max)
        .collect();
    out = out.trim_matches('-').to_string();
    if out.is_empty() {
        fallback.to_string()
    } else {
        out
    }
}

/// Label as it appears in a bundle name (`backup` when empty).
pub fn safe_label(label: &str) -> String {
    file_safe(label, 40, "backup")
}

/// Bundle folder name: `YYYY-MM-DD_HHMMSS_<ecu>_<label>` (UTC).
pub fn bundle_name(at: SystemTime, ecu: u8, label: &str) -> String {
    // rfc3339 shape: `<date>T<hh>:<mm>:<ss>.<mmm>Z`. Split on the field
    // delimiters rather than fixed byte indices: a corrupt `created` past
    // year 9999 gives a date longer than ten characters, which fixed
    // slicing would cut mid-field.
    let t = rfc3339(at); // 2026-10-03T14:25:01.123Z
    let (date, rest) = t.split_once('T').unwrap_or((t.as_str(), ""));
    let hms = rest.split_once('.').map_or(rest, |(h, _)| h);
    let time: String = hms.chars().filter(|c| *c != ':').collect();
    format!("{date}_{time}_{ecu:02X}_{}", safe_label(label))
}

fn entry_kind(job: &str) -> String {
    file_safe(&job.to_ascii_lowercase(), 40, "read")
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

/// Everything needed to write a bundle, except the clock and the reader.
#[derive(Debug, Clone)]
pub struct NewBundle {
    pub ecu: u8,
    pub label: String,
    pub tool_version: String,
    /// Free-form note on how the ECU was reached.
    pub connection: Option<String>,
    /// Mask the `vin` field of the manifest.
    pub mask_vin: bool,
    /// Read jobs to run, in order.
    pub jobs: Vec<ReadJob>,
}

/// Flushes a directory entry change (a rename) to the disk, best effort:
/// on Unix the directory itself must be synced for a rename to survive a
/// power cut. Windows cannot open a directory with `std::fs::File`; there
/// NTFS journals the rename and this is a no-op. Errors are ignored (some
/// file systems refuse to sync a directory): the files themselves were
/// already synced.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(f) = fs::File::open(dir) {
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Writes `data` to `path` through a temporary file, synced, then renamed
/// (and the rename synced, see [`sync_dir`]).
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), BackupError> {
    let tmp = path.with_extension("tmp-write");
    {
        let mut f = fs::File::create(&tmp).map_err(io_err(&tmp))?;
        f.write_all(data).map_err(io_err(&tmp))?;
        f.sync_all().map_err(io_err(&tmp))?;
    }
    fs::rename(&tmp, path).map_err(io_err(path))?;
    if let Some(parent) = path.parent() {
        sync_dir(parent);
    }
    Ok(())
}

fn sums_text(dir: &Path, files: &[String]) -> Result<String, BackupError> {
    let mut s = String::new();
    for name in files {
        let p = dir.join(name);
        let data = fs::read(&p).map_err(io_err(&p))?;
        s.push_str(&format!("{}  {name}\n", sha256::hex_digest(&data)));
    }
    Ok(s)
}

/// A bundle on disk.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub dir: PathBuf,
    pub manifest: Manifest,
}

impl Bundle {
    /// Name of the bundle (its folder name).
    pub fn id(&self) -> String {
        self.dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
    }

    /// Reads every job of `nb` through `reader`, then writes a new bundle
    /// under `root` (created if needed): entries, manifest and `SHA256SUMS`
    /// in a temporary folder, every file read back from disk and compared
    /// with what was meant to be written, then the folder renamed to its
    /// final name. Nothing is left under the final name if any step fails.
    ///
    /// A read the reader cannot perform ([`BackupError::Read`]), or one the
    /// ECU refuses, leaves silent or answers from another address
    /// ([`BackupError::Capture`]), stops the whole backup: a bundle only
    /// ever holds confirmed state.
    pub fn create(
        root: &Path,
        reader: &mut dyn EcuReader,
        nb: NewBundle,
        at: SystemTime,
    ) -> Result<Bundle, BackupError> {
        if nb.jobs.is_empty() {
            return Err(BackupError::NoEntries);
        }
        let mut captures = Vec::new();
        let mut datas = Vec::new();
        for (i, job) in nb.jobs.iter().enumerate() {
            let n = i + 1;
            let c = reader
                .read(nb.ecu, job)
                .map_err(|error| BackupError::Read {
                    n,
                    job: job.name.clone(),
                    error,
                })?;
            let bytes = capture_bytes(nb.ecu, &c).map_err(|problem| BackupError::Capture {
                n,
                job: job.name.clone(),
                problem,
            })?;
            captures.push(c);
            datas.push(bytes);
        }
        let vin = datas.iter().find_map(|d| {
            vin_runs(d).first().map(|r| {
                let run = &d[r.start..r.start + VIN_LEN];
                let shown = if nb.mask_vin {
                    mask_vin(run).0
                } else {
                    run.to_vec()
                };
                String::from_utf8_lossy(&shown).to_string()
            })
        });

        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut entries = Vec::new();
        for (i, ((job, c), data)) in nb.jobs.iter().zip(&captures).zip(&datas).enumerate() {
            let n = (i + 1) as u32;
            let kind = entry_kind(&job.name);
            let bin = format!("{n}_{kind}.bin");
            let json = format!("{n}_{kind}.json");
            let results = serde_json::json!({
                "job": job.name,
                "args": job.args,
                "results": c.results,
            });
            let results = serde_json::to_vec_pretty(&results).expect("JSON value serializes");
            entries.push(Entry {
                n,
                kind,
                job: job.name.clone(),
                args: job.args.clone(),
                bin: bin.clone(),
                json: json.clone(),
                len: data.len(),
                sha256: sha256::hex_digest(data),
                exchanges: c
                    .exchanges
                    .iter()
                    .map(|x| ExchangeInfo {
                        request: hex_upper(&x.request),
                        response_len: x.response.as_ref().map_or(0, Vec::len),
                    })
                    .collect(),
            });
            files.push((bin, data.clone()));
            files.push((json, results));
        }
        let manifest = Manifest {
            schema_version: MANIFEST_VERSION,
            created: rfc3339(at),
            created_unix_ms: unix_ms(at),
            tool_version: nb.tool_version,
            ecu: nb.ecu,
            label: nb.label,
            connection: nb.connection,
            vin,
            vin_masked: nb.mask_vin,
            entries,
            verifications: Vec::new(),
            writes: Vec::new(),
        };
        files.push((MANIFEST_FILE.to_string(), manifest_bytes(&manifest)));

        fs::create_dir_all(root).map_err(io_err(root))?;
        let base = bundle_name(at, nb.ecu, &manifest.label);
        let mut name = base.clone();
        let mut k = 2;
        while root.join(&name).exists() || root.join(format!("{PARTIAL_PREFIX}{name}")).exists() {
            name = format!("{base}-{k}");
            k += 1;
        }
        let partial = root.join(format!("{PARTIAL_PREFIX}{name}"));
        let result = (|| {
            fs::create_dir(&partial).map_err(io_err(&partial))?;
            for (f, data) in &files {
                write_atomic(&partial.join(f), data)?;
            }
            let names: Vec<String> = files.iter().map(|(f, _)| f.clone()).collect();
            let sums = sums_text(&partial, &names)?;
            write_atomic(&partial.join(SUMS_FILE), sums.as_bytes())?;
            // Read everything back from disk.
            for (f, data) in &files {
                let p = partial.join(f);
                if fs::read(&p).map_err(io_err(&p))? != *data {
                    return Err(BackupError::ReadBack { file: f.clone() });
                }
            }
            let back = Bundle::open(&partial)?;
            if back.manifest != manifest || !back.check_integrity().is_ok() {
                return Err(BackupError::ReadBack {
                    file: MANIFEST_FILE.into(),
                });
            }
            let dir = root.join(&name);
            fs::rename(&partial, &dir).map_err(io_err(&dir))?;
            // The bundle must still exist after a power cut: a write to the
            // ECU may follow right after.
            sync_dir(root);
            Ok(Bundle {
                dir,
                manifest: manifest.clone(),
            })
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&partial);
        }
        result
    }

    /// Opens the bundle in `dir` (manifest only; see
    /// [`Bundle::check_integrity`]).
    pub fn open(dir: &Path) -> Result<Bundle, BackupError> {
        let p = dir.join(MANIFEST_FILE);
        let text = fs::read(&p).map_err(io_err(&p))?;
        let v: serde_json::Value =
            serde_json::from_slice(&text).map_err(|e| BackupError::Manifest {
                path: p.clone(),
                e: e.to_string(),
            })?;
        let found = v
            .get("schema_version")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0) as u32;
        if found > MANIFEST_VERSION {
            return Err(BackupError::UnsupportedVersion { found });
        }
        let manifest: Manifest = serde_json::from_value(v).map_err(|e| BackupError::Manifest {
            path: p,
            e: e.to_string(),
        })?;
        Ok(Bundle {
            dir: dir.to_path_buf(),
            manifest,
        })
    }

    /// Raw bytes of entry `n` (1-based), as stored.
    pub fn read_entry(&self, n: u32) -> Result<Vec<u8>, BackupError> {
        let e = self
            .manifest
            .entries
            .iter()
            .find(|e| e.n == n)
            .ok_or_else(|| BackupError::NotFound {
                id: format!("{}#{n}", self.id()),
            })?;
        let p = self.dir.join(&e.bin);
        fs::read(&p).map_err(io_err(&p))
    }

    /// Checks `SHA256SUMS` and the manifest's own checksums against the
    /// files on disk.
    pub fn check_integrity(&self) -> Integrity {
        let mut problems = Vec::new();
        let sums_path = self.dir.join(SUMS_FILE);
        let sums = match fs::read_to_string(&sums_path) {
            Ok(s) => s,
            Err(_) => {
                return Integrity {
                    problems: vec![IntegrityProblem::Missing(SUMS_FILE.into())],
                }
            }
        };
        let mut listed = Vec::new();
        for line in sums.lines().filter(|l| !l.trim().is_empty()) {
            let Some((hash, name)) = line.split_once("  ") else {
                problems.push(IntegrityProblem::BadSumsLine(line.to_string()));
                continue;
            };
            let name = name.trim().to_string();
            match fs::read(self.dir.join(&name)) {
                Ok(data) if sha256::hex_digest(&data) == hash.trim() => {}
                Ok(_) => problems.push(IntegrityProblem::Changed(name.clone())),
                Err(_) => problems.push(IntegrityProblem::Missing(name.clone())),
            }
            listed.push(name);
        }
        let mut expected = vec![MANIFEST_FILE.to_string()];
        for e in &self.manifest.entries {
            expected.push(e.bin.clone());
            expected.push(e.json.clone());
            match fs::read(self.dir.join(&e.bin)) {
                Ok(d) if sha256::hex_digest(&d) == e.sha256 && d.len() == e.len => {}
                Ok(_) => problems.push(IntegrityProblem::Changed(e.bin.clone())),
                Err(_) => {}
            }
        }
        for f in expected {
            if !listed.contains(&f) {
                problems.push(IntegrityProblem::Unlisted(f));
            }
        }
        problems.dedup();
        Integrity { problems }
    }

    /// Fails with [`BackupError::Damaged`] if the files on disk no longer
    /// match their checksums.
    fn ensure_intact(&self) -> Result<(), BackupError> {
        let integrity = self.check_integrity();
        if integrity.is_ok() {
            Ok(())
        } else {
            Err(BackupError::Damaged(integrity.problems))
        }
    }

    /// Rewrites the manifest and `SHA256SUMS` after a change. Refused if
    /// the bundle is damaged: recomputing `SHA256SUMS` over a changed file
    /// would erase the only trace of the change (the `.json` files have no
    /// other checksum).
    fn save(&self) -> Result<(), BackupError> {
        self.ensure_intact()?;
        write_atomic(
            &self.dir.join(MANIFEST_FILE),
            &manifest_bytes(&self.manifest),
        )?;
        let mut names = vec![];
        for e in &self.manifest.entries {
            names.push(e.bin.clone());
            names.push(e.json.clone());
        }
        names.push(MANIFEST_FILE.into());
        let sums = sums_text(&self.dir, &names)?;
        write_atomic(&self.dir.join(SUMS_FILE), sums.as_bytes())
    }

    /// Re-reads the same jobs from the ECU through `reader` (in the stored
    /// order), compares them with the stored bytes, records the result in
    /// the manifest and returns it. The bundle's own integrity is checked
    /// first: a damaged bundle is never marked verified, and nothing is
    /// written to it ([`BackupError::Damaged`]), so that the damage stays
    /// visible.
    pub fn verify(
        &mut self,
        reader: &mut dyn EcuReader,
        at: SystemTime,
    ) -> Result<Verification, BackupError> {
        self.ensure_intact()?;
        let ecu = self.manifest.ecu;
        let mut checks = Vec::new();
        for e in &self.manifest.entries {
            let stored = self.read_entry(e.n)?;
            let job = ReadJob {
                name: e.job.clone(),
                args: e.args.clone(),
            };
            checks.push(match reader.read(ecu, &job) {
                Err(error) => EntryCheck {
                    n: e.n,
                    same: false,
                    len_now: None,
                    ranges: vec![],
                    problem: None,
                    read_error: Some(error.message),
                },
                Ok(c) => match capture_bytes(ecu, &c) {
                    Err(p) => EntryCheck {
                        n: e.n,
                        same: false,
                        len_now: None,
                        ranges: vec![],
                        problem: Some(p),
                        read_error: None,
                    },
                    Ok(now) => {
                        let d = compare_bytes(&stored, &now);
                        EntryCheck {
                            n: e.n,
                            same: d.same(),
                            len_now: Some(now.len()),
                            ranges: d.ranges.iter().map(|r| (r.start, r.end)).collect(),
                            problem: None,
                            read_error: None,
                        }
                    }
                },
            });
        }
        let verified = !checks.is_empty() && checks.iter().all(|c| c.same);
        let v = Verification {
            at: rfc3339(at),
            at_unix_ms: unix_ms(at),
            verified,
            entries: checks,
        };
        self.manifest.verifications.push(v.clone());
        self.save()?;
        Ok(v)
    }

    /// Records an intended write as `pending`; returns its id.
    pub(crate) fn add_write(&mut self, intent: &str, at: SystemTime) -> Result<u32, BackupError> {
        let id = self.manifest.writes.iter().map(|w| w.id).max().unwrap_or(0) + 1;
        self.manifest.writes.push(WriteRecord {
            id,
            at: rfc3339(at),
            at_unix_ms: unix_ms(at),
            intent: intent.to_string(),
            status: WriteStatus::Pending,
            after_verifications: Some(self.manifest.verifications.len() as u32),
            outcome: None,
        });
        self.save()?;
        Ok(id)
    }

    /// Changes the status of write `id`. Returns `false` if there is none.
    ///
    /// Crate-private, like [`Bundle::add_write`]: a write really sent must
    /// only be recorded through [`crate::guard::WriteGuard::finish`], so no
    /// outside caller can mark it `Abandoned` and reopen the guard without a
    /// new verification (`Abandoned` is the one status
    /// [`Manifest::writes_since_verification`] ignores).
    pub(crate) fn set_write_status(
        &mut self,
        id: u32,
        status: WriteStatus,
    ) -> Result<bool, BackupError> {
        self.set_write_outcome(id, status, None)
    }

    /// Changes the status of write `id` and, if given, records how it
    /// ended (the ECU's answer, the re-read). Returns `false` if there is
    /// no such write. Crate-private, see [`Bundle::set_write_status`].
    pub(crate) fn set_write_outcome(
        &mut self,
        id: u32,
        status: WriteStatus,
        outcome: Option<&str>,
    ) -> Result<bool, BackupError> {
        let Some(w) = self.manifest.writes.iter_mut().find(|w| w.id == id) else {
            return Ok(false);
        };
        w.status = status;
        if let Some(o) = outcome {
            w.outcome = Some(o.to_string());
        }
        self.save()?;
        Ok(true)
    }
}

fn manifest_bytes(m: &Manifest) -> Vec<u8> {
    let mut v = serde_json::to_vec_pretty(m).expect("manifest serializes");
    v.push(b'\n');
    v
}

/// A problem found by [`Bundle::check_integrity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityProblem {
    /// Listed file absent.
    Missing(String),
    /// File whose content no longer matches its checksum.
    Changed(String),
    /// File of the bundle not covered by `SHA256SUMS`.
    Unlisted(String),
    /// Line of `SHA256SUMS` that is not `<hash>  <name>`.
    BadSumsLine(String),
}

/// Result of [`Bundle::check_integrity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Integrity {
    pub problems: Vec<IntegrityProblem>,
}

impl Integrity {
    pub fn is_ok(&self) -> bool {
        self.problems.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Finding bundles
// ---------------------------------------------------------------------------

/// A folder of `root` that looks like a bundle.
#[derive(Debug)]
pub struct Listed {
    pub id: String,
    pub bundle: Result<Bundle, BackupError>,
}

/// Bundles under `root`, sorted by name (that is, by date). Folders being
/// written (`.partial-*`) are skipped. A missing `root` is an empty list.
pub fn list(root: &Path) -> Result<Vec<Listed>, BackupError> {
    let rd = match fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => {
            return Err(BackupError::Io {
                path: root.to_path_buf(),
                e,
            })
        }
    };
    let mut out: Vec<Listed> = rd
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let id = e.file_name().to_string_lossy().to_string();
            if id.starts_with('.') || !e.path().join(MANIFEST_FILE).exists() {
                return None;
            }
            Some(Listed {
                bundle: Bundle::open(&e.path()),
                id,
            })
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

/// Finds a bundle: a path to its folder, its exact name under `root`, or
/// the unique name under `root` that starts with `id`.
pub fn resolve(root: &Path, id: &str) -> Result<PathBuf, BackupError> {
    if id.trim().is_empty() {
        // `Path::new("")` would be the working directory itself.
        return Err(BackupError::NotFound { id: id.into() });
    }
    let direct = Path::new(id);
    if direct.join(MANIFEST_FILE).is_file() {
        return Ok(direct.to_path_buf());
    }
    let exact = root.join(id);
    if exact.join(MANIFEST_FILE).is_file() {
        return Ok(exact);
    }
    let candidates: Vec<String> = list(root)?
        .into_iter()
        .map(|l| l.id)
        .filter(|n| !id.is_empty() && n.starts_with(id))
        .collect();
    match candidates.len() {
        0 => Err(BackupError::NotFound { id: id.into() }),
        1 => Ok(root.join(&candidates[0])),
        _ => Err(BackupError::Ambiguous {
            id: id.into(),
            candidates,
        }),
    }
}

// ---------------------------------------------------------------------------
// Comparing
// ---------------------------------------------------------------------------

/// Byte comparison of two buffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByteDiff {
    pub len_a: usize,
    pub len_b: usize,
    /// Differing ranges over the common length, merged.
    pub ranges: Vec<Range<usize>>,
}

impl ByteDiff {
    pub fn same(&self) -> bool {
        self.len_a == self.len_b && self.ranges.is_empty()
    }

    /// Number of differing bytes over the common length.
    pub fn differing(&self) -> usize {
        self.ranges.iter().map(|r| r.len()).sum()
    }
}

/// Compares `a` and `b` byte for byte.
pub fn compare_bytes(a: &[u8], b: &[u8]) -> ByteDiff {
    let mut ranges: Vec<Range<usize>> = Vec::new();
    for i in 0..a.len().min(b.len()) {
        if a[i] != b[i] {
            match ranges.last_mut() {
                Some(r) if r.end == i => r.end = i + 1,
                _ => ranges.push(i..i + 1),
            }
        }
    }
    ByteDiff {
        len_a: a.len(),
        len_b: b.len(),
        ranges,
    }
}

/// One line of [`diff`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryDiff {
    /// Same job and arguments in both bundles, bytes compared.
    Both {
        job: String,
        args: String,
        diff: ByteDiff,
    },
    OnlyInA {
        job: String,
        args: String,
    },
    OnlyInB {
        job: String,
        args: String,
    },
}

/// Compares two bundles entry by entry; entries are matched by job name
/// (case ignored) and argument string.
pub fn diff(a: &Bundle, b: &Bundle) -> Result<Vec<EntryDiff>, BackupError> {
    let key = |e: &Entry| (e.job.to_ascii_lowercase(), e.args.clone());
    let mut out = Vec::new();
    for ea in &a.manifest.entries {
        match b.manifest.entries.iter().find(|eb| key(eb) == key(ea)) {
            Some(eb) => out.push(EntryDiff::Both {
                job: ea.job.clone(),
                args: ea.args.clone(),
                diff: compare_bytes(&a.read_entry(ea.n)?, &b.read_entry(eb.n)?),
            }),
            None => out.push(EntryDiff::OnlyInA {
                job: ea.job.clone(),
                args: ea.args.clone(),
            }),
        }
    }
    for eb in &b.manifest.entries {
        if !a.manifest.entries.iter().any(|ea| key(ea) == key(eb)) {
            out.push(EntryDiff::OnlyInB {
                job: eb.job.clone(),
                args: eb.args.clone(),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::{Duration, UNIX_EPOCH};

    /// A test VIN (not a real vehicle), 17 characters, one letter and one
    /// digit so that it is detected and masked.
    pub const VIN: &str = "YS3FB49S941234567";

    /// A fake [`EcuReader`] backed by a table of job name -> payload bytes.
    /// It can be told to fail a read, to refuse it, or to answer from
    /// another ECU, to drive every path of `create` and `verify`.
    #[derive(Default)]
    pub struct FakeReader {
        /// Job name (lowercased) -> payload appended after `62 00 00`.
        pub payloads: BTreeMap<String, Vec<u8>>,
        /// Jobs the reader cannot perform (a transport failure).
        pub errors: BTreeSet<String>,
        /// Jobs the ECU refuses (`7F 22 31`).
        pub negatives: BTreeSet<String>,
        /// When set, the address the answer comes from (another ECU).
        pub other_ecu: Option<u8>,
    }

    impl FakeReader {
        pub fn with(pairs: &[(&str, &[u8])]) -> FakeReader {
            let mut r = FakeReader::default();
            for (name, payload) in pairs {
                r.payloads
                    .insert(name.to_ascii_lowercase(), payload.to_vec());
            }
            r
        }

        pub fn set(&mut self, name: &str, payload: &[u8]) {
            self.payloads
                .insert(name.to_ascii_lowercase(), payload.to_vec());
        }
    }

    impl EcuReader for FakeReader {
        fn read(&mut self, ecu: u8, job: &ReadJob) -> Result<Capture, ReadError> {
            let key = job.name.to_ascii_lowercase();
            if self.errors.contains(&key) {
                return Err(ReadError {
                    job: job.name.clone(),
                    message: "transport down".into(),
                });
            }
            let payload = self.payloads.get(&key).cloned().unwrap_or_default();
            // GMLAN read-by-DID shape: request 22 00 00, positive 62 00 00.
            let response = if self.negatives.contains(&key) {
                vec![0x7F, 0x22, 0x31]
            } else {
                let mut r = vec![0x62, 0x00, 0x00];
                r.extend_from_slice(&payload);
                r
            };
            Ok(Capture {
                job: job.name.clone(),
                args: job.args.clone(),
                exchanges: vec![RawExchange {
                    ecu: self.other_ecu.unwrap_or(ecu),
                    request: vec![0x22, 0x00, 0x00],
                    response: Some(response),
                }],
                results: serde_json::json!({ "len": payload.len() }),
            })
        }
    }

    pub fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sk-coding-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    pub fn jobs(names: &[&str]) -> Vec<ReadJob> {
        names.iter().map(|n| ReadJob::new(*n, "")).collect()
    }

    pub fn new_bundle(jobs: Vec<ReadJob>) -> NewBundle {
        NewBundle {
            ecu: 0x12,
            label: "before change".into(),
            tool_version: "test".into(),
            connection: Some("P-bus mock".into()),
            mask_vin: true,
            jobs,
        }
    }

    pub fn at(s: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(s)
    }

    /// The positive bytes a `FakeReader` stores for `payload`.
    fn stored(payload: &[u8]) -> Vec<u8> {
        let mut r = vec![0x62, 0x00, 0x00];
        r.extend_from_slice(payload);
        r
    }

    #[test]
    fn names() {
        // 2026-10-03 14:25:01 UTC
        assert_eq!(
            bundle_name(at(1_791_037_501), 0x12, "avant X / test"),
            "2026-10-03_142501_12_avant-X---test"
        );
        assert_eq!(safe_label(""), "backup");
        assert_eq!(entry_kind("READ_Thing"), "read_thing");
        assert_eq!(entry_kind("../.."), "read");
    }

    #[test]
    fn bundle_name_survives_a_far_future_date() {
        // A corrupt `created` past year 9999 gives a date longer than ten
        // characters; the name must stay well-formed, not sliced mid-field.
        let t = crate::time::from_unix_ms(u64::MAX);
        let iso = rfc3339(t); // <date>T<hh>:<mm>:<ss>.<mmm>Z
        let (date, rest) = iso.split_once('T').unwrap();
        assert!(date.len() > 10, "{date}");
        let hms: String = rest[..8].chars().filter(|c| *c != ':').collect();
        assert_eq!(bundle_name(t, 0x12, "x"), format!("{date}_{hms}_12_x"));
    }

    #[test]
    fn capture_rules() {
        let ok = |payload: &[u8]| Capture {
            job: "A".into(),
            args: String::new(),
            exchanges: vec![RawExchange {
                ecu: 0x12,
                request: vec![0x22, 0x00, 0x00],
                response: Some(stored(payload)),
            }],
            results: serde_json::Value::Null,
        };
        assert_eq!(capture_bytes(0x12, &ok(b"xy")).unwrap(), b"\x62\x00\x00xy");
        let other = Capture {
            exchanges: vec![RawExchange {
                ecu: 0x40,
                ..ok(b"xy").exchanges[0].clone()
            }],
            ..ok(b"xy")
        };
        assert_eq!(
            capture_bytes(0x12, &other),
            Err(CaptureProblem::OtherEcu {
                exchange: 1,
                got: 0x40
            })
        );
        let mut neg = ok(b"");
        neg.exchanges[0].response = Some(vec![0x7F, 0x22, 0x31]);
        assert_eq!(
            capture_bytes(0x12, &neg),
            Err(CaptureProblem::Negative {
                exchange: 1,
                nrc: 0x31
            })
        );
        let mut none = ok(b"");
        none.exchanges[0].response = None;
        assert_eq!(
            capture_bytes(0x12, &none),
            Err(CaptureProblem::NoResponse { exchange: 1 })
        );
        let mut odd = ok(b"");
        odd.exchanges[0].response = Some(vec![0x50]);
        assert_eq!(
            capture_bytes(0x12, &odd),
            Err(CaptureProblem::Unexpected { exchange: 1 })
        );
        // A truncated negative `7F <sid>` (no NRC) on a request whose SID is
        // 3F: 3F + 0x40 = 7F, so it would match the positive arm and be
        // recorded as state. It must be rejected, never recorded.
        let mut trunc = ok(b"");
        trunc.exchanges[0].request = vec![0x3F, 0x00];
        trunc.exchanges[0].response = Some(vec![0x7F, 0x3F]);
        assert_eq!(
            capture_bytes(0x12, &trunc),
            Err(CaptureProblem::Unexpected { exchange: 1 })
        );
        // And a bare `7F` is rejected too, not taken for anything positive.
        let mut lone = ok(b"");
        lone.exchanges[0].response = Some(vec![0x7F]);
        assert_eq!(
            capture_bytes(0x12, &lone),
            Err(CaptureProblem::Unexpected { exchange: 1 })
        );
        let mut empty = ok(b"");
        empty.exchanges.clear();
        assert_eq!(capture_bytes(0x12, &empty), Err(CaptureProblem::NoExchange));
    }

    #[test]
    fn create_open_verify_diff() {
        let root = tmp("bundle");
        let mut reader = FakeReader::with(&[("READ_A", VIN.as_bytes()), ("READ_B", b"\x01\x02")]);
        let js = jobs(&["READ_A", "READ_B"]);
        let mut b = Bundle::create(&root, &mut reader, new_bundle(js), at(1_791_037_501)).unwrap();
        assert_eq!(b.id(), "2026-10-03_142501_12_before-change");
        for f in [
            "manifest.json",
            "SHA256SUMS",
            "1_read_a.bin",
            "1_read_a.json",
            "2_read_b.bin",
            "2_read_b.json",
        ] {
            assert!(b.dir.join(f).is_file(), "{f}");
        }
        // Raw bytes kept exactly, VIN of the manifest masked.
        assert!(b.read_entry(1).unwrap().ends_with(VIN.as_bytes()));
        assert_eq!(b.manifest.vin.as_deref(), Some("SK000000000000000"));
        assert!(b.manifest.vin_masked);
        let m = fs::read_to_string(b.dir.join(MANIFEST_FILE)).unwrap();
        assert!(m.contains("\"ecu\": \"12\"") && !m.contains(VIN));
        assert!(b.check_integrity().is_ok());
        assert!(!b.manifest.is_verified());

        // A re-read of the same bytes: verified.
        let v = b.verify(&mut reader, at(1_791_037_510)).unwrap();
        assert!(v.verified);
        let reopened = Bundle::open(&b.dir).unwrap();
        assert!(reopened.manifest.is_verified());
        assert!(reopened.check_integrity().is_ok());

        // A changed byte now: not verified, range reported.
        reader.set("READ_B", b"\x01\x03");
        let v = b.verify(&mut reader, at(1_791_037_520)).unwrap();
        assert!(!v.verified);
        // Stored "62 00 00 01 02" vs now "62 00 00 01 03": byte 4 differs.
        assert_eq!(v.entries[1].ranges, vec![(4, 5)]);
        assert!(!Bundle::open(&b.dir).unwrap().manifest.is_verified());

        // A read that cannot be performed during verify: not verified, the
        // failure recorded, nothing taken as state.
        reader.errors.insert("read_b".into());
        let v = b.verify(&mut reader, at(1_791_037_525)).unwrap();
        assert!(!v.verified);
        assert_eq!(v.entries[1].read_error.as_deref(), Some("transport down"));
        reader.errors.clear();

        // Second bundle (changed READ_B) in the same second: suffixed; diff.
        let js2 = jobs(&["READ_A", "READ_B"]);
        let b2 = Bundle::create(&root, &mut reader, new_bundle(js2), at(1_791_037_501)).unwrap();
        assert!(b2.id().ends_with("-2"));
        let d = diff(&b, &b2).unwrap();
        assert_eq!(d.len(), 2);
        assert!(matches!(&d[0], EntryDiff::Both { diff, .. } if diff.same()));
        assert!(matches!(&d[1], EntryDiff::Both { diff, .. } if diff.differing() == 1));

        // list / resolve
        let l = list(&root).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(resolve(&root, &b.id()).unwrap(), b.dir);
        assert!(matches!(
            resolve(&root, "2026-10-03"),
            Err(BackupError::Ambiguous { .. })
        ));
        assert!(matches!(
            resolve(&root, "nope"),
            Err(BackupError::NotFound { .. })
        ));
        assert_eq!(resolve(&root, b.dir.to_str().unwrap()).unwrap(), b.dir);

        // Tampering is detected and blocks verification.
        fs::write(b.dir.join("2_read_b.bin"), [0x62, 0x00, 0x00, 0x01, 0x03]).unwrap();
        let i = b.check_integrity();
        assert!(i
            .problems
            .contains(&IntegrityProblem::Changed("2_read_b.bin".into())));
        assert!(matches!(
            b.verify(&mut reader, at(1_791_037_540)),
            Err(BackupError::Damaged(_))
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn connection_note_round_trips_and_is_optional() {
        let root = tmp("connection");
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        let b = Bundle::create(
            &root,
            &mut reader,
            new_bundle(jobs(&["R"])),
            at(1_791_037_501),
        )
        .unwrap();
        let text = fs::read_to_string(b.dir.join(MANIFEST_FILE)).unwrap();
        assert!(text.contains("\"connection\": \"P-bus mock\""), "{text}");
        // A manifest written before the field existed is still read.
        let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
        v.as_object_mut().unwrap().remove("connection");
        let old: Manifest = serde_json::from_value(v).unwrap();
        assert_eq!(old.connection, None);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_damaged_bundle_is_never_rewritten() {
        // Recomputing SHA256SUMS over a damaged bundle would erase the
        // trace of a changed `.json` (no other checksum).
        let root = tmp("damaged-kept");
        let mut reader = FakeReader::with(&[("R", b"abc")]);
        let mut b = Bundle::create(
            &root,
            &mut reader,
            new_bundle(jobs(&["R"])),
            at(1_791_037_501),
        )
        .unwrap();
        b.verify(&mut reader, at(1_791_037_502)).unwrap();
        fs::write(b.dir.join("1_r.json"), b"{}").unwrap();
        let sums = fs::read(b.dir.join(SUMS_FILE)).unwrap();
        let manifest = fs::read(b.dir.join(MANIFEST_FILE)).unwrap();
        let expect_damaged = |r: Result<_, BackupError>| match r {
            Err(BackupError::Damaged(p)) => {
                assert_eq!(p, vec![IntegrityProblem::Changed("1_r.json".into())])
            }
            other => panic!("{other:?}"),
        };
        expect_damaged(b.verify(&mut reader, at(1_791_037_503)).map(|_| ()));
        expect_damaged(b.add_write("x", at(1_791_037_504)).map(|_| ()));
        b.manifest.writes.push(WriteRecord {
            id: 1,
            at: String::new(),
            at_unix_ms: 0,
            intent: String::new(),
            status: WriteStatus::Pending,
            after_verifications: None,
            outcome: None,
        });
        expect_damaged(b.set_write_status(1, WriteStatus::Done).map(|_| ()));
        assert_eq!(fs::read(b.dir.join(SUMS_FILE)).unwrap(), sums);
        assert_eq!(fs::read(b.dir.join(MANIFEST_FILE)).unwrap(), manifest);
        assert!(!Bundle::open(&b.dir).unwrap().check_integrity().is_ok());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_refused_or_failed_read_writes_nothing() {
        let root = tmp("refused");
        // Second job refused by the ECU: no bundle, nothing on disk.
        let mut reader = FakeReader::with(&[("X", b""), ("BAD", b"")]);
        reader.negatives.insert("bad".into());
        let e = Bundle::create(&root, &mut reader, new_bundle(jobs(&["X", "BAD"])), at(0));
        assert!(matches!(
            e,
            Err(BackupError::Capture {
                n: 2,
                problem: CaptureProblem::Negative { nrc: 0x31, .. },
                ..
            })
        ));
        assert!(list(&root).unwrap().is_empty());
        // A read the reader cannot perform: BackupError::Read, nothing on disk.
        let mut reader = FakeReader::with(&[("X", b"")]);
        reader.errors.insert("x".into());
        assert!(matches!(
            Bundle::create(&root, &mut reader, new_bundle(jobs(&["X"])), at(0)),
            Err(BackupError::Read { n: 1, .. })
        ));
        assert!(list(&root).unwrap().is_empty());
        // An answer from another ECU: OtherEcu, nothing on disk.
        let mut reader = FakeReader::with(&[("X", b"ab")]);
        reader.other_ecu = Some(0x40);
        assert!(matches!(
            Bundle::create(&root, &mut reader, new_bundle(jobs(&["X"])), at(0)),
            Err(BackupError::Capture {
                problem: CaptureProblem::OtherEcu { got: 0x40, .. },
                ..
            })
        ));
        assert!(list(&root).unwrap().is_empty());
        // No job at all.
        let mut reader = FakeReader::default();
        assert!(matches!(
            Bundle::create(&root, &mut reader, new_bundle(vec![]), at(0)),
            Err(BackupError::NoEntries)
        ));
        let _ = fs::remove_dir_all(&root);
    }
}
