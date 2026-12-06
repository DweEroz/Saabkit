// SPDX-License-Identifier: AGPL-3.0-only
// Porté de bimmerkit bk-coding/backup.rs (unix_ms, from_unix_ms) et
// bk-session/capture.rs (rfc3339) (commit 41dcddc, AGPL-3.0).
//! Horodatage du manifeste : conversions entre [`SystemTime`] et les
//! millisecondes Unix, et formatage RFC 3339 UTC. Repris de bimmerkit pour
//! que sk-coding ne dépende pas de `sk-session` (où vivent ces fonctions
//! dans bimmerkit).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch.
pub fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

/// Far future used when a stored time cannot be represented: about
/// 28,500 years after 1970, inside the range of `SystemTime` on every
/// platform (Windows stops around year 60,000).
const FAR_FUTURE_SECS: u64 = 900_000_000_000;

/// The time of `unix_ms`. A value too large for this platform's clock
/// (a corrupt or hand-edited manifest) gives a far-future time instead of
/// panicking: `SystemTime + Duration` panics on overflow, and does so on
/// Windows for values that Linux still represents.
pub fn from_unix_ms(ms: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_millis(ms))
        .or_else(|| UNIX_EPOCH.checked_add(Duration::from_secs(FAR_FUTURE_SECS)))
        .unwrap_or(UNIX_EPOCH)
}

/// UTC date and time, RFC 3339 with milliseconds.
pub fn rfc3339(t: SystemTime) -> String {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // "civil_from_days" algorithm (H. Hinnant), public domain.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60,
        d.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_format() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_709_210_096_789);
        assert_eq!(rfc3339(t), "2024-02-29T12:34:56.789Z");
    }

    #[test]
    fn far_future_times_do_not_panic() {
        for ms in [0, 1, u64::MAX / 2, u64::MAX] {
            let t = from_unix_ms(ms);
            let _ = rfc3339(t);
        }
        assert_eq!(from_unix_ms(1500), UNIX_EPOCH + Duration::from_millis(1500));
        assert_eq!(unix_ms(from_unix_ms(1500)), 1500);
    }
}
