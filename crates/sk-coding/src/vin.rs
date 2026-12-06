// SPDX-License-Identifier: AGPL-3.0-only
// Porté de bimmerkit bk-session/capture.rs (vin_runs, mask_vin) (commit
// 41dcddc, AGPL-3.0).
//! VIN masking for the manifest's display field. Only the `vin` field of a
//! manifest is masked; the raw `.bin` files are kept exactly as read (a VIN
//! included), since an altered backup could not be restored.
//!
//! Écart avec bimmerkit : seule la détection d'un VIN « long » (au moins
//! [`VIN_LEN`] caractères, une lettre et un chiffre) est portée. La
//! détection du VIN court après un en-tête KWP/UDS (`5A 90`, `62 F1 90`…)
//! est laissée de côté : les identifiants GMLAN porteurs du VIN sur la
//! 9-3 II ne sont pas vérifiés (`TODO(verify-on-car)`), et le masquage du
//! VIN long suffit au champ d'affichage du manifeste.

use std::ops::Range;

/// Length of a VIN (ISO 3779).
pub const VIN_LEN: usize = 17;

fn is_vin_char(b: u8) -> bool {
    // The VIN alphabet (ISO 3779) excludes I, O and Q; they are accepted
    // anyway to mask broadly (mistyped or test VINs).
    b.is_ascii_digit() || b.is_ascii_uppercase()
}

/// Every run of at least [`VIN_LEN`] ASCII digits or capitals containing at
/// least one letter and one digit: what looks like a VIN.
pub fn vin_runs(bytes: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !is_vin_char(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_vin_char(bytes[i]) {
            i += 1;
        }
        let run = &bytes[start..i];
        let long = run.len() >= VIN_LEN
            && run.iter().any(u8::is_ascii_digit)
            && run.iter().any(u8::is_ascii_uppercase);
        if long {
            out.push(start..i);
        }
    }
    out
}

/// Replaces every [`vin_runs`] run by `SK000...` of the same length.
/// Masking too much is better than too little. Returns the bytes and
/// whether something was masked.
pub fn mask_vin(bytes: &[u8]) -> (Vec<u8>, bool) {
    let mut out = bytes.to_vec();
    let runs = vin_runs(bytes);
    for r in &runs {
        for (k, b) in out[r.clone()].iter_mut().enumerate() {
            *b = match k {
                0 => b'S',
                1 => b'K',
                _ => b'0',
            };
        }
    }
    (out, !runs.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vin_masking() {
        // A VIN inside a telegram (header bytes kept in front).
        let (m, did) = mask_vin(b"\x5A\x80YS3FB49S941234567\x01");
        assert!(did);
        assert_eq!(&m[2..19], b"SK000000000000000");
        assert_eq!((m[0], m[19]), (0x5A, 0x01));
        assert_eq!(vin_runs(b"..YS3FB49S941234567..ab"), vec![2..19]);
        // Too short, no digit, or lower case: not a VIN.
        assert!(!mask_vin(b"YS3FB49S94123456").1);
        assert!(!mask_vin(b"ABCDEFGHJKLMNPRST").1);
        assert!(!mask_vin(b"ys3fb49s941234567").1);
        assert!(!mask_vin(&[0x00, 0xFF]).1);
    }
}
