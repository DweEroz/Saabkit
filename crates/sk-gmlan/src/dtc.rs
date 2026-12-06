// SPDX-License-Identifier: AGPL-3.0-only
//! Code défaut GMLAN : 2 octets de code + 1 octet de type de panne (FTB) + 1
//! octet d'état.
//!
//! Inspiré de `bk-uds::dtc` de bimmerkit (AGPL-3.0, commit 41dcddc), adapté au
//! format GMLAN (GMW3110) : le code tient sur **2 octets** (et non 3 comme en
//! UDS), suivi d'un **octet de type de panne** (« failure type byte », FTB) et
//! d'un **octet d'état**. C'est le format des enregistrements renvoyés par
//! `0xA9` ReadDiagnosticInformation (cf. [`crate::services`]).
//!
//! Aucune description textuelle de défaut ici : les libellés Saab viendront
//! des captures Tech2Win (phase 4). Seules la forme texte SAE J2012 /
//! ISO 15031-6 (lettre de système + chiffre + 3 hexa, puis FTB) et les noms de
//! bits d'état sont « normalisés ».
//!
//! **Sourçage des bits d'état** : la disposition des bits ci-dessous reprend
//! celle d'ISO 14229-1 (annexe D.2), telle que `bk-uds` la décode. GMW3110
//! pourrait nommer ou ordonner ces bits autrement ; la sémantique exacte du
//! GMLAN est `TODO(verify-on-car)`. C'est pourquoi l'octet d'état brut est
//! toujours conservé ([`DtcStatus::0`]) et doit être affiché à côté de la
//! décomposition.

use std::fmt;

/// Code défaut GMLAN sur 16 bits (sans le type de panne ni l'état).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dtc(pub u16);

impl Dtc {
    /// Forme texte SAE J2012 / ISO 15031-6 du code 2 octets : lettre de
    /// système (bits 15–14 : P, C, B, U), premier chiffre (bits 13–12), puis
    /// trois chiffres hexadécimaux (bits 11–0). `0x0101` → `P0101`.
    pub fn sae_j2012(self) -> String {
        let hi = (self.0 >> 8) as u8;
        let lo = self.0 as u8;
        let letter = ['P', 'C', 'B', 'U'][usize::from(hi >> 6)];
        format!("{letter}{}{:X}{lo:02X}", (hi >> 4) & 0x03, hi & 0x0F)
    }

    pub fn from_bytes(b: [u8; 2]) -> Self {
        Dtc(((b[0] as u16) << 8) | b[1] as u16)
    }

    pub fn to_bytes(self) -> [u8; 2] {
        [(self.0 >> 8) as u8, self.0 as u8]
    }
}

impl fmt::Display for Dtc {
    /// Forme hexadécimale brute du code 2 octets (`0x0101` → `0101`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04X}", self.0)
    }
}

/// Un bit de l'octet d'état d'un DTC.
///
/// Noms et dispositions repris d'ISO 14229-1 D.2 (via `bk-uds`) ;
/// `TODO(verify-on-car)` pour la sémantique GMLAN exacte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusBit {
    TestFailed,
    TestFailedThisOperationCycle,
    Pending,
    Confirmed,
    TestNotCompletedSinceLastClear,
    TestFailedSinceLastClear,
    TestNotCompletedThisOperationCycle,
    WarningIndicatorRequested,
}

impl StatusBit {
    /// Bits 0 à 7, dans l'ordre.
    pub const ALL: [StatusBit; 8] = [
        StatusBit::TestFailed,
        StatusBit::TestFailedThisOperationCycle,
        StatusBit::Pending,
        StatusBit::Confirmed,
        StatusBit::TestNotCompletedSinceLastClear,
        StatusBit::TestFailedSinceLastClear,
        StatusBit::TestNotCompletedThisOperationCycle,
        StatusBit::WarningIndicatorRequested,
    ];

    /// Masque du bit dans l'octet d'état.
    pub fn mask(self) -> u8 {
        1 << (self as u8)
    }

    /// Nom (camelCase ISO 14229-1 D.2), identique dans toutes les langues.
    pub fn name(self) -> &'static str {
        match self {
            StatusBit::TestFailed => "testFailed",
            StatusBit::TestFailedThisOperationCycle => "testFailedThisOperationCycle",
            StatusBit::Pending => "pendingDTC",
            StatusBit::Confirmed => "confirmedDTC",
            StatusBit::TestNotCompletedSinceLastClear => "testNotCompletedSinceLastClear",
            StatusBit::TestFailedSinceLastClear => "testFailedSinceLastClear",
            StatusBit::TestNotCompletedThisOperationCycle => "testNotCompletedThisOperationCycle",
            StatusBit::WarningIndicatorRequested => "warningIndicatorRequested",
        }
    }
}

/// Octet d'état d'un DTC. L'octet brut est toujours conservé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtcStatus(pub u8);

impl DtcStatus {
    pub const TEST_FAILED: u8 = 0x01;
    pub const TEST_FAILED_THIS_OPERATION_CYCLE: u8 = 0x02;
    pub const PENDING: u8 = 0x04;
    pub const CONFIRMED: u8 = 0x08;
    pub const TEST_NOT_COMPLETED_SINCE_LAST_CLEAR: u8 = 0x10;
    pub const TEST_FAILED_SINCE_LAST_CLEAR: u8 = 0x20;
    pub const TEST_NOT_COMPLETED_THIS_OPERATION_CYCLE: u8 = 0x40;
    pub const WARNING_INDICATOR_REQUESTED: u8 = 0x80;

    pub fn has(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    /// Les bits à 1, du bit 0 au bit 7.
    pub fn bits(self) -> Vec<StatusBit> {
        StatusBit::ALL
            .into_iter()
            .filter(|b| self.0 & b.mask() != 0)
            .collect()
    }

    /// Noms des bits à 1.
    pub fn flags(self) -> Vec<&'static str> {
        self.bits().into_iter().map(StatusBit::name).collect()
    }

    /// Défaut actuellement présent (bit testFailed). `TODO(verify-on-car)`
    /// pour le sens GMLAN exact de ce bit.
    pub fn is_active(self) -> bool {
        self.has(Self::TEST_FAILED)
    }
}

/// Un DTC GMLAN complet : code 2 octets, type de panne, état.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GmlanDtc {
    pub code: Dtc,
    /// Octet de type de panne (« failure type byte », FTB).
    pub failure_type: u8,
    pub status: DtcStatus,
}

impl GmlanDtc {
    /// Construit depuis les 4 octets d'un enregistrement (code hi, code lo,
    /// FTB, état).
    pub fn from_bytes(b: [u8; 4]) -> Self {
        GmlanDtc {
            code: Dtc::from_bytes([b[0], b[1]]),
            failure_type: b[2],
            status: DtcStatus(b[3]),
        }
    }

    /// Les 4 octets bruts de l'enregistrement.
    pub fn to_bytes(self) -> [u8; 4] {
        let [hi, lo] = self.code.to_bytes();
        [hi, lo, self.failure_type, self.status.0]
    }

    /// Forme hexadécimale brute, type de panne et état compris
    /// (`0101 00 09`).
    pub fn raw_hex(self) -> String {
        format!(
            "{} {:02X} {:02X}",
            self.code, self.failure_type, self.status.0
        )
    }

    /// Forme lisible SAE J2012 avec le type de panne (`P0101-00`).
    pub fn code_text(self) -> String {
        format!("{}-{:02X}", self.code.sae_j2012(), self.failure_type)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_bytes_and_display() {
        let d = Dtc::from_bytes([0x01, 0x23]);
        assert_eq!(d, Dtc(0x0123));
        assert_eq!(d.to_bytes(), [0x01, 0x23]);
        assert_eq!(d.to_string(), "0123");
    }

    #[test]
    fn sae_text_form() {
        assert_eq!(Dtc(0x0101).sae_j2012(), "P0101");
        assert_eq!(Dtc(0x1234).sae_j2012(), "P1234");
        assert_eq!(Dtc(0x4ABC).sae_j2012(), "C0ABC");
        assert_eq!(Dtc(0x9F00).sae_j2012(), "B1F00");
        assert_eq!(Dtc(0xC100).sae_j2012(), "U0100");
        assert_eq!(Dtc(0xFFFF).sae_j2012(), "U3FFF");
        assert_eq!(Dtc(0x0000).sae_j2012(), "P0000");
    }

    #[test]
    fn status_flags() {
        let s = DtcStatus(0x09);
        assert!(s.is_active());
        assert_eq!(s.flags(), vec!["testFailed", "confirmedDTC"]);
        assert!(!DtcStatus(0x08).is_active());
        assert_eq!(DtcStatus(0xFF).bits().len(), 8);
        assert_eq!(
            DtcStatus(0xA4).flags(),
            vec![
                "pendingDTC",
                "testFailedSinceLastClear",
                "warningIndicatorRequested"
            ]
        );
        assert!(DtcStatus(0x00).bits().is_empty());
        for (i, b) in StatusBit::ALL.iter().enumerate() {
            assert_eq!(b.mask(), 1 << i);
            assert_eq!(DtcStatus(1 << i).bits(), vec![*b]);
        }
    }

    #[test]
    fn full_record_raw_and_text() {
        // Enregistrement : code 0x0101, FTB 0x00, état 0x09.
        let d = GmlanDtc::from_bytes([0x01, 0x01, 0x00, 0x09]);
        assert_eq!(d.code, Dtc(0x0101));
        assert_eq!(d.failure_type, 0x00);
        assert_eq!(d.code_text(), "P0101-00");
        assert_eq!(d.raw_hex(), "0101 00 09");
        assert_eq!(d.status.flags(), vec!["testFailed", "confirmedDTC"]);
        assert_eq!(d.to_bytes(), [0x01, 0x01, 0x00, 0x09]);
    }
}
