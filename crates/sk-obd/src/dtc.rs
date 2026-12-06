// SPDX-License-Identifier: AGPL-3.0-only
//! Code défaut OBD-II : **2 octets** → lettre de système (P/C/B/U) + 4 chiffres
//! hexadécimaux (SAE J2012 / ISO 15031-6).
//!
//! Contrairement au DTC GMLAN de [`sk_gmlan::dtc`](../../sk_gmlan/dtc/index.html),
//! le DTC OBD-II des modes 0x03/0x07 est un **simple code 2 octets**, sans
//! octet de type de panne (FTB) ni octet d'état : ces champs sont propres au
//! format GMW3110. On garde donc un décodeur J2012 **autonome** dans sk-obd
//! plutôt que de dépendre de `sk-gmlan` pour ça — les deux crates restent
//! indépendantes.
//!
//! `TODO` (sans échéance, pas pour cette tâche) : `sk-gmlan::dtc` possède un
//! décodeur J2012 parallèle (`Dtc::sae_j2012`). Une future crate partagée
//! `sk-dtc` pourrait factoriser ces deux implémentations. Non fait maintenant,
//! pour ne pas coupler les crates.

use std::fmt;

/// Code défaut OBD-II sur 16 bits.
///
/// Décodage (SAE J2012 / ISO 15031-6, tables OBD-II publiques) :
/// - bits 15–14 : lettre de système (00 = P, 01 = C, 10 = B, 11 = U) ;
/// - bits 13–12 : premier chiffre (0–3) ;
/// - bits 11–0 : trois chiffres hexadécimaux.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObdDtc(pub u16);

impl ObdDtc {
    /// Construit depuis les 2 octets d'un enregistrement (code hi, code lo).
    pub fn from_bytes(b: [u8; 2]) -> Self {
        ObdDtc(((b[0] as u16) << 8) | b[1] as u16)
    }

    /// Les 2 octets bruts du code.
    pub fn to_bytes(self) -> [u8; 2] {
        [(self.0 >> 8) as u8, self.0 as u8]
    }

    /// Forme texte SAE J2012 / ISO 15031-6 : `0x0143` → `P0143`.
    pub fn code(self) -> String {
        let hi = (self.0 >> 8) as u8;
        let lo = self.0 as u8;
        let letter = ['P', 'C', 'B', 'U'][usize::from(hi >> 6)];
        format!("{letter}{}{:X}{lo:02X}", (hi >> 4) & 0x03, hi & 0x0F)
    }

    /// Forme hexadécimale brute des 2 octets (`0x0143` → `0143`).
    pub fn raw_hex(self) -> String {
        format!("{:04X}", self.0)
    }
}

impl fmt::Display for ObdDtc {
    /// Forme lisible SAE J2012 (`P0143`) — c'est la représentation canonique
    /// d'un DTC OBD-II (le code hexadécimal brut reste via [`ObdDtc::raw_hex`]).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_roundtrip() {
        let d = ObdDtc::from_bytes([0x01, 0x43]);
        assert_eq!(d, ObdDtc(0x0143));
        assert_eq!(d.to_bytes(), [0x01, 0x43]);
        assert_eq!(d.raw_hex(), "0143");
    }

    #[test]
    fn sae_j2012_text_form() {
        // Exemple de la consigne : 01 43 → P0143.
        assert_eq!(ObdDtc::from_bytes([0x01, 0x43]).code(), "P0143");
        assert_eq!(ObdDtc(0x0101).code(), "P0101");
        assert_eq!(ObdDtc(0x1234).code(), "P1234");
        assert_eq!(ObdDtc(0x4ABC).code(), "C0ABC");
        assert_eq!(ObdDtc(0x9F00).code(), "B1F00");
        assert_eq!(ObdDtc(0xC100).code(), "U0100");
        assert_eq!(ObdDtc(0xFFFF).code(), "U3FFF");
        assert_eq!(ObdDtc(0x0000).code(), "P0000");
        // Display == forme SAE.
        assert_eq!(ObdDtc(0x0143).to_string(), "P0143");
    }
}
