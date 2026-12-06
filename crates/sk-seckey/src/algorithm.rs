// SPDX-License-Identifier: AGPL-3.0-only
//! Modèle d'algorithme seed → key : un trait pur [`SeedKeyAlgorithm`] et une
//! implémentation paramétrée [`GmShiftXorSub`] (forme générale de la famille
//! GM/Trionic).
//!
//! # Provenance de la *structure* (pas des constantes)
//!
//! La forme de la transformation — décalage, masque 16 bits, XOR d'une
//! constante, soustraction d'une constante, masque 16 bits — est celle décrite
//! dans `docs/SECKEY.md` §2, d'après le package `t7kwp` de roffe/gocan
//! (Trionic 7, **MIT**) : **structure et faits seulement**. gocan ne contient
//! pas l'algorithme Trionic 8 (le calcul de clé y est délégué à un callback
//! `seedfunc` fourni par l'appelant) et son vecteur de test public emploie des
//! constantes **factices** `0x1234 / 0x5678`. Ici de même : aucune constante
//! réelle. Les `shift`, `xor`, `sub` sont **toujours fournis par l'appelant**,
//! typiquement issus de [`crate::recover`] sur des paires capturées.
//!
//! # Extensibilité (familles non codées en v1)
//!
//! `SeedKeyAlgorithm` est un contrat « seedfunc en callback » (patron repris de
//! gocan, MIT). D'autres familles — ordre d'opérations différent, addition au
//! lieu de soustraction, rotation plutôt que décalage, plusieurs jeux de
//! constantes indexés par `level`, tables de 2^16 clés (p. ex. le CIM, cf.
//! docs/SECURITY-ACCESS.md) — s'ajouteront comme nouvelles implémentations du
//! trait. `TODO`: non codées en v1, faute de paires capturées pour les
//! valider (`TODO(verify-on-car)` pour les niveaux réellement exigés par le
//! 9440, docs/SECKEY.md §à vérifier).

use serde::{Deserialize, Serialize};

/// Un algorithme seed → key : fonction **pure** et déterministe.
///
/// `compute_key` ne doit avoir aucun effet de bord et ne touche jamais au bus
/// (cette crate est hors ligne). `level` est la sous-fonction d'accès sécurité
/// (niveau 0x01, 0xFB, 0xFD… ; lequel s'applique au 9440 est ouvert,
/// `TODO(verify-on-car)`, docs/SECKEY.md §1). Les familles dont les constantes
/// dépendent du niveau s'en servent ; celles à constantes uniques l'ignorent.
pub trait SeedKeyAlgorithm {
    /// Calcule la clé 16 bits attendue pour la `seed` 16 bits et le `level`.
    fn compute_key(&self, seed: u16, level: u8) -> u16;
}

/// Forme générale GM/Trionic : `key = ((seed << shift) ^ xor) - sub`, le tout
/// sur 16 bits.
///
/// Détail du calcul (docs/SECKEY.md §2) :
/// 1. `seed << shift`,
/// 2. masque `& 0xFFFF`,
/// 3. `^ xor`,
/// 4. `- sub` (soustraction modulo 2^16),
/// 5. masque `& 0xFFFF` (implicite, on travaille en `u16`).
///
/// Les trois champs sont **fournis par l'appelant** (jamais codés en dur depuis
/// une source propriétaire). Cette famille a **un seul** jeu de constantes :
/// `compute_key` **ignore** `level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GmShiftXorSub {
    /// Décalage à gauche appliqué à la graine. En pratique 0..16 (au-delà, les
    /// bits sortent du masque 16 bits) ; [`crate::recover`] n'explore que cette
    /// plage.
    pub shift: u32,
    /// Constante XOR 16 bits.
    pub xor: u16,
    /// Constante soustraite 16 bits (soustraction modulo 2^16).
    pub sub: u16,
}

impl GmShiftXorSub {
    /// Construit un jeu de paramètres.
    pub fn new(shift: u32, xor: u16, sub: u16) -> Self {
        Self { shift, xor, sub }
    }

    /// Représentant **canonique** de la classe des paramètres qui calculent la
    /// clé **identiquement pour toutes les graines**.
    ///
    /// Ce paramétrage n'est **pas identifiable à l'unité** : certains bits de
    /// `xor` sont absorbables dans `sub` sans changer la fonction (raisonnement,
    /// pas une donnée propriétaire) —
    /// - **bit 15** : `^ 0x8000` ≡ `+ 0x8000` modulo 2^16, donc indiscernable
    ///   d'un ajustement de `sub` (`^0x8000` du bit de poids fort = addition
    ///   sans retenue possible au-delà) ;
    /// - **bits `[0..shift)`** : le décalage à gauche met ces bits de
    ///   `(seed << shift) & 0xFFFF` à 0, donc ces bits de `xor` apparaissent
    ///   tels quels et se replient eux aussi dans la soustraction.
    ///
    /// `canonical` force ces bits de `xor` à 0 en reportant l'écart sur `sub`,
    /// sans changer aucune clé calculée. Deux jeux de paramètres ont le même
    /// `canonical` ssi ils calculent la même fonction (pour un `shift` donné).
    /// [`crate::recover`] s'en sert pour que « unique » veuille dire « une seule
    /// fonction », pas « un seul tuple ».
    pub fn canonical(self) -> GmShiftXorSub {
        let mut xor = self.xor;
        let mut sub = self.sub;
        // Bits [0..shift) : absorbés par sub. (shift borné : 1u16 << i exige
        // i < 16.)
        for i in 0..self.shift.min(16) {
            let bit = 1u16 << i;
            if xor & bit != 0 {
                xor &= !bit;
                sub = sub.wrapping_sub(bit);
            }
        }
        // Bit 15 : ^0x8000 ≡ +0x8000 (mod 2^16).
        if xor & 0x8000 != 0 {
            xor &= !0x8000;
            sub = sub.wrapping_add(0x8000);
        }
        GmShiftXorSub {
            shift: self.shift,
            xor,
            sub,
        }
    }
}

impl SeedKeyAlgorithm for GmShiftXorSub {
    fn compute_key(&self, seed: u16, _level: u8) -> u16 {
        // Décalage en u32 (pas de perte avant le masque 16 bits), puis `as u16`
        // applique `& 0xFFFF`. `checked_shl` renvoie `None` pour `shift >= 32`
        // → 0 : au-delà de 16 tous les bits utiles sont déjà sortis du masque,
        // donc le résultat vaut 0 de façon cohérente avec `canonical` (qui
        // suppose les bits bas effacés). `wrapping_sub` = soustraction mod 2^16.
        let shifted = u32::from(seed).checked_shl(self.shift).unwrap_or(0) as u16;
        (shifted ^ self.xor).wrapping_sub(self.sub)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Constantes FACTICES clairement étiquetées (les mêmes 0x1234/0x5678 que le
    // vecteur de test public de gocan t7kwp) — pas de donnée propriétaire.
    const FAKE_XOR: u16 = 0x1234;
    const FAKE_SUB: u16 = 0x5678;

    #[test]
    fn compute_key_known_vector_shift0() {
        let algo = GmShiftXorSub::new(0, FAKE_XOR, FAKE_SUB);
        // seed 0x4321, shift 0 : 0x4321 ^ 0x1234 = 0x5115 ;
        // 0x5115 - 0x5678 (mod 2^16) = 0xFA9D. Calculé à la main.
        assert_eq!(algo.compute_key(0x4321, 0), 0xFA9D);
        // Le level est ignoré par cette famille : même clé quel que soit level.
        assert_eq!(algo.compute_key(0x4321, 0xFB), 0xFA9D);
    }

    #[test]
    fn compute_key_with_shift() {
        let algo = GmShiftXorSub::new(4, FAKE_XOR, FAKE_SUB);
        // seed 0x1357 << 4 = 0x13570, masqué 16 bits = 0x3570 ;
        // 0x3570 ^ 0x1234 = 0x2744 ; 0x2744 - 0x5678 (mod 2^16) = 0xD0CC.
        assert_eq!(algo.compute_key(0x1357, 0), 0xD0CC);
    }

    #[test]
    fn compute_key_is_pure() {
        let algo = GmShiftXorSub::new(7, 0xBEEF, 0x1CED);
        let seed = 0xA5A5;
        assert_eq!(algo.compute_key(seed, 1), algo.compute_key(seed, 1));
    }

    #[test]
    fn out_of_range_shift_does_not_panic() {
        // Champ public : une valeur hors plage ne doit pas paniquer.
        let algo = GmShiftXorSub::new(40, 0x0000, 0x0000);
        let _ = algo.compute_key(0xFFFF, 0);
    }

    #[test]
    fn canonical_preserves_every_key() {
        // Le canonique calcule la MÊME clé que l'original pour toutes les
        // graines (bit 15 de xor positionné + bits bas sous un décalage).
        // On couvre aussi shift >= 16 (résultat 0) et shift >= 32 (décalage
        // replié par checked_shl → 0) pour verrouiller la cohérence
        // compute_key/canonical sur tout le domaine du champ.
        for &(shift, xor, sub) in &[
            (0u32, 0x9ABCu16, 0x1111u16),
            (5, 0xFFFF, 0x0042),
            (16, 0xC3A5, 0x7777),
            (24, 0xFFFF, 0x0001),
            (32, 0x0001, 0x0000),
            (36, 0xBEEF, 0x1234),
        ] {
            let algo = GmShiftXorSub::new(shift, xor, sub);
            let canon = algo.canonical();
            for seed in [0x0000u16, 0x0001, 0x1234, 0x8000, 0xAAAA, 0x5555, 0xFFFF] {
                assert_eq!(canon.compute_key(seed, 0), algo.compute_key(seed, 0));
            }
        }
    }

    #[test]
    fn canonical_zeroes_absorbable_bits() {
        // shift 3 : bits [0..3) et bit 15 de xor doivent être nuls après canon.
        let canon = GmShiftXorSub::new(3, 0xFFFF, 0x0000).canonical();
        assert_eq!(canon.xor & 0x8007, 0);
        // Idempotent.
        assert_eq!(canon.canonical(), canon);
    }
}
