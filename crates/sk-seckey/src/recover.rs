// SPDX-License-Identifier: AGPL-3.0-only
//! Moteur de **récupération hors ligne** des constantes d'un [`GmShiftXorSub`]
//! à partir de paires (graine, clé) capturées.
//!
//! # Méthode (réduction de l'espace)
//!
//! On n'énumère **pas** le triplet complet (`shift`, `xor`, `sub`), soit
//! 16 × 2^16 × 2^16 ≈ 6,8 × 10^10 possibilités. On réduit : pour chaque `shift`
//! (0..16) et chaque `xor` (0..=0xFFFF), on **dérive** `sub` depuis la première
//! paire — `sub` est entièrement déterminé par (`shift`, `xor`, graine0, clé0),
//! car `key = ((seed << shift) ^ xor) - sub` donne
//! `sub = ((seed0 << shift) ^ xor) - key0`. Le candidat est ensuite **vérifié**
//! contre **toutes** les paires. Soit 16 × 2^16 ≈ 10^6 candidats, chacun validé
//! en O(nombre de paires) : trivial sur un PC.
//!
//! Approche-méthode transposée (pas l'algorithme) de la recherche par paires
//! côté VAG (`bri3d/sa2_seed_key`, `jpbede/sa2go`, MIT — docs/SECKEY.md §5) :
//! retrouver la fonction hors ligne contre des paires connues.
//!
//! # Unicité « à la fonction près »
//!
//! Le paramétrage `GmShiftXorSub` n'est pas identifiable à l'unité : plusieurs
//! tuples calculent **exactement la même** fonction (voir
//! [`GmShiftXorSub::canonical`] : bit 15 de `xor` et bits `[0..shift)`
//! absorbables dans `sub`). On ne compte donc pas les tuples mais les
//! **classes de fonctions** : chaque candidat retenu est réduit à sa forme
//! canonique, puis on déduplique. Ainsi [`Recovery::Unique`] signifie « une
//! seule fonction clé », pas « un seul tuple ».
//!
//! # Unicité et ambiguïté
//!
//! Avec **peu** de paires, plusieurs fonctions distinctes reproduisent les
//! mêmes paires : [`Recovery::Ambiguous`]. Il faut alors **plus de paires
//! indépendantes** (graines variées, couvrant les deux parités de chaque bit)
//! pour lever l'ambiguïté. La distinction [`Recovery::Unique`] /
//! [`Recovery::Ambiguous`] *est* l'indicateur de confiance, sans magie : en
//! pratique une poignée de paires à graines bien réparties force l'unicité (le
//! décalage est contraint par le déplacement des bits de la graine, puis
//! `xor`/`sub` par les valeurs observées).

use crate::algorithm::{GmShiftXorSub, SeedKeyAlgorithm};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Nombre maximal de candidats listés dans [`Recovery::Ambiguous`].
///
/// Avec une seule paire, ~2^16 classes de fonctions conviennent (Σ sur
/// shift 0..16 de 2^(15-shift) = 65535) : les lister
/// toutes n'aurait aucun intérêt. On en expose un échantillon borné, trié ; le
/// fait qu'il y ait ambiguïté est l'information utile (il faut plus de paires).
pub const MAX_LISTED_CANDIDATES: usize = 64;

/// Résultat d'une récupération.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Recovery {
    /// Aucun [`GmShiftXorSub`] ne reproduit toutes les paires (paires
    /// incohérentes, ou algorithme d'une autre famille non modélisée ici).
    None,
    /// Une seule fonction clé reproduit toutes les paires (forme canonique).
    Unique(GmShiftXorSub),
    /// Plusieurs fonctions distinctes conviennent : il faut plus de paires
    /// indépendantes. Le `Vec` est un **échantillon** trié, borné à
    /// [`MAX_LISTED_CANDIDATES`] (il peut donc en exister davantage que la
    /// longueur du `Vec`). Vide seulement si aucune paire n'a été fournie
    /// (contrainte nulle, voir [`recover`]).
    Ambiguous(Vec<GmShiftXorSub>),
}

impl Recovery {
    /// La fonction clé (forme canonique) si la solution est unique, sinon
    /// `None`.
    pub fn unique(&self) -> Option<GmShiftXorSub> {
        match self {
            Recovery::Unique(p) => Some(*p),
            _ => None,
        }
    }
}

/// Cherche les fonctions [`GmShiftXorSub`] (décalage 0..16) qui reproduisent
/// **toutes** les paires `(seed, key)` fournies.
///
/// Voir la méthode et la sémantique d'unicité « à la fonction près » en tête de
/// module. Fonction **pure**, hors ligne : aucun accès bus. Les candidats sont
/// renvoyés sous forme canonique ([`GmShiftXorSub::canonical`]).
///
/// Sans aucune paire, la contrainte est nulle (tout l'espace convient) :
/// renvoie [`Recovery::Ambiguous`] avec un `Vec` vide — fournissez des paires.
pub fn recover(pairs: &[(u16, u16)]) -> Recovery {
    let Some(&(seed0, key0)) = pairs.first() else {
        return Recovery::Ambiguous(Vec::new());
    };

    // Classes de fonctions (formes canoniques) reproduisant toutes les paires.
    let mut classes: HashSet<GmShiftXorSub> = HashSet::new();

    for shift in 0u32..16 {
        // (seed0 << shift) & 0xFFFF, calculé une fois par shift.
        let shifted0 = u32::from(seed0).wrapping_shl(shift) as u16;
        for xor in 0u16..=0xFFFF {
            // Dérive `sub` de la 1re paire : rend la 1re paire vraie par
            // construction, reste à vérifier les autres.
            let sub = (shifted0 ^ xor).wrapping_sub(key0);
            let cand = GmShiftXorSub { shift, xor, sub };
            if pairs
                .iter()
                .all(|&(seed, key)| cand.compute_key(seed, 0) == key)
            {
                classes.insert(cand.canonical());
            }
        }
    }

    match classes.len() {
        0 => Recovery::None,
        1 => Recovery::Unique(classes.into_iter().next().expect("len == 1")),
        _ => {
            // Tri stable pour un échantillon reproductible (l'ordre d'un
            // HashSet ne l'est pas), puis troncature.
            let mut sample: Vec<GmShiftXorSub> = classes.into_iter().collect();
            sample.sort_unstable_by_key(|p| (p.shift, p.xor, p.sub));
            sample.truncate(MAX_LISTED_CANDIDATES);
            Recovery::Ambiguous(sample)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Génère des paires (graine, clé) à partir de paramètres connus.
    fn pairs_from(algo: &GmShiftXorSub, seeds: &[u16]) -> Vec<(u16, u16)> {
        seeds.iter().map(|&s| (s, algo.compute_key(s, 0))).collect()
    }

    // Graines variées : deux parités par bit, poids faibles et forts, pour
    // forcer l'unicité à la fonction près.
    const RICH_SEEDS: [u16; 14] = [
        0x0001, 0x0002, 0x0003, 0x00F0, 0x0F0F, 0x1234, 0x5678, 0x8000, 0xAAAA, 0x5555, 0xFFFF,
        0xC3A5, 0x1248, 0x8421,
    ];

    #[test]
    fn recovers_unique_from_fake_params() {
        // Paramètres FACTICES connus (pas de donnée propriétaire).
        let truth = GmShiftXorSub::new(3, 0xBEEF, 0x1CED);
        let pairs = pairs_from(&truth, &RICH_SEEDS);

        let rec = recover(&pairs);
        // Unicité à la fonction près : le tuple renvoyé est la forme canonique.
        assert_eq!(rec, Recovery::Unique(truth.canonical()));

        // L'algorithme récupéré recalcule bien les clés pour de NOUVELLES
        // graines non utilisées pendant la récupération.
        let recovered = rec.unique().expect("unique");
        for seed in [0x0000u16, 0x2468, 0xC0DE, 0xBEEF] {
            assert_eq!(recovered.compute_key(seed, 0), truth.compute_key(seed, 0));
        }
    }

    #[test]
    fn recovers_unique_shift_zero() {
        let truth = GmShiftXorSub::new(0, 0x1234, 0x5678);
        let rec = recover(&pairs_from(&truth, &RICH_SEEDS));
        assert_eq!(rec, Recovery::Unique(truth.canonical()));
        let recovered = rec.unique().expect("unique");
        for seed in [0x0000u16, 0x4321, 0x9999] {
            assert_eq!(recovered.compute_key(seed, 0), truth.compute_key(seed, 0));
        }
    }

    #[test]
    fn no_solution_on_inconsistent_pairs() {
        // Même graine, deux clés différentes : aucune fonction déterministe ne
        // peut satisfaire les deux.
        let pairs = [(0x1234u16, 0x0001u16), (0x1234, 0x0002)];
        assert_eq!(recover(&pairs), Recovery::None);
    }

    #[test]
    fn no_solution_when_family_does_not_fit() {
        // Une base cohérente avec la famille, puis des clés corrompues pour
        // qu'aucun (shift, xor, sub) ne satisfasse tout à la fois.
        let truth = GmShiftXorSub::new(5, 0xAAAA, 0x0BCD);
        let mut pairs = pairs_from(&truth, &RICH_SEEDS);
        pairs.push((0x1230, truth.compute_key(0x1230, 0) ^ 0x0001));
        pairs.push((0x4322, truth.compute_key(0x4322, 0) ^ 0x1000));
        assert_eq!(recover(&pairs), Recovery::None);
    }

    #[test]
    fn single_pair_is_ambiguous() {
        let truth = GmShiftXorSub::new(2, 0x0F0F, 0x3333);
        let pairs = pairs_from(&truth, &[0x1357]);
        match recover(&pairs) {
            Recovery::Ambiguous(sample) => {
                assert!(!sample.is_empty());
                assert!(sample.len() <= MAX_LISTED_CANDIDATES);
                // Chaque candidat listé reproduit bien l'unique paire et est
                // canonique (idempotence).
                for cand in &sample {
                    assert_eq!(cand.compute_key(0x1357, 0), truth.compute_key(0x1357, 0));
                    assert_eq!(cand.canonical(), *cand);
                }
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn empty_pairs_is_ambiguous_empty() {
        assert_eq!(recover(&[]), Recovery::Ambiguous(Vec::new()));
    }

    #[test]
    fn every_listed_candidate_reproduces_all_pairs() {
        // Deux paires seulement : probablement ambigu ; quel que soit le cas,
        // tout candidat retourné doit reproduire toutes les paires.
        let truth = GmShiftXorSub::new(1, 0x00FF, 0xFF00);
        let pairs = pairs_from(&truth, &[0x0101, 0x1010]);
        let cands = match recover(&pairs) {
            Recovery::Unique(p) => vec![p],
            Recovery::Ambiguous(v) => v,
            Recovery::None => panic!("at least `truth` should match"),
        };
        for cand in &cands {
            for &(seed, key) in &pairs {
                assert_eq!(cand.compute_key(seed, 0), key);
            }
        }
    }
}
