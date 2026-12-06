// SPDX-License-Identifier: AGPL-3.0-only
//! Requêtes et réponses **pures** du service d'accès sécurité GMLAN 0x27 :
//! octets en entrée, structures en sortie, aucun effet de bord, aucun accès au
//! bus. Testées sur vecteurs d'octets.
//!
//! # Forme des trames (sources publiques concordantes)
//!
//! Service `0x27` SecurityAccess, schéma UDS classique **sous-fonction impaire =
//! requestSeed, paire = sendKey** (Scapy `automotive/gm/gmlan.py`, GPL-2.0,
//! faits seulement ; roffe/gocan `gmlan/gmlan.go`, MIT) :
//! - requestSeed : `27 <level>` → réponse positive `67 <level> <seedHi> <seedLo>` ;
//! - sendKey     : `27 <level+1> <keyHi> <keyLo>` → réponse positive `67 <level+1>`.
//!
//! Graine **2 octets**, clé **2 octets** (`XShortField` côté Scapy ; `d[3],d[4]`
//! pour la graine et `high,low` pour la clé côté gocan — confirmé par les deux
//! sources indépendamment, docs/SECKEY.md §1). La réponse positive vaut
//! `0x27 + 0x40 = 0x67` ([`sk_gmlan::sid::POSITIVE_OFFSET`]).
//!
//! Graine `0x0000` = **module déjà déverrouillé** : court-circuit, comme gocan
//! (docs/SECKEY.md §4). Pas de clé à envoyer dans ce cas.
//!
//! # `TODO(verify-on-car)`
//!
//! - **Niveau(x) réel(s) du 9440** : gocan expose `0x01`, `0xFB`, `0xFD` ;
//!   lequel s'applique au diesel 9440 (lecture/codage vs flash) est ouvert
//!   (docs/SECKEY.md §1/§à-vérifier). L'appelant fournit le niveau.
//! - **Taille de graine sur l'EDC16C39** : supposée 2 octets comme le Trionic 8
//!   (cœur KWP2000 habillé GMLAN) ; non prouvée sur ce module (docs/SECKEY.md
//!   §3, docs/EDC16.md).

use crate::{Malformed, SecAccessError};
use sk_gmlan::Nrc;

/// Identifiant de service SecurityAccess (GMW3110 / ISO 14229).
///
/// Absent de [`sk_gmlan::sid`] à dessein : `sk-gmlan` est lecture seule et ne
/// porte pas 0x27. Défini ici. Source : Scapy `gm/gmlan.py` (GPL-2.0, fait
/// seul), roffe/gocan (MIT) — docs/SECKEY.md §1.
pub const SECURITY_ACCESS: u8 = 0x27;

/// Réponse positive au service 0x27 : `0x27 + 0x40 = 0x67`.
pub const SECURITY_ACCESS_POSITIVE: u8 = SECURITY_ACCESS + sk_gmlan::sid::POSITIVE_OFFSET;

/// Préfixe d'une réponse négative GMLAN (`7F <sid> <nrc>`).
const NEGATIVE: u8 = sk_gmlan::sid::NEGATIVE_RESPONSE;

/// Issue d'une requestSeed réussie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedOutcome {
    /// Graine reçue (non nulle) : il faut calculer puis envoyer la clé.
    Seed(u16),
    /// Graine `0x0000` : le module est **déjà déverrouillé**, aucune clé à
    /// envoyer (court-circuit, cf. gocan — docs/SECKEY.md §4).
    AlreadyUnlocked,
}

/// Construit une requête **requestSeed** : `27 <level>`.
///
/// `level` est la **sous-fonction impaire** de requestSeed (p. ex. `0x01`,
/// `0xFB`, `0xFD` — `TODO(verify-on-car)` pour le 9440). On ne valide pas la
/// parité ici : c'est une fonction pure de construction d'octets. La garde de
/// parité (refus d'un `level` pair avant toute émission) vit côté client, dans
/// [`crate::SecurityAccess::unlock`], qui est le seul point d'entrée public vers
/// le bus.
pub fn request_seed(level: u8) -> Vec<u8> {
    vec![SECURITY_ACCESS, level]
}

/// Construit une requête **sendKey** : `27 <level+1> <keyHi> <keyLo>`.
///
/// `level` est le **même** niveau impair que [`request_seed`] ; la sous-fonction
/// émise est `level + 1` (paire). La clé 16 bits part en **gros-boutiste**
/// (`high, low`, gocan — docs/SECKEY.md §1).
pub fn send_key(level: u8, key: u16) -> Vec<u8> {
    let [hi, lo] = key.to_be_bytes();
    vec![SECURITY_ACCESS, level.wrapping_add(1), hi, lo]
}

/// Analyse la réponse à une **requestSeed** `27 <level>`.
///
/// Positif attendu : `67 <level> <seedHi> <seedLo>`. Graine `0x0000` =>
/// [`SeedOutcome::AlreadyUnlocked`]. Une réponse négative `7F 27 <nrc>` devient
/// [`SecAccessError::Negative`] (le client cartographie ensuite les NRC de
/// verrouillage en [`crate::UnlockOutcome`]).
pub fn parse_seed(resp: &[u8], level: u8) -> Result<SeedOutcome, SecAccessError> {
    if let Some(err) = parse_negative(resp) {
        return Err(err);
    }
    if resp.len() < 4 {
        return Err(SecAccessError::Malformed(Malformed::SeedTooShort {
            len: resp.len(),
        }));
    }
    // Graine supposée 2 octets (Trionic 8, cœur KWP2000) mais NON confirmée sur
    // l'EDC16C39 diesel (TODO(verify-on-car), docs/SECKEY.md §3). Tant que la
    // taille réelle n'est pas prouvée câble en main, on REFUSE une réponse plus
    // longue plutôt que de lire en aveugle resp[2..4] : calculer la clé sur une
    // graine tronquée l'enverrait fausse et gaspillerait un des ~3 essais du
    // module. L'échec tombe ici, AVANT toute sendKey.
    if resp.len() > 4 {
        return Err(SecAccessError::Malformed(Malformed::SeedUnexpectedLength {
            len: resp.len(),
        }));
    }
    if resp[0] != SECURITY_ACCESS_POSITIVE {
        return Err(SecAccessError::Unexpected {
            expected: SECURITY_ACCESS_POSITIVE,
            got: resp.to_vec(),
        });
    }
    if resp[1] != level {
        return Err(SecAccessError::SubFunction {
            got: resp[1],
            expected: level,
        });
    }
    let seed = u16::from_be_bytes([resp[2], resp[3]]);
    if seed == 0 {
        Ok(SeedOutcome::AlreadyUnlocked)
    } else {
        Ok(SeedOutcome::Seed(seed))
    }
}

/// Analyse la réponse à une **sendKey** `27 <level+1> …`.
///
/// Succès si `67 <level+1>`. Une réponse négative `7F 27 <nrc>` devient
/// [`SecAccessError::Negative`] (notamment `0x35` invalidKey).
pub fn parse_key(resp: &[u8], level: u8) -> Result<(), SecAccessError> {
    if let Some(err) = parse_negative(resp) {
        return Err(err);
    }
    if resp.len() < 2 {
        return Err(SecAccessError::Malformed(Malformed::KeyTooShort {
            len: resp.len(),
        }));
    }
    if resp[0] != SECURITY_ACCESS_POSITIVE {
        return Err(SecAccessError::Unexpected {
            expected: SECURITY_ACCESS_POSITIVE,
            got: resp.to_vec(),
        });
    }
    let expected = level.wrapping_add(1);
    if resp[1] != expected {
        return Err(SecAccessError::SubFunction {
            got: resp[1],
            expected,
        });
    }
    Ok(())
}

/// Si `resp` est une réponse négative `7F 27 <nrc>`, renvoie l'erreur
/// correspondante ; sinon `None` (réponse à analyser comme positive).
///
/// Un `7F <autre sid> …` est signalé comme [`SecAccessError::Unexpected`] : on
/// n'attend une négative que pour 0x27. (Le `7F 27 78` responsePending est déjà
/// absorbé en amont par [`sk_gmlan::GmlanClient::request`] ; il n'arrive pas
/// ici.)
fn parse_negative(resp: &[u8]) -> Option<SecAccessError> {
    if resp.first() != Some(&NEGATIVE) {
        return None;
    }
    if resp.len() < 3 {
        return Some(SecAccessError::Malformed(Malformed::NegativeTooShort {
            len: resp.len(),
        }));
    }
    if resp[1] != SECURITY_ACCESS {
        return Some(SecAccessError::Unexpected {
            expected: SECURITY_ACCESS,
            got: resp.to_vec(),
        });
    }
    Some(SecAccessError::Negative {
        nrc: Nrc::from_u8(resp[2]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_seed_bytes() {
        // requestSeed niveau 0x01 → 27 01.
        assert_eq!(request_seed(0x01), vec![0x27, 0x01]);
        assert_eq!(request_seed(0xFB), vec![0x27, 0xFB]);
    }

    #[test]
    fn send_key_bytes_big_endian() {
        // sendKey niveau 0x01 → 27 02 <hi> <lo>, clé en gros-boutiste.
        assert_eq!(send_key(0x01, 0xBEEF), vec![0x27, 0x02, 0xBE, 0xEF]);
        // Niveau 0xFD → sous-fonction 0xFE.
        assert_eq!(send_key(0xFD, 0x0102), vec![0x27, 0xFE, 0x01, 0x02]);
    }

    #[test]
    fn parse_seed_positive() {
        // 67 01 12 34 → graine 0x1234.
        assert_eq!(
            parse_seed(&[0x67, 0x01, 0x12, 0x34], 0x01).unwrap(),
            SeedOutcome::Seed(0x1234)
        );
    }

    #[test]
    fn parse_seed_zero_is_already_unlocked() {
        assert_eq!(
            parse_seed(&[0x67, 0x01, 0x00, 0x00], 0x01).unwrap(),
            SeedOutcome::AlreadyUnlocked
        );
    }

    #[test]
    fn parse_seed_negative_nrc() {
        // 7F 27 37 requiredTimeDelayNotExpired.
        match parse_seed(&[0x7F, 0x27, 0x37], 0x01).unwrap_err() {
            SecAccessError::Negative { nrc } => {
                assert_eq!(nrc, Nrc::RequiredTimeDelayNotExpired);
                assert_eq!(nrc.code(), 0x37);
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn parse_seed_subfunction_mismatch() {
        // Réponse pour un autre niveau que demandé.
        match parse_seed(&[0x67, 0xFB, 0x12, 0x34], 0x01).unwrap_err() {
            SecAccessError::SubFunction { got, expected } => {
                assert_eq!((got, expected), (0xFB, 0x01));
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn parse_seed_truncated() {
        match parse_seed(&[0x67, 0x01], 0x01).unwrap_err() {
            SecAccessError::Malformed(Malformed::SeedTooShort { len }) => assert_eq!(len, 2),
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn parse_seed_too_long_is_rejected() {
        // 67 01 12 34 56 : graine de plus de 2 octets (taille non confirmée sur
        // l'EDC16C39) → refus, pas de lecture tronquée en aveugle.
        match parse_seed(&[0x67, 0x01, 0x12, 0x34, 0x56], 0x01).unwrap_err() {
            SecAccessError::Malformed(Malformed::SeedUnexpectedLength { len }) => {
                assert_eq!(len, 5)
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn parse_key_positive() {
        // 67 02 = succès pour le niveau 0x01.
        assert!(parse_key(&[0x67, 0x02], 0x01).is_ok());
    }

    #[test]
    fn parse_key_invalid_key_nrc() {
        match parse_key(&[0x7F, 0x27, 0x35], 0x01).unwrap_err() {
            SecAccessError::Negative { nrc } => assert_eq!(nrc, Nrc::InvalidKey),
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn parse_key_subfunction_mismatch() {
        // 67 04 reçu alors qu'on attendait 02.
        match parse_key(&[0x67, 0x04], 0x01).unwrap_err() {
            SecAccessError::SubFunction { got, expected } => {
                assert_eq!((got, expected), (0x04, 0x02));
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn parse_negative_wrong_sid_is_unexpected() {
        // 7F 10 11 : négative pour un autre service → inattendu, pas Negative.
        match parse_seed(&[0x7F, 0x10, 0x11], 0x01).unwrap_err() {
            SecAccessError::Unexpected { expected, .. } => assert_eq!(expected, 0x27),
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn parse_negative_truncated() {
        match parse_key(&[0x7F], 0x01).unwrap_err() {
            SecAccessError::Malformed(Malformed::NegativeTooShort { len }) => assert_eq!(len, 1),
            e => panic!("{e:?}"),
        }
    }
}
