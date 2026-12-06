// SPDX-License-Identifier: AGPL-3.0-only
//! La requête d'**effacement des défauts** GMLAN, en fonctions pures (octets
//! en entrée, structure en sortie), à la manière de `sk_gmlan::services`.
//!
//! Ces fonctions vivent dans `sk-write` et **non** dans `sk-gmlan` : cette
//! dernière reste strictement lecture seule (CLAUDE.md, « garde lecture
//! seule »). On n'y ajoute aucun constructeur d'écriture ; l'émission se fait
//! via [`sk_gmlan::GmlanClient::request`], qui envoie des octets quelconques.
//!
//! # Choix du service : GMLAN 0x04, pas KWP 0x14
//!
//! Deux candidats existent pour effacer les défauts sur l'EDC16C39 :
//! - **GMLAN** `0x04` ClearDiagnosticInformation (réponse positive `0x44`) ;
//! - **KWP2000** `0x14` clearDiagnosticInformation (cœur Bosch de l'EDC16).
//!
//! saabkit vise GMLAN sur 0x7E0/0x7E8 comme le Trionic 8 (décision de
//! conception, docs/EDC16.md) ; on émet donc `0x04`. Le repli KWP `0x14` est
//! documenté mais **non codé** : il sera ajouté si la voiture répond en KWP
//! (`TODO(verify-on-car)`).
//!
//! Sources du SID : la liste de services GMLAN publique (Scapy `gm/gmlan.py`,
//! GPL-2.0, **faits seulement**) cite `0x04` parmi les services GMLAN
//! (docs/PHASE-0-RECHERCHE.md §1) ; le tableau « Services par usage » de
//! docs/EDC16.md donne « Défauts … GMLAN : `A9`/`A2`, `04` clear ». Le
//! décalage réponse positive = SID + 0x40 est la convention UDS/GMLAN déjà
//! retenue par `sk_gmlan` (`sid::POSITIVE_OFFSET`).

use sk_gmlan::services::check_response;
use sk_gmlan::Result as GmlanResult;

/// SID GMLAN ClearDiagnosticInformation.
///
/// Source : liste de services GMLAN publique (Scapy `gm/gmlan.py`, GPL-2.0,
/// faits seulement ; docs/PHASE-0-RECHERCHE.md) et docs/EDC16.md.
/// `TODO(verify-on-car)` : SID exact pour l'EDC16C39 du 9440 (câble en main).
pub const CLEAR_DIAGNOSTIC_INFORMATION: u8 = 0x04;

/// Réponse positive attendue : `0x04 + 0x40`.
pub const CLEAR_POSITIVE_RESPONSE: u8 = 0x44;

/// Construit la requête d'effacement des défauts : `[0x04]`.
///
/// On envoie le SID seul (effacement global). GMW3110 peut, selon les
/// modules, admettre un sélecteur de groupe/mémoire après le SID : cette
/// paramétrisation exacte est `TODO(verify-on-car)` et n'est **pas** supposée
/// ici (on n'invente pas d'octet non confirmé). La norme GMW3110 étant
/// payante, le format précis sera figé sur capture Tech2Win (phase 4).
pub fn request_clear_diagnostic_information() -> Vec<u8> {
    vec![CLEAR_DIAGNOSTIC_INFORMATION]
}

/// Vérifie la réponse à l'effacement : positive (`0x44`) → `Ok(())`, sinon
/// [`sk_gmlan::GmlanError::Negative`] (NRC) ou
/// [`sk_gmlan::GmlanError::UnexpectedResponse`] / `Malformed`.
///
/// Réutilise [`sk_gmlan::services::check_response`] : même traitement des
/// `7F <sid> <nrc>` et des réponses tronquées que les lectures, sans dupliquer
/// la logique NRC ni écrire quoi que ce soit dans sk-gmlan.
pub fn parse_clear_response(resp: &[u8]) -> GmlanResult<()> {
    check_response(resp, CLEAR_DIAGNOSTIC_INFORMATION).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sk_gmlan::{GmlanError, Malformed, Nrc};

    #[test]
    fn request_is_single_sid_byte() {
        assert_eq!(request_clear_diagnostic_information(), vec![0x04]);
    }

    #[test]
    fn positive_response_is_accepted() {
        parse_clear_response(&[CLEAR_POSITIVE_RESPONSE]).unwrap();
        // D'éventuels octets après le 0x44 (écho) ne gênent pas.
        parse_clear_response(&[0x44, 0x00]).unwrap();
    }

    #[test]
    fn negative_response_is_reported_as_nrc() {
        // 7F 04 22 : conditionsNotCorrect (p. ex. moteur tournant).
        match parse_clear_response(&[0x7F, 0x04, 0x22]).unwrap_err() {
            GmlanError::Negative { sid, nrc } => {
                assert_eq!(sid, 0x04);
                assert_eq!(nrc, Nrc::ConditionsNotCorrect);
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn unexpected_and_truncated_do_not_panic() {
        // Réponse d'un autre service.
        assert!(matches!(
            parse_clear_response(&[0x50, 0x01]),
            Err(GmlanError::UnexpectedResponse { .. })
        ));
        // Réponse vide.
        assert!(matches!(
            parse_clear_response(&[]),
            Err(GmlanError::Malformed(Malformed::EmptyResponse))
        ));
        // 7F tronqué (pas d'octet NRC) : capté sans panique.
        assert!(matches!(
            parse_clear_response(&[0x7F, 0x04]),
            Err(GmlanError::UnexpectedResponse { .. })
        ));
    }
}
