// SPDX-License-Identifier: AGPL-3.0-only
//! Requêtes et réponses GMLAN (GMW3110), en fonctions pures.
//!
//! Les fonctions `parse_*` prennent la réponse complète (SID compris) et
//! retournent [`GmlanError::Negative`] si le calculateur a répondu `7F`.
//!
//! Sources des formats : liste de services publique Scapy `gm/gmlan.py`
//! (GPL-2.0, **faits seulement**) et roffe/gocan (MIT), via
//! docs/PHASE-0-RECHERCHE.md. Les points non confirmés câble en main sont
//! marqués `TODO(verify-on-car)`.

use crate::dtc::GmlanDtc;
use crate::nrc::Nrc;
use crate::sid;
use crate::{Field, GmlanError, Malformed, Result};

/// Vérifie qu'une réponse correspond au service `req_sid` et retourne la
/// charge utile après le SID positif (`req_sid + 0x40`).
pub fn check_response(resp: &[u8], req_sid: u8) -> Result<&[u8]> {
    match resp {
        [] => Err(GmlanError::Malformed(Malformed::EmptyResponse)),
        [sid::NEGATIVE_RESPONSE, s, nrc, ..] if *s == req_sid => Err(GmlanError::Negative {
            sid: req_sid,
            nrc: Nrc::from_u8(*nrc),
        }),
        [first, rest @ ..] if *first == req_sid.wrapping_add(sid::POSITIVE_OFFSET) => Ok(rest),
        _ => Err(GmlanError::UnexpectedResponse {
            expected: req_sid.wrapping_add(sid::POSITIVE_OFFSET),
            got: resp.to_vec(),
        }),
    }
}

/// Vrai si `resp` est `7F <req_sid> 78` (responsePending).
pub fn is_response_pending(resp: &[u8], req_sid: u8) -> bool {
    matches!(resp, [sid::NEGATIVE_RESPONSE, s, 0x78, ..] if *s == req_sid)
}

fn need(payload: &[u8], n: usize, field: Field) -> Result<()> {
    if payload.len() < n {
        Err(GmlanError::Malformed(Malformed::TooShort {
            field,
            len: payload.len(),
            min: n,
        }))
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 0x3E TesterPresent
// ---------------------------------------------------------------------------

/// Requête TesterPresent. En GMLAN, le service n'a pas de sous-fonction : la
/// charge utile est le seul octet `3E` (fonctionnel : `0x101 : FE 01 3E`,
/// docs/PHASE-0-RECHERCHE.md, roffe/gocan). Réponse positive : `7E`.
pub fn request_tester_present() -> Vec<u8> {
    vec![sid::TESTER_PRESENT]
}

pub fn parse_tester_present(resp: &[u8]) -> Result<()> {
    check_response(resp, sid::TESTER_PRESENT).map(|_| ())
}

// ---------------------------------------------------------------------------
// 0x1A ReadDataByIdentifier (DID 1 octet)
// ---------------------------------------------------------------------------

/// Quelques DID GMLAN utilisés pour l'identification.
///
/// Source : liste Scapy `gm/gmlan.py` (GPL-2.0, faits seulement) et
/// TrionicCANLib. Seul [`did::VIN`] (0x90) est réutilisé ici ; les autres
/// sont des valeurs courantes à confirmer câble en main (`TODO(verify-on-car)`
/// pour leur prise en charge par l'EDC16C39 diesel).
pub mod did {
    /// Numéro d'identification du véhicule (VIN).
    pub const VIN: u8 = 0x90;
    /// Numéro de pièce / référence système. `TODO(verify-on-car)`.
    pub const SYSTEM_PART_NUMBER: u8 = 0x92;
    /// Nom / identifiant du système. `TODO(verify-on-car)`.
    pub const SYSTEM_NAME: u8 = 0x97;
    /// Date de programmation. `TODO(verify-on-car)`.
    pub const PROGRAMMING_DATE: u8 = 0x99;
}

/// Requête `1A <DID>` (DID sur 1 octet). Réponse positive : `5A <DID> …`.
pub fn request_read_did(did: u8) -> Vec<u8> {
    vec![sid::READ_DATA_BY_IDENTIFIER, did]
}

/// Analyse une réponse `5A <DID> <octets>` et renvoie les octets bruts.
///
/// Les octets sont rendus tels quels : l'interprétation (VIN ASCII,
/// références calculateur…) appartient aux couches supérieures / aux
/// définitions issues des captures.
pub fn parse_read_did(resp: &[u8], did: u8) -> Result<Vec<u8>> {
    let p = check_response(resp, sid::READ_DATA_BY_IDENTIFIER)?;
    need(p, 1, Field::DidIdentifier)?;
    if p[0] != did {
        return Err(GmlanError::Malformed(Malformed::DidMismatch {
            got: p[0],
            expected: did,
        }));
    }
    Ok(p[1..].to_vec())
}

// ---------------------------------------------------------------------------
// 0x22 ReadDataByParameterIdentifier (PID 2 octets)
// ---------------------------------------------------------------------------

/// Requête `22 <PID hi> <PID lo> …` (PID sur 2 octets, un ou plusieurs).
/// Réponse positive : `62 <PID hi> <PID lo> <valeur> …`.
pub fn request_read_pids(pids: &[u16]) -> Result<Vec<u8>> {
    if pids.is_empty() {
        return Err(GmlanError::Malformed(Malformed::NoPid));
    }
    let mut out = Vec::with_capacity(1 + 2 * pids.len());
    out.push(sid::READ_DATA_BY_PARAMETER_IDENTIFIER);
    for p in pids {
        out.extend_from_slice(&p.to_be_bytes());
    }
    Ok(out)
}

/// Raccourci pour un seul PID.
pub fn request_read_pid(pid: u16) -> Vec<u8> {
    request_read_pids(&[pid]).expect("single PID slice is never empty")
}

/// Découpe une réponse `62` contenant un ou plusieurs PID.
///
/// La réponse ne porte pas la longueur de chaque valeur : il faut la fournir
/// (`Some(n)`). `None` signifie « tout le reste » et n'est permis que pour le
/// dernier PID. `TODO(verify-on-car)` : longueurs réelles des PID Saab.
pub fn parse_read_pids(resp: &[u8], specs: &[(u16, Option<usize>)]) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut p = check_response(resp, sid::READ_DATA_BY_PARAMETER_IDENTIFIER)?;
    let mut out = Vec::with_capacity(specs.len());
    for (i, (pid, len)) in specs.iter().enumerate() {
        need(p, 2, Field::PidIdentifier)?;
        let got = u16::from_be_bytes([p[0], p[1]]);
        if got != *pid {
            return Err(GmlanError::Malformed(Malformed::PidMismatch {
                got,
                expected: *pid,
            }));
        }
        p = &p[2..];
        let n = match len {
            Some(n) => *n,
            None if i + 1 == specs.len() => p.len(),
            None => return Err(GmlanError::Malformed(Malformed::UnknownLengthNotLast)),
        };
        need(p, n, Field::PidValue)?;
        out.push((*pid, p[..n].to_vec()));
        p = &p[n..];
    }
    if !p.is_empty() {
        return Err(GmlanError::Malformed(Malformed::TrailingBytes {
            len: p.len(),
        }));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 0xA9 ReadDiagnosticInformation (défauts)
// ---------------------------------------------------------------------------

/// Sous-fonction « readStatusOfDTCByStatusMask » de `0xA9`.
///
/// Source : liste Scapy `gm/gmlan.py` (GPL-2.0, faits seulement). La valeur
/// 0x80 et la disposition exacte de la réponse sont `TODO(verify-on-car)`.
pub const READ_STATUS_OF_DTC_BY_STATUS_MASK: u8 = 0x80;

/// Requête `A9 80 <masque d'état>` : lire les DTC dont l'octet d'état croise
/// `status_mask`. Réponse positive : `E9 80 (<code hi> <code lo> <FTB>
/// <état>)*`.
pub fn request_read_dtc_by_status_mask(status_mask: u8) -> Vec<u8> {
    vec![
        sid::READ_DIAGNOSTIC_INFORMATION,
        READ_STATUS_OF_DTC_BY_STATUS_MASK,
        status_mask,
    ]
}

/// Réponse à `A9 80` : liste de DTC GMLAN (4 octets chacun).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtcList {
    /// Sous-fonction renvoyée en écho.
    pub subfunction: u8,
    pub dtcs: Vec<GmlanDtc>,
}

/// Analyse une réponse `E9 <sous-fonction> (code hi, code lo, FTB, état)*`.
///
/// `TODO(verify-on-car)` : présence et position exactes de l'écho de
/// sous-fonction, et éventuel octet d'« availability mask » (non supposé ici).
pub fn parse_read_dtc_by_status_mask(resp: &[u8]) -> Result<DtcList> {
    let p = check_response(resp, sid::READ_DIAGNOSTIC_INFORMATION)?;
    need(p, 1, Field::ReadDiagnosticInformation)?;
    let subfunction = p[0];
    if subfunction != READ_STATUS_OF_DTC_BY_STATUS_MASK {
        return Err(GmlanError::Malformed(Malformed::SubFunction {
            got: subfunction,
            expected: READ_STATUS_OF_DTC_BY_STATUS_MASK,
        }));
    }
    let records = &p[1..];
    if records.len() % 4 != 0 {
        return Err(GmlanError::Malformed(Malformed::DtcListLength {
            len: records.len(),
        }));
    }
    Ok(DtcList {
        subfunction,
        dtcs: records
            .chunks_exact(4)
            .map(|c| GmlanDtc::from_bytes([c[0], c[1], c[2], c[3]]))
            .collect(),
    })
}

// ---------------------------------------------------------------------------
// 0xAA ReadDataByPacketIdentifier (DPID)
// ---------------------------------------------------------------------------

/// Modes de transmission du service `0xAA` (octet après le SID).
///
/// `TODO(verify-on-car)` : valeurs issues de la description publique de
/// GMW3110 (liste Scapy `gm/gmlan.py`, faits seulement), **à confirmer** car
/// les sources divergent sur la numérotation exacte.
pub mod dpid_mode {
    /// Arrêter l'envoi périodique des DPID.
    pub const STOP_SENDING: u8 = 0x00;
    /// Envoyer une seule réponse.
    pub const SEND_ONE_RESPONSE: u8 = 0x01;
    /// Envoi périodique lent.
    pub const SEND_AT_SLOW_RATE: u8 = 0x02;
    /// Envoi périodique moyen.
    pub const SEND_AT_MEDIUM_RATE: u8 = 0x03;
    /// Envoi périodique rapide.
    pub const SEND_AT_FAST_RATE: u8 = 0x04;
}

/// Requête `AA <mode> <DPID…>` (DPID sur 1 octet chacun). Réponse positive
/// (accusé USDT) : `EA …`.
///
/// **Important** : les valeurs demandées n'arrivent **pas** dans cet accusé
/// mais dans le flux **UUDT** (identifiants 0x5xx), non segmenté et non traité
/// par ce module. `TODO(verify-on-car)` : écoute du flux UUDT.
pub fn request_read_dpid(mode: u8, dpids: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + dpids.len());
    out.push(sid::READ_DATA_BY_PACKET_IDENTIFIER);
    out.push(mode);
    out.extend_from_slice(dpids);
    out
}

/// Analyse l'accusé USDT `EA …` et renvoie ses octets bruts (souvent vides).
pub fn parse_read_dpid(resp: &[u8]) -> Result<Vec<u8>> {
    let p = check_response(resp, sid::READ_DATA_BY_PACKET_IDENTIFIER)?;
    Ok(p.to_vec())
}

// ---------------------------------------------------------------------------
// 0x10 InitiateDiagnosticOperation  (contrôle de session, effet bus temporaire)
// ---------------------------------------------------------------------------

/// Niveaux de `0x10` InitiateDiagnosticOperation.
///
/// `TODO(verify-on-car)` : valeurs issues de la liste Scapy `gm/gmlan.py`
/// (faits seulement). Ces niveaux n'écrivent rien de persistant, mais ce ne
/// sont **pas** des lectures : ils influent, de façon temporaire et réversible
/// (annulée par `20` ou le cycle de contact), sur l'émission des messages
/// normaux et des DTC des modules visés.
pub mod diag_operation {
    /// Désactiver tous les DTC.
    pub const DISABLE_ALL_DTCS: u8 = 0x02;
    /// Activer les DTC et couper la communication normale.
    pub const ENABLE_DTCS_AND_DISABLE_NORMAL_COMMUNICATION: u8 = 0x03;
    /// Réveiller les liens (wake up links).
    pub const WAKE_UP_LINKS: u8 = 0x04;
}

/// Vrai si `level` est sûr à **diffuser** sur l'adresse fonctionnelle GMLAN
/// (0x101, [`crate::addr::FUNCTIONAL_REQUEST`]) : il ne coupe pas le trafic
/// normal et ne désactive pas les DTC sur l'ensemble des modules du bus.
///
/// Liste d'autorisation (allowlist), posture défensive : seul
/// [`diag_operation::WAKE_UP_LINKS`] (0x04, réveil des liens — réversible, sans
/// coupure de communication) est considéré sûr en diffusion.
/// [`diag_operation::DISABLE_ALL_DTCS`] (0x02) et
/// [`diag_operation::ENABLE_DTCS_AND_DISABLE_NORMAL_COMMUNICATION`] (0x03) ont
/// un effet temps réel sur le bus et ne doivent pas être diffusés ; tout niveau
/// inconnu est refusé en diffusion par défaut.
///
/// Source des niveaux : liste Scapy `gm/gmlan.py` (faits seulement). Le
/// caractère diffusable de chaque niveau reste `TODO(verify-on-car)`.
pub fn diag_level_broadcast_safe(level: u8) -> bool {
    matches!(level, diag_operation::WAKE_UP_LINKS)
}

/// Requête `10 <niveau>`. Réponse positive : `50 …`.
pub fn request_initiate_diagnostic_operation(level: u8) -> Vec<u8> {
    vec![sid::INITIATE_DIAGNOSTIC_OPERATION, level]
}

pub fn parse_initiate_diagnostic_operation(resp: &[u8]) -> Result<()> {
    check_response(resp, sid::INITIATE_DIAGNOSTIC_OPERATION).map(|_| ())
}

// ---------------------------------------------------------------------------
// 0x20 ReturnToNormalMode  (annule un mode de diagnostic ; effet bus réversible)
// ---------------------------------------------------------------------------

/// Requête `20` (sans paramètre). Réponse positive : `60`.
pub fn request_return_to_normal_mode() -> Vec<u8> {
    vec![sid::RETURN_TO_NORMAL_MODE]
}

pub fn parse_return_to_normal_mode(resp: &[u8]) -> Result<()> {
    check_response(resp, sid::RETURN_TO_NORMAL_MODE).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dtc::{Dtc, DtcStatus};

    #[test]
    fn negative_and_pending() {
        let err = parse_tester_present(&[0x7F, 0x3E, 0x22]).unwrap_err();
        match err {
            GmlanError::Negative { sid, nrc } => {
                assert_eq!(sid, 0x3E);
                assert_eq!(nrc, Nrc::ConditionsNotCorrect);
            }
            e => panic!("{e:?}"),
        }
        // 7F d'un autre service : réponse inattendue.
        assert!(matches!(
            parse_tester_present(&[0x7F, 0x1A, 0x31]),
            Err(GmlanError::UnexpectedResponse { .. })
        ));
        assert!(is_response_pending(&[0x7F, 0x1A, 0x78], 0x1A));
        assert!(!is_response_pending(&[0x7F, 0x1A, 0x78], 0x3E));
        assert!(!is_response_pending(&[0x7F, 0x1A, 0x22], 0x1A));
        assert!(matches!(
            parse_tester_present(&[]),
            Err(GmlanError::Malformed(Malformed::EmptyResponse))
        ));
    }

    #[test]
    fn tester_present() {
        assert_eq!(request_tester_present(), vec![0x3E]);
        parse_tester_present(&[0x7E]).unwrap();
        parse_tester_present(&[0x7E, 0x00]).unwrap();
    }

    #[test]
    fn read_did_vin() {
        assert_eq!(request_read_did(did::VIN), vec![0x1A, 0x90]);
        let mut resp = vec![0x5A, 0x90];
        resp.extend_from_slice(b"BK3SIM0000TEST001");
        assert_eq!(
            parse_read_did(&resp, did::VIN).unwrap(),
            b"BK3SIM0000TEST001".to_vec()
        );
        // DID renvoyé différent de celui demandé.
        assert!(matches!(
            parse_read_did(&[0x5A, 0x92, 0x01], did::VIN),
            Err(GmlanError::Malformed(Malformed::DidMismatch {
                got: 0x92,
                expected: 0x90
            }))
        ));
        // Réponse tronquée (pas de DID).
        assert!(parse_read_did(&[0x5A], did::VIN).is_err());
    }

    #[test]
    fn read_pids() {
        assert_eq!(request_read_pid(0x1234), vec![0x22, 0x12, 0x34]);
        assert_eq!(
            request_read_pids(&[0x1234, 0x5678]).unwrap(),
            vec![0x22, 0x12, 0x34, 0x56, 0x78]
        );
        assert!(request_read_pids(&[]).is_err());

        let multi = [0x62, 0x12, 0x34, 0xAA, 0xBB, 0x56, 0x78, 0x01, 0x02, 0x03];
        let v = parse_read_pids(&multi, &[(0x1234, Some(2)), (0x5678, None)]).unwrap();
        assert_eq!(v, vec![(0x1234, vec![0xAA, 0xBB]), (0x5678, vec![1, 2, 3])]);
        // Longueur inconnue autorisée pour le dernier seulement.
        assert!(parse_read_pids(&multi, &[(0x1234, None), (0x5678, None)]).is_err());
        // PID inattendu.
        assert!(matches!(
            parse_read_pids(&[0x62, 0x99, 0x99, 0x01], &[(0x1234, Some(1))]),
            Err(GmlanError::Malformed(Malformed::PidMismatch { .. }))
        ));

        // Valeur tronquée : spec Some(2) mais un seul octet de valeur après le
        // PID → TooShort sur le champ PidValue.
        assert!(matches!(
            parse_read_pids(&[0x62, 0x12, 0x34, 0xAA], &[(0x1234, Some(2))]),
            Err(GmlanError::Malformed(Malformed::TooShort {
                field: Field::PidValue,
                len: 1,
                min: 2,
            }))
        ));

        // Octets en trop après le dernier PID à longueur connue → TrailingBytes.
        assert!(matches!(
            parse_read_pids(&[0x62, 0x12, 0x34, 0xAA, 0xBB, 0xCC], &[(0x1234, Some(2))]),
            Err(GmlanError::Malformed(Malformed::TrailingBytes { len: 1 }))
        ));
    }

    #[test]
    fn dtc_by_status_mask() {
        assert_eq!(
            request_read_dtc_by_status_mask(0xFF),
            vec![0xA9, 0x80, 0xFF]
        );
        // E9 80 + 2 DTC de 4 octets.
        let resp = [
            0xE9, 0x80, //
            0x01, 0x01, 0x00, 0x09, // P0101-00, testFailed|confirmed
            0x41, 0x23, 0x04, 0x24, // C0123-04, pending|failedSinceLastClear
        ];
        let l = parse_read_dtc_by_status_mask(&resp).unwrap();
        assert_eq!(l.subfunction, 0x80);
        assert_eq!(l.dtcs.len(), 2);
        assert_eq!(l.dtcs[0].code, Dtc(0x0101));
        assert_eq!(l.dtcs[0].failure_type, 0x00);
        assert_eq!(l.dtcs[0].code_text(), "P0101-00");
        assert_eq!(l.dtcs[0].status, DtcStatus(0x09));
        assert!(l.dtcs[0].status.is_active());
        assert_eq!(l.dtcs[1].code_text(), "C0123-04");
        assert_eq!(l.dtcs[1].raw_hex(), "4123 04 24");

        // Aucun défaut.
        let empty = parse_read_dtc_by_status_mask(&[0xE9, 0x80]).unwrap();
        assert!(empty.dtcs.is_empty());
        // Liste tronquée (pas un multiple de 4).
        assert!(parse_read_dtc_by_status_mask(&[0xE9, 0x80, 0x01, 0x01]).is_err());
        // Mauvaise sous-fonction.
        assert!(matches!(
            parse_read_dtc_by_status_mask(&[0xE9, 0x81]),
            Err(GmlanError::Malformed(Malformed::SubFunction { .. }))
        ));
    }

    #[test]
    fn read_dpid() {
        assert_eq!(
            request_read_dpid(dpid_mode::SEND_ONE_RESPONSE, &[0x40, 0x41]),
            vec![0xAA, 0x01, 0x40, 0x41]
        );
        assert_eq!(
            request_read_dpid(dpid_mode::STOP_SENDING, &[]),
            vec![0xAA, 0x00]
        );
        assert_eq!(parse_read_dpid(&[0xEA]).unwrap(), Vec::<u8>::new());
        assert!(matches!(
            parse_read_dpid(&[0x7F, 0xAA, 0x31]),
            Err(GmlanError::Negative { .. })
        ));
    }

    #[test]
    fn session_control() {
        assert_eq!(
            request_initiate_diagnostic_operation(diag_operation::DISABLE_ALL_DTCS),
            vec![0x10, 0x02]
        );
        parse_initiate_diagnostic_operation(&[0x50, 0x02]).unwrap();
        assert_eq!(request_return_to_normal_mode(), vec![0x20]);
        parse_return_to_normal_mode(&[0x60]).unwrap();
        assert!(matches!(
            parse_return_to_normal_mode(&[0x7F, 0x20, 0x22]),
            Err(GmlanError::Negative { .. })
        ));
    }

    #[test]
    fn diag_level_broadcast_classification() {
        // Seul le réveil des liens est sûr en diffusion.
        assert!(diag_level_broadcast_safe(diag_operation::WAKE_UP_LINKS));
        // Désactivations : jamais en diffusion.
        assert!(!diag_level_broadcast_safe(diag_operation::DISABLE_ALL_DTCS));
        assert!(!diag_level_broadcast_safe(
            diag_operation::ENABLE_DTCS_AND_DISABLE_NORMAL_COMMUNICATION
        ));
        // Niveau inconnu : refusé en diffusion par défaut (allowlist).
        assert!(!diag_level_broadcast_safe(0x55));
    }
}
