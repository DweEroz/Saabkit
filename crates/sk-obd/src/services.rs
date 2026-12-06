// SPDX-License-Identifier: AGPL-3.0-only
//! Requêtes et réponses OBD-II (SAE J1979 / ISO 15031-5), en fonctions pures.
//!
//! Les fonctions `parse_*` prennent la réponse complète (mode compris) et
//! retournent [`ObdError::Negative`] si le calculateur a répondu `7F`.
//!
//! Sources des formats et formules : SAE J1979 / ISO 15031-5 et les tables
//! OBD-II publiques (documentation du jeu de PID standard). Les points dont le
//! support réel par le calculateur Z19DTH est inconnu sont marqués
//! `TODO(verify-on-car)`.

use crate::dtc::ObdDtc;
use crate::{mode, Field, Malformed, ObdError, Result};

/// Vérifie qu'une réponse correspond au `req_mode` et retourne la charge utile
/// après le mode de réponse positif (`req_mode + 0x40`).
pub fn check_response(resp: &[u8], req_mode: u8) -> Result<&[u8]> {
    match resp {
        [] => Err(ObdError::Malformed(Malformed::EmptyResponse)),
        [mode::NEGATIVE_RESPONSE, m, nrc, ..] if *m == req_mode => Err(ObdError::Negative {
            mode: req_mode,
            nrc: *nrc,
        }),
        [first, rest @ ..] if *first == req_mode.wrapping_add(mode::POSITIVE_OFFSET) => Ok(rest),
        _ => Err(ObdError::UnexpectedResponse {
            expected: req_mode.wrapping_add(mode::POSITIVE_OFFSET),
            got: resp.to_vec(),
        }),
    }
}

/// Vrai si `resp` est `7F <req_mode> 78` (responsePending).
pub fn is_response_pending(resp: &[u8], req_mode: u8) -> bool {
    matches!(resp, [mode::NEGATIVE_RESPONSE, m, crate::nrc::RESPONSE_PENDING, ..] if *m == req_mode)
}

fn need(payload: &[u8], n: usize, field: Field) -> Result<()> {
    if payload.len() < n {
        Err(ObdError::Malformed(Malformed::TooShort {
            field,
            len: payload.len(),
            min: n,
        }))
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Mode 0x01 ShowCurrentData
// ---------------------------------------------------------------------------

/// Quelques PID du mode 0x01, avec leur source (SAE J1979 / tables OBD-II
/// publiques). Le support réel par le Z19DTH est `TODO(verify-on-car)` : le
/// PID 0x00 (bitmap) permet de le découvrir sans supposition.
pub mod pid {
    /// 0x00 : bitmap des PID 0x01–0x20 supportés.
    pub const SUPPORTED_01_20: u8 = 0x00;
    /// 0x05 : température du liquide de refroidissement moteur.
    pub const ENGINE_COOLANT_TEMP: u8 = 0x05;
    /// 0x0C : régime moteur.
    pub const ENGINE_RPM: u8 = 0x0C;
    /// 0x0D : vitesse véhicule.
    pub const VEHICLE_SPEED: u8 = 0x0D;
    /// 0x0F : température d'air d'admission.
    pub const INTAKE_AIR_TEMP: u8 = 0x0F;
    /// 0x11 : position du papillon.
    pub const THROTTLE_POSITION: u8 = 0x11;
}

/// Valeur décodée d'un PID du mode 0x01.
///
/// `f32` pour le régime et le papillon (résolution fractionnaire des formules
/// standard). Les octets bruts restent disponibles via [`CurrentData::raw`].
#[derive(Debug, Clone, PartialEq)]
pub enum PidValue {
    /// PID 0x00 (ou 0x20, 0x40…) : liste des PID supportés. `base` est le PID
    /// demandé ; `pids` les numéros de PID marqués supportés par le bitmap.
    SupportedPids { base: u8, pids: Vec<u8> },
    /// PID 0x05 : température liquide de refroidissement, en °C (A − 40).
    CoolantTempC(i16),
    /// PID 0x0C : régime moteur, en tr/min (((A·256)+B) / 4).
    EngineRpm(f32),
    /// PID 0x0D : vitesse véhicule, en km/h (A).
    VehicleSpeedKmh(u8),
    /// PID 0x0F : température d'air d'admission, en °C (A − 40).
    IntakeAirTempC(i16),
    /// PID 0x11 : position du papillon, en % (A · 100 / 255).
    ThrottlePercent(f32),
    /// PID non interprété par cette crate : octets bruts tels quels.
    Raw { pid: u8, bytes: Vec<u8> },
}

/// Résultat typé d'une lecture mode 0x01 : PID, octets bruts, valeur décodée.
#[derive(Debug, Clone, PartialEq)]
pub struct CurrentData {
    pub pid: u8,
    pub raw: Vec<u8>,
    pub value: PidValue,
}

/// Requête `01 <PID>`. Réponse positive : `41 <PID> <données…>`.
pub fn request_current_data(pid: u8) -> Vec<u8> {
    vec![mode::CURRENT_DATA, pid]
}

/// Analyse une réponse `41 <PID> <données…>` et renvoie les **octets bruts**
/// de données (après l'écho du PID).
///
/// L'interprétation (formules) est faite par [`decode_current_data`] ; les
/// octets bruts sont toujours accessibles séparément.
pub fn parse_current_data(resp: &[u8], pid: u8) -> Result<Vec<u8>> {
    let p = check_response(resp, mode::CURRENT_DATA)?;
    need(p, 1, Field::PidIdentifier)?;
    if p[0] != pid {
        return Err(ObdError::Malformed(Malformed::PidMismatch {
            got: p[0],
            expected: pid,
        }));
    }
    Ok(p[1..].to_vec())
}

/// Décode les octets bruts d'un PID du mode 0x01 en [`PidValue`].
///
/// Formules sourcées SAE J1979 / tables OBD-II publiques :
/// - 0x05 ECT = A − 40 °C ;
/// - 0x0C RPM = ((A·256)+B) / 4 tr/min ;
/// - 0x0D vitesse = A km/h ;
/// - 0x0F IAT = A − 40 °C ;
/// - 0x11 papillon = A · 100 / 255 %.
///
/// Un PID non reconnu renvoie [`PidValue::Raw`] (pas d'erreur). Un PID connu
/// mais à réponse trop courte renvoie [`Malformed::TooShort`].
pub fn decode_current_data(pid: u8, raw: &[u8]) -> Result<PidValue> {
    match pid {
        pid::SUPPORTED_01_20 => {
            need(raw, 4, Field::PidValue)?;
            Ok(decode_supported_pids(pid, &raw[..4]))
        }
        pid::ENGINE_COOLANT_TEMP => {
            need(raw, 1, Field::PidValue)?;
            Ok(PidValue::CoolantTempC(raw[0] as i16 - 40))
        }
        pid::ENGINE_RPM => {
            need(raw, 2, Field::PidValue)?;
            let rpm = (raw[0] as f32 * 256.0 + raw[1] as f32) / 4.0;
            Ok(PidValue::EngineRpm(rpm))
        }
        pid::VEHICLE_SPEED => {
            need(raw, 1, Field::PidValue)?;
            Ok(PidValue::VehicleSpeedKmh(raw[0]))
        }
        pid::INTAKE_AIR_TEMP => {
            need(raw, 1, Field::PidValue)?;
            Ok(PidValue::IntakeAirTempC(raw[0] as i16 - 40))
        }
        pid::THROTTLE_POSITION => {
            need(raw, 1, Field::PidValue)?;
            Ok(PidValue::ThrottlePercent(raw[0] as f32 * 100.0 / 255.0))
        }
        _ => Ok(PidValue::Raw {
            pid,
            bytes: raw.to_vec(),
        }),
    }
}

/// Décode un bitmap « PID supportés » (PID 0x00, 0x20, 0x40…).
///
/// Source : SAE J1979 / tables OBD-II publiques. Les 4 octets A..D sont un
/// masque : le bit de poids fort de A correspond au PID `base + 1`, le bit de
/// poids faible de D au PID `base + 0x20`.
fn decode_supported_pids(base: u8, bytes: &[u8]) -> PidValue {
    let mut pids = Vec::new();
    for (i, byte) in bytes.iter().enumerate() {
        for bit in 0..8u8 {
            if byte & (0x80 >> bit) != 0 {
                // Calcul en u16 pour ne pas déborder sur une plage haute
                // (p. ex. base 0xE0) ; un PID tient sur 1 octet, donc on
                // ignore le bit « 0x100 » (marqueur de continuation hors
                // plage) qui ne désigne aucun PID réel.
                let num = u16::from(base) + u16::from(i as u8) * 8 + u16::from(bit) + 1;
                if num <= 0xFF {
                    pids.push(num as u8);
                }
            }
        }
    }
    PidValue::SupportedPids { base, pids }
}

/// Analyse complète d'une réponse mode 0x01 : octets bruts + valeur décodée.
pub fn parse_current_data_value(resp: &[u8], pid: u8) -> Result<CurrentData> {
    let raw = parse_current_data(resp, pid)?;
    let value = decode_current_data(pid, &raw)?;
    Ok(CurrentData { pid, raw, value })
}

// ---------------------------------------------------------------------------
// Mode 0x03 / 0x07 : DTC stockés / en attente
// ---------------------------------------------------------------------------

/// Liste de DTC OBD-II (mode 0x03 ou 0x07).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtcList {
    /// Nombre de DTC annoncé par le premier octet de la réponse (ISO 15765-4).
    /// `TODO(verify-on-car)` : sémantique exacte de ce compteur selon l'ECU ;
    /// l'octet est conservé tel quel, les DTC sont décodés des octets suivants.
    pub reported_count: u8,
    /// DTC décodés.
    pub dtcs: Vec<ObdDtc>,
}

/// Requête `03` (DTC stockés). Réponse positive : `43 <count> (<hi> <lo>)*`.
pub fn request_stored_dtcs() -> Vec<u8> {
    vec![mode::STORED_DTC]
}

/// Requête `07` (DTC en attente). Réponse positive : `47 <count> (<hi> <lo>)*`.
pub fn request_pending_dtcs() -> Vec<u8> {
    vec![mode::PENDING_DTC]
}

/// Analyse une réponse `43 …` (DTC stockés).
pub fn parse_stored_dtcs(resp: &[u8]) -> Result<DtcList> {
    parse_dtc_list(resp, mode::STORED_DTC, Field::StoredDtc)
}

/// Analyse une réponse `47 …` (DTC en attente).
pub fn parse_pending_dtcs(resp: &[u8]) -> Result<DtcList> {
    parse_dtc_list(resp, mode::PENDING_DTC, Field::PendingDtc)
}

/// Format commun aux modes 0x03 et 0x07 sur CAN (ISO 15765-4) : un octet de
/// nombre de DTC, puis des codes de 2 octets. Source : SAE J1979 / ISO 15765-4,
/// tables OBD-II publiques. `TODO(verify-on-car)` : certaines sources décrivent
/// aussi un format **sans** octet de compteur ; on conserve `reported_count`
/// brut et on décode les paires d'octets qui suivent.
fn parse_dtc_list(resp: &[u8], req_mode: u8, field: Field) -> Result<DtcList> {
    let p = check_response(resp, req_mode)?;
    need(p, 1, field)?;
    let reported_count = p[0];
    let records = &p[1..];
    if records.len() % 2 != 0 {
        return Err(ObdError::Malformed(Malformed::DtcListLength {
            len: records.len(),
        }));
    }
    Ok(DtcList {
        reported_count,
        dtcs: records
            .chunks_exact(2)
            .map(|c| ObdDtc::from_bytes([c[0], c[1]]))
            .collect(),
    })
}

// ---------------------------------------------------------------------------
// Mode 0x09 : informations véhicule
// ---------------------------------------------------------------------------

/// Requête `09 <PID>`. Réponse positive : `49 <PID> <NODI> <données…>`.
pub fn request_vehicle_info(pid: u8) -> Vec<u8> {
    vec![mode::VEHICLE_INFO, pid]
}

/// Raccourci : requête VIN (`09 02`).
pub fn request_vin() -> Vec<u8> {
    request_vehicle_info(crate::info_pid::VIN)
}

/// Analyse une réponse mode 0x09 `49 <PID> <NODI> <données…>` et renvoie les
/// **octets de données** (après l'écho du PID et l'octet NODI).
///
/// Source : SAE J1979 / ISO 15031-5. Sur CAN, la réponse porte, après l'écho
/// du PID, un octet NODI (« number of data items ») valant en général 0x01
/// pour le VIN et le nom d'ECU ; il est sauté ici. `TODO(verify-on-car)` :
/// présence réelle du NODI selon l'ECU (certains n'émettent que les données).
pub fn parse_vehicle_info(resp: &[u8], pid: u8) -> Result<Vec<u8>> {
    let p = check_response(resp, mode::VEHICLE_INFO)?;
    need(p, 1, Field::PidIdentifier)?;
    if p[0] != pid {
        return Err(ObdError::Malformed(Malformed::PidMismatch {
            got: p[0],
            expected: pid,
        }));
    }
    // Écho du PID + octet NODI, puis les données.
    need(p, 2, Field::ItemCount)?;
    Ok(p[2..].to_vec())
}

/// VIN décodé en texte ASCII (caractères non imprimables et remplissage
/// `0x00` retirés). Ne vérifie pas la longueur de 17 : on rend ce que l'ECU a
/// renvoyé (`TODO(verify-on-car)` pour la longueur réelle).
pub fn parse_vin(resp: &[u8]) -> Result<String> {
    let data = parse_vehicle_info(resp, crate::info_pid::VIN)?;
    Ok(ascii_trim(&data))
}

/// Nom de calculateur (PID 0x0A) décodé en texte ASCII.
pub fn parse_ecu_name(resp: &[u8]) -> Result<String> {
    let data = parse_vehicle_info(resp, crate::info_pid::ECU_NAME)?;
    Ok(ascii_trim(&data))
}

/// Interprète des octets ASCII OBD-II : remplissage `0x00` retiré, espaces de
/// début/fin supprimés, octets non-ASCII rendus via le remplacement UTF-8.
fn ascii_trim(bytes: &[u8]) -> String {
    let cleaned: Vec<u8> = bytes.iter().copied().filter(|&b| b != 0x00).collect();
    String::from_utf8_lossy(&cleaned).trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_and_pending() {
        // 7F 01 31 : requestOutOfRange.
        match parse_current_data(&[0x7F, 0x01, 0x31], 0x0C).unwrap_err() {
            ObdError::Negative { mode, nrc } => {
                assert_eq!(mode, 0x01);
                assert_eq!(nrc, 0x31);
            }
            e => panic!("{e:?}"),
        }
        // 7F d'un autre mode : réponse inattendue.
        assert!(matches!(
            parse_current_data(&[0x7F, 0x09, 0x11], 0x0C),
            Err(ObdError::UnexpectedResponse { .. })
        ));
        assert!(is_response_pending(&[0x7F, 0x09, 0x78], 0x09));
        assert!(!is_response_pending(&[0x7F, 0x09, 0x78], 0x01));
        assert!(!is_response_pending(&[0x7F, 0x09, 0x11], 0x09));
        // Réponse vide / tronquée : pas de panique.
        assert!(matches!(
            parse_current_data(&[], 0x0C),
            Err(ObdError::Malformed(Malformed::EmptyResponse))
        ));
        assert!(parse_current_data(&[0x41], 0x0C).is_err());
    }

    #[test]
    fn current_data_requests() {
        assert_eq!(request_current_data(0x0C), vec![0x01, 0x0C]);
        assert_eq!(request_current_data(0x00), vec![0x01, 0x00]);
    }

    #[test]
    fn decode_coolant_temp() {
        // 41 05 7B → A=0x7B=123 → 123-40 = 83 °C.
        let raw = parse_current_data(&[0x41, 0x05, 0x7B], 0x05).unwrap();
        assert_eq!(raw, vec![0x7B]);
        assert_eq!(
            decode_current_data(0x05, &raw).unwrap(),
            PidValue::CoolantTempC(83)
        );
        // Bornes : 0x00 → -40 °C.
        assert_eq!(
            decode_current_data(0x05, &[0x00]).unwrap(),
            PidValue::CoolantTempC(-40)
        );
    }

    #[test]
    fn decode_engine_rpm() {
        // 41 0C 1A F8 → ((0x1A*256)+0xF8)/4 = (6656+248)/4 = 1726 tr/min.
        let cd = parse_current_data_value(&[0x41, 0x0C, 0x1A, 0xF8], 0x0C).unwrap();
        assert_eq!(cd.raw, vec![0x1A, 0xF8]);
        match cd.value {
            PidValue::EngineRpm(rpm) => assert!((rpm - 1726.0).abs() < 0.001),
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn decode_vehicle_speed() {
        // 41 0D 64 → 100 km/h.
        assert_eq!(
            parse_current_data_value(&[0x41, 0x0D, 0x64], 0x0D)
                .unwrap()
                .value,
            PidValue::VehicleSpeedKmh(100)
        );
    }

    #[test]
    fn decode_intake_air_temp() {
        // 41 0F 28 → 0x28=40 → 0 °C.
        assert_eq!(
            decode_current_data(0x0F, &[0x28]).unwrap(),
            PidValue::IntakeAirTempC(0)
        );
    }

    #[test]
    fn decode_throttle() {
        // 41 11 FF → 255*100/255 = 100 %.
        match decode_current_data(0x11, &[0xFF]).unwrap() {
            PidValue::ThrottlePercent(p) => assert!((p - 100.0).abs() < 0.001),
            v => panic!("{v:?}"),
        }
        // 0x00 → 0 %.
        match decode_current_data(0x11, &[0x00]).unwrap() {
            PidValue::ThrottlePercent(p) => assert!(p.abs() < 0.001),
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn decode_supported_pids_bitmap() {
        // A=0x80 → PID 0x01 ; D=0x01 → PID 0x20. (SAE J1979 PID 0x00 bitmap.)
        let v = decode_current_data(0x00, &[0x80, 0x00, 0x00, 0x01]).unwrap();
        assert_eq!(
            v,
            PidValue::SupportedPids {
                base: 0x00,
                pids: vec![0x01, 0x20]
            }
        );
        // Tronqué (< 4 octets) → erreur.
        assert!(decode_current_data(0x00, &[0x80, 0x00]).is_err());
    }

    #[test]
    fn unknown_pid_is_raw() {
        assert_eq!(
            decode_current_data(0x42, &[0xDE, 0xAD]).unwrap(),
            PidValue::Raw {
                pid: 0x42,
                bytes: vec![0xDE, 0xAD]
            }
        );
    }

    #[test]
    fn pid_echo_mismatch() {
        assert!(matches!(
            parse_current_data(&[0x41, 0x0D, 0x64], 0x0C),
            Err(ObdError::Malformed(Malformed::PidMismatch {
                got: 0x0D,
                expected: 0x0C
            }))
        ));
    }

    #[test]
    fn stored_dtcs() {
        assert_eq!(request_stored_dtcs(), vec![0x03]);
        // 43 01 01 43 : 1 DTC, P0143.
        let list = parse_stored_dtcs(&[0x43, 0x01, 0x01, 0x43]).unwrap();
        assert_eq!(list.reported_count, 1);
        assert_eq!(list.dtcs.len(), 1);
        assert_eq!(list.dtcs[0], ObdDtc(0x0143));
        assert_eq!(list.dtcs[0].code(), "P0143");
        // Deux DTC.
        let list = parse_stored_dtcs(&[0x43, 0x02, 0x01, 0x43, 0x43, 0x21]).unwrap();
        assert_eq!(list.dtcs.len(), 2);
        assert_eq!(list.dtcs[1].code(), "C0321");
        // Aucun DTC : 43 00.
        let empty = parse_stored_dtcs(&[0x43, 0x00]).unwrap();
        assert!(empty.dtcs.is_empty());
        // Longueur impaire après le compteur : erreur.
        assert!(matches!(
            parse_stored_dtcs(&[0x43, 0x01, 0x01]),
            Err(ObdError::Malformed(Malformed::DtcListLength { len: 1 }))
        ));
    }

    #[test]
    fn pending_dtcs() {
        assert_eq!(request_pending_dtcs(), vec![0x07]);
        // 47 01 01 43 : 1 DTC en attente, P0143.
        let list = parse_pending_dtcs(&[0x47, 0x01, 0x01, 0x43]).unwrap();
        assert_eq!(list.dtcs[0].code(), "P0143");
    }

    #[test]
    fn vehicle_info_vin() {
        assert_eq!(request_vin(), vec![0x09, 0x02]);
        // 49 02 01 + 17 ASCII.
        let mut resp = vec![0x49, 0x02, 0x01];
        resp.extend_from_slice(b"BK3SIM0000TEST001");
        assert_eq!(parse_vin(&resp).unwrap(), "BK3SIM0000TEST001");
        // Remplissage 0x00 et espaces retirés.
        let mut padded = vec![0x49, 0x02, 0x01, 0x00];
        padded.extend_from_slice(b"BK3SIM0000TEST001");
        padded.push(0x00);
        assert_eq!(parse_vin(&padded).unwrap(), "BK3SIM0000TEST001");
        // PID échoé différent.
        assert!(matches!(
            parse_vin(&[0x49, 0x0A, 0x01, 0x41]),
            Err(ObdError::Malformed(Malformed::PidMismatch { .. }))
        ));
        // Tronqué (pas d'octet NODI).
        assert!(parse_vin(&[0x49, 0x02]).is_err());
    }

    #[test]
    fn vehicle_info_ecu_name() {
        assert_eq!(request_vehicle_info(0x0A), vec![0x09, 0x0A]);
        let mut resp = vec![0x49, 0x0A, 0x01];
        resp.extend_from_slice(b"ECM-SIM\0\0\0");
        assert_eq!(parse_ecu_name(&resp).unwrap(), "ECM-SIM");
    }
}
