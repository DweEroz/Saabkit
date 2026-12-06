// SPDX-License-Identifier: AGPL-3.0-only
//! Client OBD-II au-dessus d'un [`sk_transport::IsoTpChannel`].
//!
//! Forme reprise du client GMLAN de saabkit (`sk_gmlan::client`) : le client
//! envoie une requête sur le canal ISO-TP, puis attend la réponse finale en
//! absorbant les `7F <mode> 78` (responsePending) — le délai passe de `p2` à
//! `p2_star`, au plus `max_pending` fois.
//!
//! Lecture seule : le client n'expose que des modes de lecture (0x01, 0x03,
//! 0x07, 0x09). Aucun mode à effet (0x04 effacement, 0x08 contrôle).

use crate::services::{self, CurrentData, DtcList};
use crate::{Malformed, ObdError, Result};
use sk_transport::{CanLink, IsoTpChannel};
use std::time::Duration;

/// Client OBD-II pour un calculateur (une paire d'identifiants sur un bus).
pub struct ObdClient<'a, L: CanLink + ?Sized> {
    channel: IsoTpChannel<'a, L>,
    /// Attente de la première réponse.
    pub p2: Duration,
    /// Attente après un `7F <mode> 78`.
    pub p2_star: Duration,
    /// Nombre maximal de `7F <mode> 78` tolérés avant abandon.
    pub max_pending: usize,
}

impl<'a, L: CanLink + ?Sized> ObdClient<'a, L> {
    /// Construit un client au-dessus d'un canal ISO-TP déjà configuré.
    ///
    /// Délais par défaut (P2 = 1 s, P2* = 5 s) et borne `max_pending` = 15
    /// repris du client GMLAN de saabkit : un calculateur qui n'émet que des
    /// `7F <mode> 78` est abandonné après au plus `max_pending × p2_star`.
    /// `TODO(verify-on-car)` pour les temporisations OBD réelles.
    pub fn new(channel: IsoTpChannel<'a, L>) -> Self {
        Self {
            channel,
            p2: Duration::from_millis(1000),
            p2_star: Duration::from_millis(5000),
            max_pending: 15,
        }
    }

    /// Accès au canal sous-jacent (p. ex. pour relire sa configuration).
    pub fn channel(&self) -> &IsoTpChannel<'a, L> {
        &self.channel
    }

    /// Envoie une requête et retourne la réponse finale brute (positive, ou
    /// négative autre que `0x78`). Absorbe les `7F <mode> 78`.
    pub fn request(&mut self, req: &[u8]) -> Result<Vec<u8>> {
        let req_mode = *req
            .first()
            .ok_or(ObdError::Malformed(Malformed::EmptyRequest))?;
        self.channel.send(req)?;
        let mut pending = 0usize;
        let mut timeout = self.p2;
        loop {
            let resp = self.channel.recv(timeout)?;
            if services::is_response_pending(&resp, req_mode) {
                pending += 1;
                if pending > self.max_pending {
                    return Err(ObdError::TooManyPending);
                }
                timeout = self.p2_star;
                continue;
            }
            return Ok(resp);
        }
    }

    // ---- Mode 0x01 : current data ----

    /// Mode 0x01 : octets **bruts** d'un PID (après l'écho du PID).
    pub fn read_current_data_raw(&mut self, pid: u8) -> Result<Vec<u8>> {
        let r = self.request(&services::request_current_data(pid))?;
        services::parse_current_data(&r, pid)
    }

    /// Mode 0x01 : PID décodé en valeur typée + octets bruts.
    pub fn read_current_data(&mut self, pid: u8) -> Result<CurrentData> {
        let r = self.request(&services::request_current_data(pid))?;
        services::parse_current_data_value(&r, pid)
    }

    // ---- Mode 0x03 / 0x07 : DTC ----

    /// Mode 0x03 : DTC stockés (confirmés).
    pub fn read_stored_dtcs(&mut self) -> Result<DtcList> {
        let r = self.request(&services::request_stored_dtcs())?;
        services::parse_stored_dtcs(&r)
    }

    /// Mode 0x07 : DTC en attente.
    pub fn read_pending_dtcs(&mut self) -> Result<DtcList> {
        let r = self.request(&services::request_pending_dtcs())?;
        services::parse_pending_dtcs(&r)
    }

    // ---- Mode 0x09 : informations véhicule ----

    /// Mode 0x09 PID 0x02 : VIN en texte ASCII.
    pub fn read_vin(&mut self) -> Result<String> {
        let r = self.request(&services::request_vin())?;
        services::parse_vin(&r)
    }

    /// Mode 0x09 PID 0x0A : nom du calculateur en texte ASCII.
    pub fn read_ecu_name(&mut self) -> Result<String> {
        let r = self.request(&services::request_vehicle_info(crate::info_pid::ECU_NAME))?;
        services::parse_ecu_name(&r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr;
    use crate::services::{pid, PidValue};
    use crate::ObdDtc;
    use sk_transport::mock::SimEcu;
    use sk_transport::{Bus, Error as TransportError, IsoTpChannel, MockLink};

    /// VIN fictif de test, 17 caractères, préfixe `BK` (consigne CLAUDE.md).
    const TEST_VIN: &[u8; 17] = b"BK3SIM0000TEST001";

    /// ECM OBD de test : répond aux modes de lecture implémentés. Le mode 0x09
    /// (VIN) est précédé d'un `7F 09 78` responsePending et renvoyé en
    /// multi-trames (FF/CF), pour exercer ce chemin du client.
    fn test_ecm() -> SimEcu {
        SimEcu::new(Bus::P, addr::ECM_REQUEST, addr::ECM_RESPONSE, |req| {
            match (req.first().copied(), req.get(1).copied()) {
                // Mode 0x01 current data.
                (Some(0x01), Some(pid)) => match pid {
                    // Régime : 41 0C 1A F8 → 1726 tr/min.
                    0x0C => vec![vec![0x41, 0x0C, 0x1A, 0xF8]],
                    // Vitesse : 41 0D 64 → 100 km/h.
                    0x0D => vec![vec![0x41, 0x0D, 0x64]],
                    // Température liquide : 41 05 7B → 83 °C.
                    0x05 => vec![vec![0x41, 0x05, 0x7B]],
                    // PID supportés 01-20.
                    0x00 => vec![vec![0x41, 0x00, 0xBE, 0x3E, 0xB8, 0x11]],
                    // PID non géré → requestOutOfRange.
                    _ => vec![vec![0x7F, 0x01, 0x31]],
                },
                // Mode 0x03 : 1 DTC, P0143.
                (Some(0x03), _) => vec![vec![0x43, 0x01, 0x01, 0x43]],
                // Mode 0x07 : 1 DTC en attente, P0113.
                (Some(0x07), _) => vec![vec![0x47, 0x01, 0x01, 0x13]],
                // Mode 0x09 : VIN (PID 0x02) via responsePending + multi-trames.
                (Some(0x09), Some(0x02)) => {
                    let mut resp = vec![0x49, 0x02, 0x01];
                    resp.extend_from_slice(TEST_VIN);
                    vec![vec![0x7F, 0x09, 0x78], resp]
                }
                (Some(0x09), Some(0x0A)) => {
                    let mut resp = vec![0x49, 0x0A, 0x01];
                    resp.extend_from_slice(b"ECM-SIM");
                    vec![resp]
                }
                (Some(m), _) => vec![vec![0x7F, m, 0x11]],
                (None, _) => Vec::new(),
            }
        })
    }

    fn open_ecm() -> MockLink {
        let mut link = MockLink::new().with_ecu(test_ecm());
        link.open(Bus::P).unwrap();
        link
    }

    #[test]
    fn read_rpm_speed_temp() {
        let mut link = open_ecm();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = ObdClient::new(chan);

        let rpm = client.read_current_data(pid::ENGINE_RPM).unwrap();
        assert_eq!(rpm.raw, vec![0x1A, 0xF8]);
        match rpm.value {
            PidValue::EngineRpm(v) => assert!((v - 1726.0).abs() < 0.001),
            v => panic!("{v:?}"),
        }

        assert_eq!(
            client.read_current_data(pid::VEHICLE_SPEED).unwrap().value,
            PidValue::VehicleSpeedKmh(100)
        );
        assert_eq!(
            client
                .read_current_data(pid::ENGINE_COOLANT_TEMP)
                .unwrap()
                .value,
            PidValue::CoolantTempC(83)
        );
    }

    #[test]
    fn read_supported_pids() {
        let mut link = open_ecm();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = ObdClient::new(chan);
        match client
            .read_current_data(pid::SUPPORTED_01_20)
            .unwrap()
            .value
        {
            PidValue::SupportedPids { base, pids } => {
                assert_eq!(base, 0x00);
                // 0xBE 0x3E 0xB8 0x11 : vérifie que 0x0C/0x0D/0x05 sont présents.
                assert!(pids.contains(&0x0C));
                assert!(pids.contains(&0x0D));
                assert!(pids.contains(&0x05));
            }
            v => panic!("{v:?}"),
        }
    }

    #[test]
    fn read_stored_and_pending_dtcs() {
        let mut link = open_ecm();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = ObdClient::new(chan);

        let stored = client.read_stored_dtcs().unwrap();
        assert_eq!(stored.dtcs, vec![ObdDtc(0x0143)]);
        assert_eq!(stored.dtcs[0].code(), "P0143");

        let pending = client.read_pending_dtcs().unwrap();
        assert_eq!(pending.dtcs[0].code(), "P0113");
    }

    #[test]
    fn read_vin_through_response_pending_and_multiframe() {
        let mut link = open_ecm();
        {
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut client = ObdClient::new(chan);
            // Absorbe le 7F 09 78 puis réassemble la réponse multi-trames.
            let vin = client.read_vin().unwrap();
            assert_eq!(vin, "BK3SIM0000TEST001");
            assert!(vin.starts_with("BK"));
        }
        // Le client a bien émis la requête 09 02 et au moins une FC CTS (0x30).
        assert!(link
            .log
            .iter()
            .any(|f| f.id == addr::ECM_REQUEST && f.data.first() == Some(&0x30)));
    }

    #[test]
    fn read_ecu_name() {
        let mut link = open_ecm();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = ObdClient::new(chan);
        assert_eq!(client.read_ecu_name().unwrap(), "ECM-SIM");
    }

    #[test]
    fn unsupported_pid_is_negative() {
        let mut link = open_ecm();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = ObdClient::new(chan);
        // PID 0x42 non géré → 7F 01 31 requestOutOfRange.
        match client.read_current_data(0x42).unwrap_err() {
            ObdError::Negative { mode, nrc } => {
                assert_eq!(mode, 0x01);
                assert_eq!(nrc, 0x31);
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn too_many_pending() {
        // ECM qui ne renvoie que des responsePending.
        let ecu = SimEcu::new(Bus::P, addr::ECM_REQUEST, addr::ECM_RESPONSE, |req| {
            let m = req.first().copied().unwrap_or(0);
            vec![vec![0x7F, m, 0x78]; 5]
        });
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = ObdClient::new(chan);
        client.max_pending = 3;
        assert!(matches!(client.read_vin(), Err(ObdError::TooManyPending)));
    }

    #[test]
    fn no_response_is_timeout() {
        let mut link = MockLink::new();
        link.open(Bus::P).unwrap();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = ObdClient::new(chan);
        client.p2 = Duration::from_millis(10);
        assert!(matches!(
            client.read_vin(),
            Err(ObdError::Transport(TransportError::Timeout))
        ));
    }

    #[test]
    fn truncated_response_does_not_panic() {
        // ECM qui renvoie une réponse 41 tronquée (pas d'octet de PID).
        let ecu = SimEcu::new(Bus::P, addr::ECM_REQUEST, addr::ECM_RESPONSE, |_req| {
            vec![vec![0x41]]
        });
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = ObdClient::new(chan);
        assert!(matches!(
            client.read_current_data(0x0C),
            Err(ObdError::Malformed(Malformed::TooShort { .. }))
        ));
    }
}
