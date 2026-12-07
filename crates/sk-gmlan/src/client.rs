// SPDX-License-Identifier: AGPL-3.0-only
//! Client GMLAN au-dessus d'un [`sk_transport::IsoTpChannel`].
//!
//! Forme reprise de `bk-uds::client` de bimmerkit (AGPL-3.0, commit 41dcddc) :
//! le client envoie une requête sur le canal ISO-TP, puis attend la réponse
//! finale en absorbant les `7F <sid> 78` (responsePending) — le délai passe de
//! `p2` à `p2_star`, au plus `max_pending` fois.
//!
//! Le client ne traite que l'**USDT** (requête/réponse segmentée sur le canal
//! ISO-TP). Le flux **UUDT** (0x5xx) du service `0xAA` n'est pas écouté ici :
//! `TODO(verify-on-car)` (voir [`crate::services::request_read_dpid`]).

use crate::services::{self, DtcList};
use crate::{GmlanError, Malformed, Result};
use sk_transport::{CanLink, IsoTpChannel};
use std::time::Duration;

/// Client GMLAN pour un calculateur (une paire d'identifiants sur un bus).
pub struct GmlanClient<'a, L: CanLink + ?Sized> {
    channel: IsoTpChannel<'a, L>,
    /// Attente de la première réponse.
    pub p2: Duration,
    /// Attente après un `7F <sid> 78`.
    pub p2_star: Duration,
    /// Nombre maximal de `7F <sid> 78` tolérés avant abandon.
    pub max_pending: usize,
}

impl<'a, L: CanLink + ?Sized> GmlanClient<'a, L> {
    /// Construit un client au-dessus d'un canal ISO-TP déjà configuré.
    ///
    /// Les délais par défaut (P2 = 1 s, P2* = 5 s) sont des valeurs de départ
    /// reprises de bimmerkit ; `TODO(verify-on-car)` pour les temporisations
    /// GMLAN réelles de chaque module sur la 9-3 II.
    ///
    /// `max_pending` est volontairement bas (15) : un module qui n'émet que
    /// des `7F <sid> 78` est abandonné après au plus `max_pending × p2_star`
    /// (~75 s), au lieu de faire patienter un outil interactif plusieurs
    /// minutes. Ajustable si un service long réel l'exige (`TODO(verify-on-car)`).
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

    /// Barrière anti-diffusion : **unique point d'émission** du client.
    ///
    /// Tout octet partant vers un calculateur passe ici (appelé par
    /// [`Self::send_only`] et [`Self::request`], qui sont eux-mêmes la seule
    /// voie des méthodes typées). C'est donc le chokepoint qui ne peut pas
    /// être contourné : y placer la garde la rend étanche, là où une garde
    /// dans une méthode typée isolée (p. ex.
    /// [`Self::initiate_diagnostic_operation`]) peut être court-circuitée par
    /// un appel bas niveau `request(&[0x10, 0x03])` / `send_only(&[0x10,
    /// 0x02])`.
    ///
    /// Règle, et **seulement** celle-ci : si le canal est **fonctionnel**
    /// (diffusion, `tx_id == `[`crate::addr::FUNCTIONAL_REQUEST`] = 0x101) et
    /// que la charge utile est un `0x10` InitiateDiagnosticOperation dont
    /// l'octet de niveau n'est pas diffusable
    /// ([`services::diag_level_broadcast_safe`] faux, c.-à-d. tout sauf 0x04),
    /// l'émission est refusée par [`GmlanError::BroadcastUnsafe`] **sans
    /// qu'aucune trame ne parte** : diffuser un niveau désactivant couperait
    /// le trafic normal ou les DTC de tous les modules du bus à la fois.
    ///
    /// Hors de ce cas précis, rien n'est retenu : les lectures et les autres
    /// services restent permis en diffusion, et l'adressage **physique**
    /// (identifiant propre à un module) reste permis pour tout niveau.
    fn send_raw(&mut self, req: &[u8]) -> Result<()> {
        // Fonctionnel GMLAN = diffusion sur 0x101 (docs/PHASE-0 ;
        // cf. crate::addr::FUNCTIONAL_REQUEST). On refuse avant tout envoi un
        // 0x10 dont l'octet de niveau n'est pas diffusable.
        let on_functional = self.channel.config().tx_id == crate::addr::FUNCTIONAL_REQUEST;
        match *req {
            [crate::sid::INITIATE_DIAGNOSTIC_OPERATION, level, ..]
                if on_functional && !services::diag_level_broadcast_safe(level) =>
            {
                return Err(GmlanError::BroadcastUnsafe {
                    sid: crate::sid::INITIATE_DIAGNOSTIC_OPERATION,
                    level,
                });
            }
            _ => {}
        }
        self.channel.send(req)?;
        Ok(())
    }

    /// Envoie une requête sans attendre de réponse (diffusion fonctionnelle,
    /// p. ex. TesterPresent sur 0x101 + 0xFE).
    ///
    /// Passe par la barrière anti-diffusion [`Self::send_raw`].
    pub fn send_only(&mut self, req: &[u8]) -> Result<()> {
        self.send_raw(req)
    }

    /// Envoie une requête et retourne la réponse finale brute (positive, ou
    /// négative autre que `0x78`). Absorbe les `7F <sid> 78`.
    ///
    /// L'émission passe par la barrière anti-diffusion [`Self::send_raw`].
    pub fn request(&mut self, req: &[u8]) -> Result<Vec<u8>> {
        let req_sid = *req
            .first()
            .ok_or(GmlanError::Malformed(Malformed::EmptyRequest))?;
        self.send_raw(req)?;
        let mut pending = 0usize;
        let mut timeout = self.p2;
        loop {
            let resp = self.channel.recv(timeout)?;
            if services::is_response_pending(&resp, req_sid) {
                pending += 1;
                if pending > self.max_pending {
                    return Err(GmlanError::TooManyPending);
                }
                timeout = self.p2_star;
                continue;
            }
            return Ok(resp);
        }
    }

    // ---- Services (chacun : requête pure + analyse pure) ----

    /// 0x3E TesterPresent, avec attente de la réponse `7E`.
    pub fn tester_present(&mut self) -> Result<()> {
        let r = self.request(&services::request_tester_present())?;
        services::parse_tester_present(&r)
    }

    /// 0x3E TesterPresent en diffusion, sans attendre de réponse (fonctionnel).
    pub fn tester_present_broadcast(&mut self) -> Result<()> {
        self.send_only(&services::request_tester_present())
    }

    /// 0x1A ReadDataByIdentifier : octets bruts du DID.
    pub fn read_did(&mut self, did: u8) -> Result<Vec<u8>> {
        let r = self.request(&services::request_read_did(did))?;
        services::parse_read_did(&r, did)
    }

    /// Raccourci : VIN brut (DID 0x90).
    pub fn read_vin(&mut self) -> Result<Vec<u8>> {
        self.read_did(services::did::VIN)
    }

    /// 0x22 ReadDataByParameterIdentifier : un PID, longueur « tout le reste ».
    pub fn read_pid(&mut self, pid: u16) -> Result<Vec<u8>> {
        let r = self.request(&services::request_read_pid(pid))?;
        Ok(services::parse_read_pids(&r, &[(pid, None)])?.remove(0).1)
    }

    /// 0x22 ReadDataByParameterIdentifier : plusieurs PID, longueurs connues.
    pub fn read_pids(&mut self, specs: &[(u16, Option<usize>)]) -> Result<Vec<(u16, Vec<u8>)>> {
        let pids: Vec<u16> = specs.iter().map(|(p, _)| *p).collect();
        let r = self.request(&services::request_read_pids(&pids)?)?;
        services::parse_read_pids(&r, specs)
    }

    /// 0xA9 ReadDiagnosticInformation : DTC dont l'état croise `status_mask`.
    pub fn read_dtcs(&mut self, status_mask: u8) -> Result<DtcList> {
        let r = self.request(&services::request_read_dtc_by_status_mask(status_mask))?;
        services::parse_read_dtc_by_status_mask(&r)
    }

    /// 0xAA ReadDataByPacketIdentifier : accusé USDT (données via UUDT, non
    /// traitées ici — `TODO(verify-on-car)`).
    pub fn read_dpid(&mut self, mode: u8, dpids: &[u8]) -> Result<Vec<u8>> {
        let r = self.request(&services::request_read_dpid(mode, dpids))?;
        services::parse_read_dpid(&r)
    }

    /// 0x10 InitiateDiagnosticOperation (contrôle de session).
    ///
    /// Ce service n'est **pas** une lecture pure : les niveaux
    /// [`services::diag_operation::DISABLE_ALL_DTCS`] (0x02) et
    /// [`services::diag_operation::ENABLE_DTCS_AND_DISABLE_NORMAL_COMMUNICATION`]
    /// (0x03) ont un effet temps réel, temporaire et réversible, sur le bus.
    ///
    /// Garde-fou : sur l'adresse **fonctionnelle** (diffusion,
    /// [`crate::addr::FUNCTIONAL_REQUEST`] = 0x101), seul un niveau sûr en
    /// diffusion ([`services::diag_level_broadcast_safe`]) est permis ; un
    /// niveau désactivant est refusé par [`GmlanError::BroadcastUnsafe`]
    /// **sans qu'aucune trame ne soit émise**, car le diffuser couperait le
    /// trafic normal de tous les modules à la fois. Un adressage **physique**
    /// (identifiant propre à un calculateur) reste permis pour tout niveau.
    ///
    /// Ce refus n'est **pas** appliqué ici mais dans la barrière
    /// anti-diffusion [`Self::send_raw`], traversée par `request` : c'est le
    /// chokepoint qui le rend étanche (un appel bas niveau `request(&[0x10,
    /// 0x03])` est refusé de la même façon). Ne pas dupliquer la garde ici
    /// évite deux sources de vérité qui pourraient diverger.
    pub fn initiate_diagnostic_operation(&mut self, level: u8) -> Result<()> {
        let r = self.request(&services::request_initiate_diagnostic_operation(level))?;
        services::parse_initiate_diagnostic_operation(&r)
    }

    /// 0x20 ReturnToNormalMode.
    pub fn return_to_normal_mode(&mut self) -> Result<()> {
        let r = self.request(&services::request_return_to_normal_mode())?;
        services::parse_return_to_normal_mode(&r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr;
    use crate::dtc::Dtc;
    use crate::Nrc;
    use sk_transport::mock::SimEcu;
    use sk_transport::{Bus, Error as TransportError, IsoTpChannel, MockLink};

    /// VIN fictif de test, 17 caractères, préfixe `BK` (consigne CLAUDE.md).
    const TEST_VIN: &[u8; 17] = b"BK3SIM0000TEST001";

    /// ECM de test (GMLAN) : répond à 3E, 1A 90 (VIN multi-trames précédé d'un
    /// `7F 1A 78` responsePending), A9 80 (deux DTC), et renvoie
    /// serviceNotSupported sinon. Écoute aussi le fonctionnel 0x101/0xFE.
    fn test_ecm() -> SimEcu {
        SimEcu::new(Bus::P, addr::ECM_REQUEST, addr::ECM_RESPONSE, |req| {
            match req.first().copied() {
                Some(0x3E) => vec![vec![0x7E]],
                Some(0x1A) => {
                    let did = req.get(1).copied().unwrap_or(0x90);
                    let mut resp = vec![0x5A, did];
                    resp.extend_from_slice(TEST_VIN);
                    // responsePending puis réponse longue (FF/CF).
                    vec![vec![0x7F, 0x1A, 0x78], resp]
                }
                Some(0xA9) => {
                    // E9 80 + 2 DTC (4 octets chacun) : P0101-00 (0x09),
                    // C0123-04 (0x24).
                    vec![vec![
                        0xE9, 0x80, //
                        0x01, 0x01, 0x00, 0x09, //
                        0x41, 0x23, 0x04, 0x24,
                    ]]
                }
                Some(sid) => vec![vec![0x7F, sid, 0x11]],
                None => Vec::new(),
            }
        })
        .with_functional(addr::FUNCTIONAL_REQUEST, addr::FUNCTIONAL_EXT_ADDR)
    }

    fn open_ecm() -> MockLink {
        let mut link = MockLink::new().with_ecu(test_ecm());
        link.open(Bus::P).unwrap();
        link
    }

    #[test]
    fn tester_present_physical() {
        let mut link = open_ecm();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = GmlanClient::new(chan);
        client.tester_present().unwrap();
    }

    #[test]
    fn read_vin_through_response_pending_and_multiframe() {
        let mut link = open_ecm();
        {
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut client = GmlanClient::new(chan);
            // Absorbe le 7F 1A 78 puis réassemble la réponse multi-trames.
            let vin = client.read_vin().unwrap();
            assert_eq!(vin, TEST_VIN.to_vec());
            assert_eq!(vin.len(), 17);
            assert!(vin.starts_with(b"BK"));
        }
        // Le client a bien émis la requête 1A 90 et au moins une FC CTS (0x30).
        assert!(link
            .log
            .iter()
            .any(|f| f.id == addr::ECM_REQUEST && f.data.first() == Some(&0x02)));
        assert!(link
            .log
            .iter()
            .any(|f| f.id == addr::ECM_REQUEST && f.data.first() == Some(&0x30)));
    }

    #[test]
    fn read_dtcs_decodes_records() {
        let mut link = open_ecm();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = GmlanClient::new(chan);
        let list = client.read_dtcs(0xFF).unwrap();
        assert_eq!(list.subfunction, 0x80);
        assert_eq!(list.dtcs.len(), 2);

        let first = list.dtcs[0];
        assert_eq!(first.code, Dtc(0x0101));
        assert_eq!(first.code_text(), "P0101-00");
        assert_eq!(first.raw_hex(), "0101 00 09");
        assert!(first.status.is_active());
        assert_eq!(first.status.flags(), vec!["testFailed", "confirmedDTC"]);

        assert_eq!(list.dtcs[1].code_text(), "C0123-04");
        assert_eq!(
            list.dtcs[1].status.flags(),
            vec!["pendingDTC", "testFailedSinceLastClear"]
        );
    }

    #[test]
    fn unknown_service_is_negative() {
        let mut link = open_ecm();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = GmlanClient::new(chan);
        // 0x22 n'est pas géré par cet ECM de test → 7F 22 11.
        match client.read_pid(0x1234).unwrap_err() {
            GmlanError::Negative { sid, nrc } => {
                assert_eq!(sid, 0x22);
                assert_eq!(nrc, Nrc::ServiceNotSupported);
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn functional_tester_present_extended_addressing() {
        let mut link = open_ecm();
        {
            let chan = IsoTpChannel::new(&mut link, addr::functional(Bus::P, addr::ECM_RESPONSE));
            let mut client = GmlanClient::new(chan);
            client.tester_present().unwrap();
        }
        // La trame émise porte bien FE 01 3E (adresse étendue + PCI SF + 3E).
        let sent = link
            .log
            .iter()
            .find(|f| f.id == addr::FUNCTIONAL_REQUEST)
            .unwrap();
        assert_eq!(&sent.data[..3], &[0xFE, 0x01, 0x3E]);
    }

    #[test]
    fn too_many_pending() {
        // ECM qui ne renvoie que des responsePending.
        let ecu = SimEcu::new(Bus::P, addr::ECM_REQUEST, addr::ECM_RESPONSE, |req| {
            let sid = req.first().copied().unwrap_or(0);
            vec![vec![0x7F, sid, 0x78]; 5]
        });
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = GmlanClient::new(chan);
        client.max_pending = 3;
        assert!(matches!(
            client.tester_present(),
            Err(GmlanError::TooManyPending)
        ));
    }

    #[test]
    fn no_response_is_timeout() {
        let mut link = MockLink::new();
        link.open(Bus::P).unwrap();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = GmlanClient::new(chan);
        client.p2 = Duration::from_millis(10);
        assert!(matches!(
            client.tester_present(),
            Err(GmlanError::Transport(TransportError::Timeout))
        ));
    }

    #[test]
    fn return_to_normal_mode_on_ibus() {
        // Petit module I-bus de test qui gère 0x20 (retour mode normal).
        let ecu = SimEcu::new(Bus::I, 0x24F, 0x64F, |req| match req.first().copied() {
            Some(0x20) => vec![vec![0x60]],
            Some(0x10) => vec![vec![0x50, req.get(1).copied().unwrap_or(0)]],
            Some(sid) => vec![vec![0x7F, sid, 0x11]],
            None => Vec::new(),
        });
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::I).unwrap();
        let chan = IsoTpChannel::new(&mut link, addr::physical(Bus::I, 0x24F, 0x64F));
        let mut client = GmlanClient::new(chan);
        client
            .initiate_diagnostic_operation(services::diag_operation::DISABLE_ALL_DTCS)
            .unwrap();
        client.return_to_normal_mode().unwrap();
    }

    #[test]
    fn initiate_diag_broadcast_disable_is_refused_without_sending() {
        let mut link = open_ecm();
        {
            // Canal fonctionnel (diffusion 0x101 + adresse étendue 0xFE).
            let chan = IsoTpChannel::new(&mut link, addr::functional(Bus::P, addr::ECM_RESPONSE));
            let mut client = GmlanClient::new(chan);
            // 0x03 enableDTCsAndDisableNormalCommunication : coupe le trafic
            // normal. Diffusé, il couperait tous les modules → refusé.
            match client
                .initiate_diagnostic_operation(
                    services::diag_operation::ENABLE_DTCS_AND_DISABLE_NORMAL_COMMUNICATION,
                )
                .unwrap_err()
            {
                GmlanError::BroadcastUnsafe { sid, level } => {
                    assert_eq!(sid, 0x10);
                    assert_eq!(level, 0x03);
                }
                e => panic!("{e:?}"),
            }
            // 0x02 disableAllDTCs : également refusé en diffusion.
            assert!(matches!(
                client.initiate_diagnostic_operation(services::diag_operation::DISABLE_ALL_DTCS),
                Err(GmlanError::BroadcastUnsafe { level: 0x02, .. })
            ));
        }
        // Preuve « sans émettre de trame » : rien n'est parti vers 0x101.
        assert!(!link.log.iter().any(|f| f.id == addr::FUNCTIONAL_REQUEST));
    }

    #[test]
    fn initiate_diag_physical_disable_is_allowed() {
        // ECM physique qui accuse `50 <niveau>` tout 0x10.
        let ecu = SimEcu::new(
            Bus::P,
            addr::ECM_REQUEST,
            addr::ECM_RESPONSE,
            |req| match req.first().copied() {
                Some(0x10) => vec![vec![0x50, req.get(1).copied().unwrap_or(0)]],
                Some(sid) => vec![vec![0x7F, sid, 0x11]],
                None => Vec::new(),
            },
        );
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        {
            // Canal physique (identifiant propre à l'ECM, pas de diffusion).
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut client = GmlanClient::new(chan);
            // Même niveau 0x03 : permis en adressage physique, et exécuté.
            client
                .initiate_diagnostic_operation(
                    services::diag_operation::ENABLE_DTCS_AND_DISABLE_NORMAL_COMMUNICATION,
                )
                .unwrap();
        }
        // La requête 10 03 a bien été émise (trame USDT simple : PCI 0x02,
        // puis 10 03) vers l'identifiant physique de l'ECM (0x7E0).
        assert!(link.log.iter().any(|f| f.id == addr::ECM_REQUEST
            && f.data.first() == Some(&0x02)
            && f.data.get(1) == Some(&0x10)
            && f.data.get(2) == Some(&0x03)));
    }

    #[test]
    fn low_level_request_broadcast_disable_is_refused_without_sending() {
        // Contournement tenté : on vise directement `request`/`send_only`
        // avec un 0x10 désactivant sur le canal fonctionnel, sans passer par
        // la méthode typée. La barrière send_raw doit quand même refuser.
        let mut link = open_ecm();
        {
            let chan = IsoTpChannel::new(&mut link, addr::functional(Bus::P, addr::ECM_RESPONSE));
            let mut client = GmlanClient::new(chan);
            // request(&[0x10, 0x03]) : enableDTCsAndDisableNormalCommunication.
            match client.request(&[0x10, 0x03]).unwrap_err() {
                GmlanError::BroadcastUnsafe { sid, level } => {
                    assert_eq!(sid, 0x10);
                    assert_eq!(level, 0x03);
                }
                e => panic!("{e:?}"),
            }
            // send_only(&[0x10, 0x02]) : disableAllDTCs.
            assert!(matches!(
                client.send_only(&[0x10, 0x02]),
                Err(GmlanError::BroadcastUnsafe { level: 0x02, .. })
            ));
        }
        // Preuve « sans émettre » : rien n'est parti vers 0x101 par aucune
        // des deux voies bas niveau.
        assert!(!link.log.iter().any(|f| f.id == addr::FUNCTIONAL_REQUEST));
    }

    #[test]
    fn low_level_physical_disable_is_allowed() {
        // ECM physique qui accuse `50 <niveau>` tout 0x10.
        let ecu = SimEcu::new(
            Bus::P,
            addr::ECM_REQUEST,
            addr::ECM_RESPONSE,
            |req| match req.first().copied() {
                Some(0x10) => vec![vec![0x50, req.get(1).copied().unwrap_or(0)]],
                Some(sid) => vec![vec![0x7F, sid, 0x11]],
                None => Vec::new(),
            },
        );
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        {
            // Canal physique : la barrière ne s'applique pas, l'appel bas
            // niveau 0x10 désactivant passe et émet.
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut client = GmlanClient::new(chan);
            let resp = client.request(&[0x10, 0x03]).unwrap();
            assert_eq!(resp, vec![0x50, 0x03]);
        }
        // La requête 10 03 est bien partie vers l'identifiant physique.
        assert!(link.log.iter().any(|f| f.id == addr::ECM_REQUEST
            && f.data.first() == Some(&0x02)
            && f.data.get(1) == Some(&0x10)
            && f.data.get(2) == Some(&0x03)));
    }

    #[test]
    fn read_pid_positive_single_and_multi() {
        // ECM qui répond `62 <pid> <valeur>` : un PID 0x1234 → 2 octets, puis
        // deux PID groupés 0xAABB (1 octet) + 0xCCDD (2 octets).
        let ecu = SimEcu::new(Bus::P, addr::ECM_REQUEST, addr::ECM_RESPONSE, |req| {
            match (
                req.first().copied(),
                req.get(1).copied(),
                req.get(2).copied(),
            ) {
                // 22 12 34 → 62 12 34 DE AD
                (Some(0x22), Some(0x12), Some(0x34)) if req.len() == 3 => {
                    vec![vec![0x62, 0x12, 0x34, 0xDE, 0xAD]]
                }
                // 22 AA BB CC DD → 62 AA BB <1o> CC DD <2o>
                (Some(0x22), Some(0xAA), Some(0xBB)) if req.len() == 5 => {
                    vec![vec![0x62, 0xAA, 0xBB, 0x11, 0xCC, 0xDD, 0x22, 0x33]]
                }
                (Some(sid), _, _) => vec![vec![0x7F, sid, 0x11]],
                (None, _, _) => Vec::new(),
            }
        });
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = GmlanClient::new(chan);

        assert_eq!(client.read_pid(0x1234).unwrap(), vec![0xDE, 0xAD]);

        let got = client
            .read_pids(&[(0xAABB, Some(1)), (0xCCDD, Some(2))])
            .unwrap();
        assert_eq!(got, vec![(0xAABB, vec![0x11]), (0xCCDD, vec![0x22, 0x33])]);
    }

    #[test]
    fn read_dpid_positive_ack() {
        // ECM qui accuse `0xAA` par un `EA` (USDT, données réelles en UUDT non
        // traité) : l'accusé est vide côté USDT.
        let ecu = SimEcu::new(
            Bus::P,
            addr::ECM_REQUEST,
            addr::ECM_RESPONSE,
            |req| match req.first().copied() {
                Some(0xAA) => vec![vec![0xEA]],
                Some(sid) => vec![vec![0x7F, sid, 0x11]],
                None => Vec::new(),
            },
        );
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut client = GmlanClient::new(chan);
        let ack = client
            .read_dpid(services::dpid_mode::SEND_ONE_RESPONSE, &[0x20])
            .unwrap();
        assert!(ack.is_empty());
    }
}
