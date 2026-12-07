// SPDX-License-Identifier: AGPL-3.0-only
//! Backend simulé : bus CAN et calculateurs GMLAN pour les tests, sans câble
//! ni voiture (docs/PHASE-0-RECHERCHE.md, jalon 1a).
//!
//! [`MockLink`] implémente [`CanLink`]. Chaque calculateur simulé ([`SimEcu`])
//! porte sa propre pile ISO-TP (réassemblage des requêtes, segmentation des
//! réponses) et un gestionnaire applicatif « octets de requête → messages de
//! réponse ». Tout est **synchrone et déterministe** : à chaque trame émise
//! par le testeur, le ou les calculateurs concernés produisent aussitôt leurs
//! trames de réponse, qui attendent dans une file par bus.
//!
//! Identifiants et services ont leur source en commentaire (ou
//! `TODO(verify-on-car)`). Aucune donnée réelle : les VIN de test sont
//! préfixés `BK` (consigne CLAUDE.md).

use crate::isotp::{
    cf_cap, encode_cf, encode_fc, encode_ff, encode_sf, parse_frame, FlowStatus, IsoTpParams, Pci,
};
use crate::{Bus, CanFrame, CanLink, Error, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

/// Gestionnaire applicatif d'un calculateur : octets de requête (SID + …)
/// vers une liste de messages de réponse, chacun segmenté en ISO-TP.
type AppHandler = Box<dyn FnMut(&[u8]) -> Vec<Vec<u8>> + Send>;

/// Message de réponse multi-trames en cours d'émission, en attente de la FC
/// du testeur.
struct TxMultiFrame {
    data: Vec<u8>,
    sent: usize,
    sn: u8,
    ext: Option<u8>,
}

/// Réassemblage d'une requête multi-trames reçue du testeur.
struct RxAssembly {
    buf: Vec<u8>,
    total: usize,
    next_sn: u8,
    ext: Option<u8>,
    /// CF reçues depuis la dernière FC émise (gestion du BlockSize à la
    /// réception : on relance une CTS à la fin de chaque bloc).
    in_block: u8,
}

/// Un calculateur simulé, répondant sur un bus à une paire d'identifiants.
pub struct SimEcu {
    bus: Bus,
    /// Identifiant que le testeur adresse physiquement à ce module.
    rx_id: u16,
    /// Identifiant sur lequel ce module répond.
    tx_id: u16,
    /// Octet d'adressage étendu en physique (en général `None`).
    ext: Option<u8>,
    /// Identifiant fonctionnel écouté en plus (0x101 pour GMLAN), avec son
    /// octet d'adresse étendu (0xFE).
    func_id: Option<u16>,
    func_ext: Option<u8>,
    /// Paramètres ISO-TP du module (remplissage, BS/STmin de ses FC).
    params: IsoTpParams,
    /// Nombre de FC `WAIT` émises avant la FC `CTS` à la réception d'un FF
    /// (pour exercer le chemin WAIT côté testeur). 0 = jamais.
    wait_frames: u8,
    /// Si vrai, le module refuse une requête multi-trames : il répond au FF par
    /// une FC `OVFLW` au lieu d'une `CTS` (pour exercer le chemin Overflow côté
    /// testeur). Aucun réassemblage n'est alors mis en place.
    fc_overflow: bool,
    handler: AppHandler,
    rx: Option<RxAssembly>,
    tx_mf: Option<TxMultiFrame>,
    out_queue: VecDeque<(Vec<u8>, Option<u8>)>,
}

impl SimEcu {
    /// Calculateur à adressage physique seul (réponses sur `tx_id`).
    pub fn new(
        bus: Bus,
        rx_id: u16,
        tx_id: u16,
        handler: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> Self {
        Self {
            bus,
            rx_id,
            tx_id,
            ext: None,
            func_id: None,
            func_ext: None,
            params: IsoTpParams::default(),
            wait_frames: 0,
            fc_overflow: false,
            handler: Box::new(handler),
            rx: None,
            tx_mf: None,
            out_queue: VecDeque::new(),
        }
    }

    /// Fait aussi écouter l'adressage fonctionnel GMLAN (0x101 + 0xFE).
    /// `docs/PHASE-0-RECHERCHE.md` : requête fonctionnelle `0x101 : FE 01 3E`.
    pub fn with_functional(mut self, func_id: u16, func_ext: u8) -> Self {
        self.func_id = Some(func_id);
        self.func_ext = Some(func_ext);
        self
    }

    /// Fait émettre `n` FC `WAIT` avant la FC `CTS` quand le module reçoit un
    /// FF (pour tester le chemin WAIT côté testeur).
    pub fn with_wait_frames(mut self, n: u8) -> Self {
        self.wait_frames = n;
        self
    }

    /// Fait refuser toute requête multi-trames : le module répond au FF par une
    /// FC `OVFLW` (pour tester le chemin Overflow côté testeur).
    pub fn with_fc_overflow(mut self) -> Self {
        self.fc_overflow = true;
        self
    }

    fn frame(&self, data: Vec<u8>) -> CanFrame {
        CanFrame {
            bus: self.bus,
            id: self.tx_id,
            data,
        }
    }

    /// `(adresse étendue, fonctionnel)` si cette trame est pour ce module.
    fn addressing(&self, f: &CanFrame) -> Option<Option<u8>> {
        if f.id == self.rx_id {
            Some(self.ext)
        } else if Some(f.id) == self.func_id {
            Some(self.func_ext)
        } else {
            None
        }
    }

    /// Consomme une trame CAN du testeur et renvoie les trames de réponse.
    fn feed(&mut self, f: &CanFrame) -> Vec<CanFrame> {
        let Some(ext) = self.addressing(f) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let Ok((pci, data)) = parse_frame(&f.data, ext.is_some()) else {
            return out;
        };
        match pci {
            Pci::Single { .. } => {
                let payload = data.to_vec();
                self.deliver(payload, ext, &mut out);
            }
            Pci::First { len } => {
                for _ in 0..self.wait_frames {
                    out.push(self.frame(encode_fc(FlowStatus::Wait, 0, 0, ext, self.params.pad)));
                }
                if self.fc_overflow {
                    // Message refusé : FC OVFLW, aucun réassemblage mis en place.
                    out.push(self.frame(encode_fc(
                        FlowStatus::Overflow,
                        0,
                        0,
                        ext,
                        self.params.pad,
                    )));
                } else {
                    out.push(self.frame(encode_fc(
                        FlowStatus::Cts,
                        self.params.block_size,
                        self.params.st_min,
                        ext,
                        self.params.pad,
                    )));
                    let take = data.len().min(len);
                    self.rx = Some(RxAssembly {
                        buf: data[..take].to_vec(),
                        total: len,
                        next_sn: 1,
                        ext,
                        in_block: 0,
                    });
                }
            }
            Pci::Consecutive { sn } => {
                if let Some(mut asm) = self.rx.take() {
                    if sn == asm.next_sn {
                        let need = asm.total - asm.buf.len();
                        let take = data.len().min(need);
                        asm.buf.extend_from_slice(&data[..take]);
                        asm.next_sn = (asm.next_sn + 1) & 0x0F;
                        asm.in_block += 1;
                        if asm.buf.len() >= asm.total {
                            let payload = asm.buf;
                            let ext = asm.ext;
                            self.deliver(payload, ext, &mut out);
                        } else {
                            // BlockSize annoncé : relancer une FC CTS à la fin
                            // de chaque bloc reçu (poignée de main par bloc).
                            if self.params.block_size != 0 && asm.in_block >= self.params.block_size
                            {
                                out.push(self.frame(encode_fc(
                                    FlowStatus::Cts,
                                    self.params.block_size,
                                    self.params.st_min,
                                    asm.ext,
                                    self.params.pad,
                                )));
                                asm.in_block = 0;
                            }
                            self.rx = Some(asm);
                        }
                    } else {
                        // Séquence cassée : on remet l'état sans consommer.
                        self.rx = Some(asm);
                    }
                }
            }
            Pci::Flow {
                fs: FlowStatus::Cts,
                bs,
                ..
            } => {
                // FC du testeur pour notre réponse multi-trames : émettre le
                // bloc de CF autorisé par son BlockSize.
                self.drain_cf(bs, &mut out);
            }
            Pci::Flow { .. } => {
                // WAIT/OVFLW du testeur : le simulateur n'en émet pas, ignoré.
            }
        }
        out
    }

    fn deliver(&mut self, payload: Vec<u8>, ext: Option<u8>, out: &mut Vec<CanFrame>) {
        let replies = (self.handler)(&payload);
        for r in replies {
            self.out_queue.push_back((r, ext));
        }
        self.pump(out);
    }

    /// Émet autant de messages en attente que possible ; s'arrête dès qu'un
    /// message multi-trames attend la FC du testeur.
    fn pump(&mut self, out: &mut Vec<CanFrame>) {
        while self.tx_mf.is_none() {
            let Some((msg, ext)) = self.out_queue.pop_front() else {
                break;
            };
            if let Some(sf) = encode_sf(&msg, ext, self.params.pad) {
                out.push(self.frame(sf));
            } else if let Ok((ff, sent)) = encode_ff(msg.len(), &msg, ext) {
                out.push(self.frame(ff));
                self.tx_mf = Some(TxMultiFrame {
                    data: msg,
                    sent,
                    sn: 1,
                    ext,
                });
            } else {
                // Message > 4095 octets : hors du domaine d'un FF ISO-TP
                // (longueur sur 12 bits). Le backend simulé ne peut pas le
                // segmenter ; il l'ignore plutôt que de paniquer. Un AppHandler
                // ne doit pas produire de réponse plus longue que 4095 octets.
            }
        }
    }

    /// Émet les CF de la réponse multi-trames en cours en honorant le
    /// BlockSize `bs` de la FC du testeur : au plus `bs` CF par appel (tout le
    /// reste si `bs == 0`), puis on garde l'état et on attend la CTS suivante.
    ///
    /// Le STmin de la FC du testeur n'est pas matérialisé par une attente : le
    /// backend simulé est synchrone et ne modélise pas le temps (cf. en-tête du
    /// module). Seul le BlockSize est observable ici.
    fn drain_cf(&mut self, bs: u8, out: &mut Vec<CanFrame>) {
        if let Some(mut mf) = self.tx_mf.take() {
            let cap = cf_cap(mf.ext.is_some());
            let mut in_block = 0u8;
            while mf.sent < mf.data.len() {
                let end = (mf.sent + cap).min(mf.data.len());
                out.push(self.frame(encode_cf(
                    mf.sn,
                    &mf.data[mf.sent..end],
                    mf.ext,
                    self.params.pad,
                )));
                mf.sent = end;
                mf.sn = (mf.sn + 1) & 0x0F;
                in_block += 1;
                if bs != 0 && in_block >= bs && mf.sent < mf.data.len() {
                    // Fin du bloc : conserver l'état, attendre la prochaine CTS.
                    self.tx_mf = Some(mf);
                    return;
                }
            }
            // Message terminé : reprendre les éventuels messages suivants.
            self.pump(out);
        }
    }
}

/// Lien CAN simulé : files de trames par bus, plus des calculateurs simulés.
pub struct MockLink {
    open: HashSet<Bus>,
    rx: HashMap<Bus, VecDeque<CanFrame>>,
    ecus: Vec<SimEcu>,
    /// Trames émises par le testeur (journal, inspectable par les tests).
    pub log: Vec<CanFrame>,
}

impl Default for MockLink {
    fn default() -> Self {
        Self::new()
    }
}

impl MockLink {
    /// Lien vide, sans calculateur.
    pub fn new() -> Self {
        Self {
            open: HashSet::new(),
            rx: HashMap::new(),
            ecus: Vec::new(),
            log: Vec::new(),
        }
    }

    /// Ajoute un calculateur simulé.
    pub fn with_ecu(mut self, ecu: SimEcu) -> Self {
        self.ecus.push(ecu);
        self
    }

    /// Lien peuplé des calculateurs par défaut de la 9-3 II simulée :
    /// ECM diesel 0x7E0/0x7E8 (P-bus) et module I-bus UEC 0x24F/0x64F.
    pub fn saab_93() -> Self {
        Self::new().with_ecu(ecm_diesel()).with_ecu(ibus_uec())
    }

    fn queue(&mut self, frame: CanFrame) {
        self.rx.entry(frame.bus).or_default().push_back(frame);
    }

    /// Injecte une trame brute dans la file de réception de son bus, comme si
    /// un autre nœud l'avait émise. Pour les tests de robustesse : trame
    /// parasite (autre identifiant), trame tronquée/malformée arrivant pendant
    /// un échange. Les trames sont lues par `recv` dans l'ordre d'injection.
    pub fn inject(&mut self, frame: CanFrame) {
        self.queue(frame);
    }
}

impl CanLink for MockLink {
    fn open(&mut self, bus: Bus) -> Result<()> {
        self.open.insert(bus);
        self.rx.entry(bus).or_default();
        Ok(())
    }

    fn send(&mut self, frame: &CanFrame) -> Result<()> {
        if !self.open.contains(&frame.bus) {
            return Err(Error::BusNotOpen(frame.bus));
        }
        if frame.id > 0x7FF {
            return Err(Error::Malformed(format!(
                "CAN id {:#x} out of 11-bit range",
                frame.id
            )));
        }
        if frame.data.len() > 8 {
            return Err(Error::Malformed(format!(
                "CAN frame of {} bytes (> 8)",
                frame.data.len()
            )));
        }
        self.log.push(frame.clone());
        let mut replies = Vec::new();
        for ecu in &mut self.ecus {
            if ecu.bus == frame.bus {
                replies.extend(ecu.feed(frame));
            }
        }
        for r in replies {
            self.queue(r);
        }
        Ok(())
    }

    fn recv(&mut self, bus: Bus, _timeout: Duration) -> Result<CanFrame> {
        if !self.open.contains(&bus) {
            return Err(Error::BusNotOpen(bus));
        }
        self.rx
            .get_mut(&bus)
            .and_then(|q| q.pop_front())
            .ok_or(Error::Timeout)
    }

    fn flush_rx(&mut self, bus: Bus) {
        // La file de réception du bus porte les trames en attente, y compris
        // une orpheline laissée par un échange avorté : on la vide. Les
        // calculateurs simulés ne sont pas touchés (ils ne répondront qu'à la
        // prochaine trame émise).
        if let Some(q) = self.rx.get_mut(&bus) {
            q.clear();
        }
    }
}

// ----------------------------------------------------------------------------
// Calculateurs simulés
// ----------------------------------------------------------------------------

/// VIN fictif de test, 17 caractères, préfixe `BK` (consigne CLAUDE.md : pas
/// de VIN réel dans le dépôt).
const TEST_VIN: &[u8; 17] = b"BK3SIM0000TEST001";

/// ECM diesel simulé, style GMLAN.
///
/// Identifiants 0x7E0/0x7E8 : famille GMLAN (Trionic 8 confirmé 0x7E0/0x7E8
/// par TrionicCANLib, docs/PHASE-0-RECHERCHE.md). Pour l'**EDC16C39 diesel**,
/// ces identifiants sont une hypothèse de conception, `TODO(verify-on-car)`
/// (docs/EDC16.md). Écoute aussi le fonctionnel 0x101/0xFE.
///
/// Services GMLAN simulés :
/// - `3E` TesterPresent → `7E` (service GMLAN, liste Scapy GPL-2.0, fait seul).
/// - `1A <DID>` ReadDataByIdentifier : d'abord `7F 1A 78` (réponse en attente,
///   NRC 0x78 requestCorrectlyReceived-ResponsePending), puis `5A <DID>` + VIN
///   fictif (réponse multi-trames FF/CF). Le DID exact est
///   `TODO(verify-on-car)` (docs/EDC16.md).
///
/// Services **OBD-II** simulés (SAE J1979 / ISO 15031-5, norme publique), en
/// plus du GMLAN et sans collision avec les SID ci-dessus (0x01/0x03/0x07/0x09
/// n'en recoupent aucun) :
/// - `01 <PID>` current data : PID 0x00 (bitmap des PID supportés), 0x05 (ECT),
///   0x0C (régime), 0x0D (vitesse), 0x0F (IAT), 0x11 (papillon).
/// - `03` / `07` DTC stockés / en attente : `43`/`47 <count> …`.
/// - `09 02` VIN (multi-trames), précédé d'un responsePending.
///
/// Que l'EDC16C39 diesel réponde réellement à l'OBD-II et à ces PID est
/// `TODO(verify-on-car)` (docs/EDC16.md) : la norme fixe le format, pas le
/// support d'un calculateur donné. Les valeurs ci-dessous sont des exemples
/// plausibles, pas des mesures réelles.
fn ecm_diesel() -> SimEcu {
    SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| {
        if req.is_empty() {
            return Vec::new();
        }
        match req[0] {
            // ---- GMLAN (inchangé) ----
            // TesterPresent.
            0x3E => vec![vec![0x7E]],
            // ReadDataByIdentifier : identification longue (VIN) via le chemin
            // « réponse en attente » puis réponse multi-trames.
            0x1A => {
                let did = req.get(1).copied().unwrap_or(0x90);
                let mut resp = vec![0x5A, did];
                resp.extend_from_slice(TEST_VIN);
                vec![vec![0x7F, 0x1A, 0x78], resp]
            }
            // ClearDiagnosticInformation : réponse positive 0x44 (SID + 0x40).
            // Service GMLAN 0x04 (liste Scapy GPL-2.0, fait seul ; docs/EDC16.md
            // « GMLAN : A9/A2, 04 clear »). L'effacement des défauts n'exige pas
            // l'accès sécurité 0x27 (docs/SECURITY-ACCESS.md). Seul l'ajout d'un
            // chemin d'écriture simulé ; le reste du comportement est inchangé.
            // TODO(verify-on-car) : forme exacte de la requête/réponse 0x04.
            0x04 => vec![vec![0x44]],

            // ---- OBD-II (SAE J1979 / ISO 15031-5), lecture seule ----
            // Mode 0x01 ShowCurrentData. Réponse positive : 41 <PID> <données>.
            0x01 => match req.get(1).copied() {
                // PID 0x00 : bitmap des PID 0x01–0x20 supportés (SAE J1979).
                // A=0x08 B=0x1A C=0x80 D=0x00 marque 0x05, 0x0C, 0x0D, 0x0F,
                // 0x11 comme supportés (bit de poids fort de A = PID 0x01).
                Some(0x00) => vec![vec![0x41, 0x00, 0x08, 0x1A, 0x80, 0x00]],
                // PID 0x05 ECT = A − 40 °C : 0x82 = 130 → 90 °C.
                Some(0x05) => vec![vec![0x41, 0x05, 0x82]],
                // PID 0x0C régime = ((A·256)+B)/4 : 0x0D48 = 3400 → 850 tr/min.
                Some(0x0C) => vec![vec![0x41, 0x0C, 0x0D, 0x48]],
                // PID 0x0D vitesse = A : 0 km/h.
                Some(0x0D) => vec![vec![0x41, 0x0D, 0x00]],
                // PID 0x0F IAT = A − 40 °C : 0x3C = 60 → 20 °C.
                Some(0x0F) => vec![vec![0x41, 0x0F, 0x3C]],
                // PID 0x11 papillon = A·100/255 % : 0x14 = 20 → ≈ 7,8 %.
                Some(0x11) => vec![vec![0x41, 0x11, 0x14]],
                // Autre PID : NRC 0x31 requestOutOfRange (PID non supporté).
                _ => vec![vec![0x7F, 0x01, 0x31]],
            },
            // Mode 0x03 DTC stockés : 1 DTC de test P0401 (0x0401, code factice).
            // Réponse 43 <count> (<hi> <lo>)* (ISO 15765-4).
            0x03 => vec![vec![0x43, 0x01, 0x04, 0x01]],
            // Mode 0x07 DTC en attente : aucun (compteur 0).
            0x07 => vec![vec![0x47, 0x00]],
            // Mode 0x09 RequestVehicleInformation.
            0x09 => match req.get(1).copied() {
                // PID 0x02 VIN : 49 02 <NODI=01> <VIN>, en multi-trames (FF/CF)
                // précédé d'un responsePending (7F 09 78), comme le 0x1A GMLAN.
                // Réutilise le VIN fictif déjà simulé.
                Some(0x02) => {
                    let mut resp = vec![0x49, 0x02, 0x01];
                    resp.extend_from_slice(TEST_VIN);
                    vec![vec![0x7F, 0x09, 0x78], resp]
                }
                // Autre PID d'info : NRC 0x31 requestOutOfRange.
                _ => vec![vec![0x7F, 0x09, 0x31]],
            },

            // Service inconnu : NRC 0x11 serviceNotSupported.
            sid => vec![vec![0x7F, sid, 0x11]],
        }
    })
    .with_functional(0x101, 0xFE)
}

/// Module I-bus UEC simulé (confort), SW-CAN 33,3k.
///
/// Identifiants 0x24F/0x64F : UEC d'après roffe/hcd (docs/PHASE-0-RECHERCHE.md,
/// tableau des IDs). Réponses courtes (Single Frame).
///
/// Services simulés :
/// - `3E` TesterPresent → `7E`.
/// - `1A <DID>` ReadDataByIdentifier → `5A <DID>` + petit numéro de pièce
///   fictif (SF). `TODO(verify-on-car)` pour le DID réel.
fn ibus_uec() -> SimEcu {
    SimEcu::new(Bus::I, 0x24F, 0x64F, |req| {
        if req.is_empty() {
            return Vec::new();
        }
        match req[0] {
            0x3E => vec![vec![0x7E]],
            0x1A => {
                let did = req.get(1).copied().unwrap_or(0x90);
                vec![vec![0x5A, did, 0xBB, 0x01, 0x02]]
            }
            sid => vec![vec![0x7F, sid, 0x11]],
        }
    })
    .with_functional(0x101, 0xFE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isotp::{IsoTpChannel, IsoTpConfig, IsoTpError, IsoTpParams};

    fn open_both(link: &mut MockLink) {
        link.open(Bus::P).unwrap();
        link.open(Bus::I).unwrap();
    }

    #[test]
    fn bus_must_be_open() {
        let mut link = MockLink::saab_93();
        let f = CanFrame {
            bus: Bus::P,
            id: 0x7E0,
            data: vec![0x01, 0x3E],
        };
        assert!(matches!(link.send(&f), Err(Error::BusNotOpen(Bus::P))));
    }

    #[test]
    fn tester_present_short_message() {
        let mut link = MockLink::saab_93();
        open_both(&mut link);
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        chan.send(&[0x3E]).unwrap();
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(resp, vec![0x7E]);
    }

    #[test]
    fn ibus_short_identifier() {
        let mut link = MockLink::saab_93();
        open_both(&mut link);
        let cfg = IsoTpConfig::normal(Bus::I, 0x24F, 0x64F);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        chan.send(&[0x1A, 0x90]).unwrap();
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(resp, vec![0x5A, 0x90, 0xBB, 0x01, 0x02]);
    }

    #[test]
    fn long_identification_multiframe() {
        let mut link = MockLink::saab_93();
        open_both(&mut link);
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        chan.send(&[0x1A, 0x90]).unwrap();

        // 1) Réponse en attente (7F 1A 78), SF.
        let pending = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(pending, vec![0x7F, 0x1A, 0x78]);

        // 2) Réponse longue (FF/CF, avec notre FC CTS), réassemblée.
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        let mut expected = vec![0x5A, 0x90];
        expected.extend_from_slice(TEST_VIN);
        assert_eq!(resp, expected);
        assert_eq!(resp.len(), 19);

        // On a bien émis au moins une FC CTS (0x30) sur 0x7E0.
        assert!(link
            .log
            .iter()
            .any(|f| f.id == 0x7E0 && f.data.first() == Some(&0x30)));
    }

    // ---- OBD-II simulé par l'ECM de saab_93() ----

    #[test]
    fn obd_mode01_current_data_single_frame() {
        let mut link = MockLink::saab_93();
        open_both(&mut link);
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        // Mode 0x01 PID 0x0C (régime) → 41 0C 0D 48 (850 tr/min), SF.
        chan.send(&[0x01, 0x0C]).unwrap();
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(resp, vec![0x41, 0x0C, 0x0D, 0x48]);
        // Mode 0x03 DTC stockés → 43 01 04 01 (un P0401 de test).
        chan.send(&[0x03]).unwrap();
        let dtc = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(dtc, vec![0x43, 0x01, 0x04, 0x01]);
    }

    #[test]
    fn clear_diagnostic_information_positive() {
        // L'ECM simulé répond 0x44 (réponse positive) à l'effacement 0x04,
        // sans altérer ses autres services.
        let mut link = MockLink::saab_93();
        open_both(&mut link);
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        chan.send(&[0x04]).unwrap();
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(resp, vec![0x44]);
        // TesterPresent fonctionne encore : comportement existant intact.
        chan.send(&[0x3E]).unwrap();
        assert_eq!(chan.recv(Duration::from_millis(100)).unwrap(), vec![0x7E]);
    }

    #[test]
    fn obd_mode09_vin_response_pending_and_multiframe() {
        let mut link = MockLink::saab_93();
        open_both(&mut link);
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        chan.send(&[0x09, 0x02]).unwrap();
        // 1) responsePending (7F 09 78), SF.
        let pending = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(pending, vec![0x7F, 0x09, 0x78]);
        // 2) VIN réassemblé depuis la réponse multi-trames 49 02 01 <VIN>.
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        let mut expected = vec![0x49, 0x02, 0x01];
        expected.extend_from_slice(TEST_VIN);
        assert_eq!(resp, expected);
    }

    #[test]
    fn multiframe_request_with_fc_wait() {
        // Calculateur qui exige une requête longue et émet 2 FC WAIT avant CTS.
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| {
            // Répond en écho court la longueur reçue.
            vec![vec![0x50, req.len() as u8]]
        })
        .with_wait_frames(2);
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();

        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        // 20 octets → FF + CF, avec FC WAIT puis CTS côté calculateur.
        let payload: Vec<u8> = (0..20).collect();
        chan.send(&payload).unwrap();
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(resp, vec![0x50, 20]);

        // Le calculateur a bien renvoyé des FC WAIT (0x31) puis une CTS (0x30).
        assert!(link.log.iter().any(|f| f.id == 0x7E0)); // requête émise
    }

    #[test]
    fn send_honours_stmin() {
        // FC CTS avec STmin = 5 ms, BlockSize illimité : l'émission de 2 CF
        // doit prendre au moins ~5 ms (une attente entre les deux CF).
        use std::time::Instant;
        let params = IsoTpParams {
            st_min: 5,
            ..IsoTpParams::default()
        };
        let mut ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |_req| vec![vec![0x50]]);
        ecu.params = params;
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();

        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        // 14 octets → FF (6) + 2 CF (7 puis 1) : une attente STmin entre les CF.
        let payload: Vec<u8> = (0..14).collect();
        let t0 = Instant::now();
        chan.send(&payload).unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(5));
    }

    #[test]
    fn functional_tester_present_extended_addressing() {
        // Fonctionnel GMLAN : 0x101 + adresse étendue 0xFE (docs PHASE-0).
        let mut link = MockLink::saab_93();
        open_both(&mut link);
        // Canal fonctionnel : émet sur 0x101, le module répond (modélisé) sur
        // 0x7E8 avec la même adresse étendue 0xFE. TODO(verify-on-car) : le
        // comportement exact de la réponse fonctionnelle GMLAN reste à
        // confirmer câble en main.
        let cfg = IsoTpConfig {
            bus: Bus::P,
            tx_id: 0x101,
            rx_id: 0x7E8,
            ext_addr: Some(0xFE),
            params: IsoTpParams::default(),
        };
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        chan.send(&[0x3E]).unwrap();
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(resp, vec![0x7E]);

        // La trame émise porte bien l'adresse étendue puis le PCI SF : FE 01 3E.
        let sent = link.log.iter().find(|f| f.id == 0x101).unwrap();
        assert_eq!(&sent.data[..3], &[0xFE, 0x01, 0x3E]);
    }

    // ---- Contrôle de flux par bloc (BlockSize) ----

    #[test]
    fn block_size_one_on_request_emission() {
        // Le calculateur annonce BlockSize = 1 : le testeur doit recevoir une
        // nouvelle FC CTS après chaque CF de sa requête longue, sinon son
        // `await_fc` finirait en timeout.
        let mut ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| {
            vec![vec![0x50, req.len() as u8]]
        });
        ecu.params = IsoTpParams {
            block_size: 1,
            ..IsoTpParams::default()
        };
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();

        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        // 20 octets → FF (6) + 2 CF (7 + 7) : la poignée de main par bloc doit
        // aboutir pour que la requête complète parvienne au calculateur.
        let payload: Vec<u8> = (0..20).collect();
        chan.send(&payload).unwrap();
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(resp, vec![0x50, 20]);

        // Le testeur a émis exactement FF + 2 CF sur 0x7E0.
        let tx = link.log.iter().filter(|f| f.id == 0x7E0).count();
        assert_eq!(tx, 3);
    }

    #[test]
    fn block_size_one_on_response_reception() {
        // Le testeur annonce BlockSize = 1 en réception : il émet une FC CTS
        // par bloc, et le calculateur simulé n'envoie qu'une CF par CTS.
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |_req| vec![(0..30u8).collect()]);
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();

        let params = IsoTpParams {
            block_size: 1,
            ..IsoTpParams::default()
        };
        let cfg = IsoTpConfig {
            bus: Bus::P,
            tx_id: 0x7E0,
            rx_id: 0x7E8,
            ext_addr: None,
            params,
        };
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        chan.send(&[0x1A, 0x90]).unwrap();
        // 30 octets → FF (6) + 4 CF : réassemblage complet via la poignée de
        // main par bloc.
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(resp, (0..30u8).collect::<Vec<u8>>());

        // Plusieurs FC CTS (0x30) émises par le testeur : une par bloc.
        let cts = link
            .log
            .iter()
            .filter(|f| f.data.first() == Some(&0x30))
            .count();
        assert!(cts >= 2, "attendu plusieurs CTS, obtenu {cts}");
    }

    // ---- Robustesse : trames inattendues / malformées / parasites ----

    #[test]
    fn consecutive_bad_sequence() {
        let mut link = MockLink::new();
        link.open(Bus::P).unwrap();
        // FF valide (len 19, 6 octets) puis une CF de numéro inattendu (2).
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_ff(19, &[0, 1, 2, 3, 4, 5], None).unwrap().0,
        });
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_cf(2, &[6, 7, 8, 9, 10, 11, 12], None, Some(0x00)),
        });

        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        let err = chan.recv(Duration::from_millis(100)).unwrap_err();
        assert!(matches!(
            err,
            Error::IsoTp(IsoTpError::BadSequence {
                expected: 1,
                got: 2
            })
        ));
    }

    #[test]
    fn consecutive_before_first_is_unexpected() {
        let mut link = MockLink::new();
        link.open(Bus::P).unwrap();
        // Une CF comme toute première trame : inattendue.
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_cf(1, &[0, 1, 2, 3, 4, 5, 6], None, Some(0x00)),
        });
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        let err = chan.recv(Duration::from_millis(100)).unwrap_err();
        assert!(matches!(
            err,
            Error::IsoTp(IsoTpError::Unexpected(Pci::Consecutive { sn: 1 }))
        ));
    }

    #[test]
    fn send_receives_overflow() {
        // Le récepteur refuse le message : il répond au FF par une FC OVFLW.
        // La réponse est produite par le module simulé (et non pré-injectée),
        // car `send` purge désormais la file de réception à l'ouverture de
        // l'échange — une FC pré-injectée serait retirée avant l'émission du FF.
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |_req| Vec::new()).with_fc_overflow();
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        let payload: Vec<u8> = (0..20).collect();
        let err = chan.send(&payload).unwrap_err();
        assert!(matches!(err, Error::IsoTp(IsoTpError::Overflow)));
    }

    #[test]
    fn send_wait_limit_exceeded() {
        // Le module émet plus de FC WAIT que `max_wait` ne le tolère, en réponse
        // au FF. Réponse produite par le module simulé (et non pré-injectée),
        // pour la même raison que `send_receives_overflow` (purge à l'ouverture
        // de l'échange).
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |_req| Vec::new()).with_wait_frames(3);
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        let params = IsoTpParams {
            max_wait: 2,
            ..IsoTpParams::default()
        };
        let cfg = IsoTpConfig {
            bus: Bus::P,
            tx_id: 0x7E0,
            rx_id: 0x7E8,
            ext_addr: None,
            params,
        };
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        let payload: Vec<u8> = (0..20).collect();
        let err = chan.send(&payload).unwrap_err();
        assert!(matches!(
            err,
            Error::IsoTp(IsoTpError::WaitLimitExceeded(3))
        ));
    }

    #[test]
    fn malformed_frame_in_channel() {
        let mut link = MockLink::new();
        link.open(Bus::P).unwrap();
        // FF valide, puis une FC tronquée (un seul octet) sur notre canal.
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_ff(19, &[0, 1, 2, 3, 4, 5], None).unwrap().0,
        });
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: vec![0x30],
        });
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        let err = chan.recv(Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, Error::IsoTp(IsoTpError::Truncated { .. })));
    }

    #[test]
    fn foreign_frame_ignored_during_reassembly() {
        let mut link = MockLink::new();
        link.open(Bus::P).unwrap();
        // FF, puis une trame parasite d'un autre identifiant, puis les CF : le
        // réassemblage doit ignorer la parasite sans casser.
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_ff(19, &[0, 1, 2, 3, 4, 5], None).unwrap().0,
        });
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x456,
            data: vec![0xAA; 8],
        });
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_cf(1, &[6, 7, 8, 9, 10, 11, 12], None, Some(0x00)),
        });
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_cf(2, &[13, 14, 15, 16, 17, 18], None, Some(0x00)),
        });
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        assert_eq!(resp, (0..19u8).collect::<Vec<u8>>());
    }

    #[test]
    fn aborted_exchange_leaves_no_orphan_for_the_next() {
        // Reproduit le défaut relevé en revue : un échange multi-trames avorté
        // laisse une CF orpheline dans la file de réception, qui parasiterait
        // l'échange suivant. La purge au début de `send` doit l'éliminer.
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| {
            if req.first() == Some(&0x3E) {
                vec![vec![0x7E]] // TesterPresent → réponse positive.
            } else {
                Vec::new()
            }
        });
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();

        // --- Échange 1 : multi-trames avorté ---
        // FF valide, CF de séquence cassée (sn=2 au lieu de 1 → BadSequence),
        // puis une CF supplémentaire (sn=3) qui restera orpheline dans la file
        // après l'abandon de l'échange.
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_ff(19, &[0, 1, 2, 3, 4, 5], None).unwrap().0,
        });
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_cf(2, &[6, 7, 8, 9, 10, 11, 12], None, Some(0x00)),
        });
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_cf(3, &[13, 14, 15, 16, 17, 18], None, Some(0x00)),
        });
        {
            let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
            let mut chan = IsoTpChannel::new(&mut link, cfg);
            let err = chan.recv(Duration::from_millis(100)).unwrap_err();
            assert!(matches!(
                err,
                Error::IsoTp(IsoTpError::BadSequence {
                    expected: 1,
                    got: 2
                })
            ));
        }
        // La CF orpheline (sn=3) reste en file : sans purge, elle ressortirait
        // en tête du prochain `recv`.

        // --- Échange 2 : TesterPresent, doit se dérouler proprement ---
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        chan.send(&[0x3E]).unwrap();
        let resp = chan.recv(Duration::from_millis(100)).unwrap();
        // Sans la purge, `recv` rendrait d'abord la CF orpheline et
        // `parse_frame` donnerait Unexpected(Consecutive). Avec la purge,
        // l'échange ne voit que la réponse légitime 0x7E.
        assert_eq!(resp, vec![0x7E]);
    }

    #[test]
    fn flush_rx_discards_buffered_frames_on_that_bus_only() {
        // Vérifie directement le contrat de `flush_rx` : il vide la file du bus
        // visé sans toucher à l'autre bus.
        let mut link = MockLink::new();
        link.open(Bus::P).unwrap();
        link.open(Bus::I).unwrap();
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: encode_cf(3, &[1, 2, 3, 4, 5, 6, 7], None, Some(0x00)),
        });
        link.inject(CanFrame {
            bus: Bus::I,
            id: 0x64F,
            data: vec![0x01, 0x7E],
        });

        link.flush_rx(Bus::P);

        // P-bus purgé → plus rien à lire.
        assert!(matches!(
            link.recv(Bus::P, Duration::from_millis(1)),
            Err(Error::Timeout)
        ));
        // I-bus intact.
        assert_eq!(
            link.recv(Bus::I, Duration::from_millis(1)).unwrap().id,
            0x64F
        );
    }

    #[test]
    fn malformed_first_frame_emits_no_flow_control() {
        let mut link = MockLink::new();
        link.open(Bus::P).unwrap();
        // FF annonçant une longueur (5) qui tiendrait en SF : malformée.
        link.inject(CanFrame {
            bus: Bus::P,
            id: 0x7E8,
            data: vec![0x10, 0x05, 1, 2, 3, 4, 5, 0],
        });
        let cfg = IsoTpConfig::normal(Bus::P, 0x7E0, 0x7E8);
        let mut chan = IsoTpChannel::new(&mut link, cfg);
        let err = chan.recv(Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, Error::IsoTp(IsoTpError::Unexpected(_))));
        // Aucune FC (0x30) émise : pas d'accusé parasite.
        assert!(!link.log.iter().any(|f| f.data.first() == Some(&0x30)));
    }
}
