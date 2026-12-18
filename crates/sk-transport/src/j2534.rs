// SPDX-License-Identifier: MPL-2.0
//! Backend J2534 (SAE J2534-1 / J2534-2 « PassThru »), **échafaudage testable
//! sans matériel**, derrière un seam enfichable.
//!
//! ## Pourquoi un seam, et pas un binding direct
//!
//! Recherche web du 2026-12-07 : **aucune crate `chipsoft-j2534` sur
//! crates.io** (docs/PHASE-0-RECHERCHE.md §5 « voie A » la citait comme
//! hypothèse ; non confirmée). Les deux crates J2534 Rust réellement publiées
//! enveloppent une **DLL J2534 32 bits** :
//! - `j2534` (jcmnn, v0.3.1, via `libloading`),
//! - `j2534_rust` (rnd-ash, v1.5.0).
//!
//! La DLL du Chipsoft est 32 bits ; un process 64 bits ne peut pas la charger
//! (docs/PHASE-0-RECHERCHE.md §5, ~ligne 235). On NE choisit donc PAS le
//! binding maintenant : ce module définit un **trait [`PassThru`]** (le seam)
//! qu'un binding réel implémentera plus tard, câble en main (DLL 32 bits via
//! pont inter-process, pilote série, etc.). C'est le seul point à écrire le
//! jour de la voiture. Aucune dépendance n'est ajoutée ici : pas de
//! `libloading`, pas de FFI, pas de `#[repr(C)]` ; le binding réel fera la
//! traduction vers les structures C de J2534.
//!
//! [`J2534Link`] implémente [`crate::CanLink`] par-dessus n'importe quel
//! `PassThru`, et ouvre les **deux bus Saab en parallèle** : P-bus CAN 500k
//! (broches 6/14) et I-bus SW-CAN 33,3k (broche 1). Le backend simulé
//! [`tests::FakePassThru`] prouve cette mise en route hors voiture.
//!
//! Ce module ne fait que **lire et écrire des trames CAN brutes** : c'est un
//! transport, pas un service. La garde de lecture seule (WriteGuard) vit plus
//! haut (sk-coding / sk-session), pas ici.

use crate::{Bus, CanFrame, CanLink, Error, Result};
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

// ----------------------------------------------------------------------------
// Constantes J2534 (chaque valeur porte sa source)
// ----------------------------------------------------------------------------

/// ProtocolID J2534-1 pour le CAN brut.
///
/// Source : SAE J2534-1, `CAN = 5` ; confirmé par la crate `j2534` 0.3.1
/// (`Protocol::CAN`) et par roffe/gocan `adapter/passthru`.
pub const CAN: u32 = 5;

/// ProtocolID J2534-2 pour le Single-Wire CAN (GMLAN I-bus).
///
/// Source : SAE J2534-2 `SW_CAN_PS = 0x0000_8008` ; roffe/gocan
/// `adapter/passthru` ; confirmé docs/PHASE-0-RECHERCHE.md §4 (~ligne 215).
pub const SW_CAN_PS: u32 = 0x0000_8008;

/// Flags de connexion « aucun » pour une connexion CAN standard.
///
/// Source : crate `j2534` 0.3.1, exemple :
/// `connect(Protocol::CAN, ConnectFlags::NONE, 500000)`.
pub const CONNECT_FLAGS_NONE: u32 = 0;

/// Flags de connexion routant le canal sur la **broche 1** du J1962 (SW-CAN).
///
/// Source : docs/PHASE-0-RECHERCHE.md §4 (~ligne 215, J2534-2) ; roffe/gocan.
/// `J1962_PINS = 0x0100`. Passé comme flags de `connect` pour l'I-bus afin de
/// router le SW-CAN sur la broche 1 (broches 6/14 réservées au P-bus).
/// TODO(verify-on-car) : sémantique exacte du champ broches dans les flags de
/// connexion du firmware Chipsoft (non prouvé).
pub const J1962_PINS: u32 = 0x0100;

/// Flag d'émission « réveil haute tension » SW-CAN, par trame (`TxFlags`).
///
/// Source : roffe/gocan le positionne à chaque trame SW-CAN ; la valeur
/// `SW_CAN_HV_TX = 0x400` existe en J2534-2.
/// TODO(verify-on-car) : rien ne prouve que le firmware Chipsoft l'applique
/// (docs/PHASE-0-RECHERCHE.md §5, ~ligne 129), ni la cadence réelle attendue.
/// Non positionné par défaut par [`J2534Link`] (voir [`J2534Link::send`]).
pub const SW_CAN_HV_TX: u32 = 0x400;

/// Délai d'émission passé à `PassThruWriteMsgs` ([`J2534Link::send`]).
///
/// Un délai de 0 signifie « mettre en file et revenir aussitôt » (émission
/// asynchrone) : une erreur d'émission (bus-off, pas d'ACK) peut alors ne pas
/// remonter de façon synchrone. Pour une requête diagnostique on veut la
/// confirmation d'émission, d'où un délai borné court plutôt que 0.
/// TODO(verify-on-car) : délai d'émission réellement respecté par le firmware
/// Chipsoft (valeur provisoire, non prouvée câble en main).
const WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// Plafond d'itérations du drain de FIFO dans [`J2534Link::flush_rx`].
///
/// `PassThruReadMsgs` borne en général le nombre de trames rendues par appel ;
/// vider un FIFO plein peut donc demander plusieurs lots. 64 lots couvrent très
/// largement la profondeur d'un FIFO J2534 typique (quelques centaines de
/// trames pour des lots de l'ordre de la dizaine) tout en bornant le travail :
/// au plafond on s'arrête en best-effort, pour ne pas boucler indéfiniment si un
/// bus actif réalimente le FIFO en continu. Valeur d'ingénierie, pas une mesure
/// matérielle. TODO(verify-on-car) : profondeur réelle du FIFO et taille de lot
/// du firmware Chipsoft (ajuster si besoin, non prouvé câble en main).
const FLUSH_DRAIN_MAX_BATCHES: usize = 64;

// ----------------------------------------------------------------------------
// Message PassThru et conversions pures
// ----------------------------------------------------------------------------

/// Message J2534 minimal manipulé par le trait [`PassThru`].
///
/// Correspond à `PASSTHRU_MSG` de SAE J2534-1, réduit à ce dont on a besoin.
/// Pas de `#[repr(C)]` : le binding réel traduira vers la structure C.
///
/// **Format CAN J2534** : pour les protocoles CAN, l'identifiant CAN occupe
/// les **4 premiers octets de `data`, en gros-boutiste (big-endian)**, suivis
/// des octets de données applicatifs. Un message `7E0 : 02 3E 00` se code donc
/// `data = [0x00, 0x00, 0x07, 0xE0, 0x02, 0x3E, 0x00]`.
/// Source : SAE J2534-1 (champ `Data` des protocoles CAN) ; roffe/gocan
/// `adapter/passthru` (préfixe d'ID 4 octets BE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassThruMsg {
    /// ProtocolID du canal ([`CAN`] ou [`SW_CAN_PS`]).
    pub protocol_id: u32,
    /// Drapeaux d'émission (`TxFlags` J2534) ; positionnés à l'écriture.
    pub tx_flags: u32,
    /// État de réception (`RxStatus` J2534) ; renseigné par l'appareil à la
    /// lecture. Ignoré à l'écriture.
    pub rx_status: u32,
    /// Octets du message : 4 octets d'ID CAN (BE) puis les données.
    pub data: Vec<u8>,
}

impl PassThruMsg {
    /// Construit un message d'écriture pour un protocole CAN donné.
    pub fn new(protocol_id: u32, tx_flags: u32, data: Vec<u8>) -> Self {
        Self {
            protocol_id,
            tx_flags,
            rx_status: 0,
            data,
        }
    }
}

/// Convertit une trame CAN saabkit en message PassThru pour `protocol_id`.
///
/// Préfixe l'identifiant 11 bits en 4 octets gros-boutistes devant les données
/// (format CAN J2534, voir [`PassThruMsg`]). Fonction pure, testée.
///
/// Erreurs ([`Error::Malformed`]) : identifiant hors 11 bits (> 0x7FF) ou plus
/// de 8 octets de données (CAN classique). La trame d'entrée n'est pas mutée.
pub fn can_frame_to_msg(frame: &CanFrame, protocol_id: u32, tx_flags: u32) -> Result<PassThruMsg> {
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
    let mut data = Vec::with_capacity(4 + frame.data.len());
    data.extend_from_slice(&(frame.id as u32).to_be_bytes());
    data.extend_from_slice(&frame.data);
    Ok(PassThruMsg::new(protocol_id, tx_flags, data))
}

/// Convertit un message PassThru reçu en trame CAN saabkit sur `bus`.
///
/// Extrait l'identifiant des 4 premiers octets (BE) et le reste en données.
/// Fonction pure, testée ; ne panique jamais.
///
/// Erreurs ([`Error::Malformed`]) : message de moins de 4 octets (pas d'ID
/// complet), identifiant hors 11 bits (> 0x7FF, p. ex. une trame 29 bits non
/// gérée), ou plus de 8 octets de données.
pub fn msg_to_can_frame(msg: &PassThruMsg, bus: Bus) -> Result<CanFrame> {
    if msg.data.len() < 4 {
        return Err(Error::Malformed(format!(
            "PassThru CAN message of {} bytes (< 4-byte id header)",
            msg.data.len()
        )));
    }
    let id = u32::from_be_bytes([msg.data[0], msg.data[1], msg.data[2], msg.data[3]]);
    if id > 0x7FF {
        return Err(Error::Malformed(format!(
            "CAN id {id:#x} out of 11-bit range"
        )));
    }
    let payload = &msg.data[4..];
    if payload.len() > 8 {
        return Err(Error::Malformed(format!(
            "CAN frame of {} bytes (> 8)",
            payload.len()
        )));
    }
    Ok(CanFrame {
        bus,
        id: id as u16,
        data: payload.to_vec(),
    })
}

// ----------------------------------------------------------------------------
// Le seam : trait PassThru
// ----------------------------------------------------------------------------

/// Sous-ensemble minimal des opérations SAE J2534-1 dont [`J2534Link`] a
/// besoin. C'est le **seul point** qu'un binding réel (DLL 32 bits, pilote
/// série…) devra implémenter, câble en main.
///
/// Les erreurs remontent en [`crate::Error`]. On ajoute à cet effet la variante
/// [`Error::Backend`] : un échec J2534 (p. ex. code `0xD4`
/// `ERR_NOT_SUPPORTED` / tension absente côté SW-CAN) n'est ni une
/// [`Error::Io`] Rust (pas de `std::io::Error`), ni une [`Error::Malformed`]
/// (la trame est valide) ; le réduire à l'une des deux travestirait la cause.
///
/// Les signatures sont en **types Rust simples** : pas de FFI ici, le binding
/// réel traduira handles et structures C.
pub trait PassThru {
    /// Ouvre l'appareil PassThru (`PassThruOpen`). À appeler une fois avant
    /// toute connexion de canal.
    fn open(&mut self) -> Result<()>;

    /// Connecte un canal logique (`PassThruConnect`) pour `protocol_id` avec
    /// `flags` de connexion et `baud` (bit/s). Renvoie un **handle de canal**
    /// opaque, à passer aux appels suivants.
    fn connect(&mut self, protocol_id: u32, flags: u32, baud: u32) -> Result<u32>;

    /// Pose un filtre PASS sur un canal (`PassThruStartMsgFilter`,
    /// `FilterType = PASS_FILTER`). `mask` et `pattern` sont des messages dont
    /// seuls comptent les octets : un bit de masque à 0 = « indifférent ».
    /// Renvoie un identifiant de filtre opaque. Voir [`J2534Link::open`] pour
    /// l'usage « tout passer ».
    fn start_pass_filter(
        &mut self,
        channel: u32,
        mask: &PassThruMsg,
        pattern: &PassThruMsg,
    ) -> Result<u32>;

    /// Écrit des messages sur un canal (`PassThruWriteMsgs`), au plus pendant
    /// `timeout`. Renvoie le nombre de messages effectivement émis.
    fn write_msgs(
        &mut self,
        channel: u32,
        msgs: &[PassThruMsg],
        timeout: Duration,
    ) -> Result<usize>;

    /// Lit les messages disponibles sur un canal (`PassThruReadMsgs`), en
    /// attendant jusqu'à `timeout`. Renvoie les messages lus (vecteur vide si
    /// rien n'est arrivé dans le délai ; [`J2534Link::recv`] le traduit en
    /// [`Error::Timeout`]).
    fn read_msgs(&mut self, channel: u32, timeout: Duration) -> Result<Vec<PassThruMsg>>;

    /// Déconnecte un canal (`PassThruDisconnect`).
    fn disconnect(&mut self, channel: u32) -> Result<()>;

    /// Ferme l'appareil (`PassThruClose`).
    fn close(&mut self) -> Result<()>;
}

// ----------------------------------------------------------------------------
// J2534Link : CanLink par-dessus un PassThru
// ----------------------------------------------------------------------------

/// Lien CAN à deux bus implémenté sur un [`PassThru`] enfichable.
///
/// Un canal J2534 est ouvert **par bus** et mémorisé par son handle :
/// - [`Bus::P`] : [`CAN`] / [`CONNECT_FLAGS_NONE`] / 500000 bit/s (broches
///   6/14) ;
/// - [`Bus::I`] : [`SW_CAN_PS`] / [`J1962_PINS`] / 33333 bit/s (broche 1).
///
/// Les débits proviennent de [`Bus::bitrate`] (source unique, non redéfinie
/// ici).
pub struct J2534Link<P: PassThru> {
    pt: P,
    device_open: bool,
    /// Handle de canal par bus ouvert.
    channels: HashMap<Bus, u32>,
    /// Trames déjà lues d'un lot `read_msgs` mais pas encore rendues, par bus.
    /// `PassThruReadMsgs` remonte souvent plusieurs trames d'un coup (p. ex. le
    /// FF puis les CF d'un message ISO-TP multi-trames) ; les jeter casserait le
    /// réassemblage. On les met en tampon et [`CanLink::recv`] les rend une par
    /// une, dans l'ordre.
    rx_buffer: HashMap<Bus, VecDeque<PassThruMsg>>,
}

impl<P: PassThru> J2534Link<P> {
    /// Construit le lien à partir d'un backend `PassThru` (réel ou simulé).
    /// N'ouvre rien : la connexion a lieu au premier [`CanLink::open`].
    pub fn new(pt: P) -> Self {
        Self {
            pt,
            device_open: false,
            channels: HashMap::new(),
            rx_buffer: HashMap::new(),
        }
    }

    /// Accès en lecture au backend (utile aux tests et à l'introspection).
    pub fn passthru(&self) -> &P {
        &self.pt
    }

    /// Paramètres de connexion J2534 d'un bus : `(protocol_id, flags, baud)`.
    fn connect_params(bus: Bus) -> (u32, u32) {
        match bus {
            Bus::P => (CAN, CONNECT_FLAGS_NONE),
            Bus::I => (SW_CAN_PS, J1962_PINS),
        }
    }
}

impl<P: PassThru> CanLink for J2534Link<P> {
    /// Ouvre le canal du bus. Ouvre l'appareil au premier appel, puis connecte
    /// le canal, puis pose un filtre « tout passer ».
    ///
    /// **Idempotent** : ré-ouvrir un bus déjà ouvert est un `Ok(())` sans
    /// effet (on ne reconnecte pas, on ne reconstruit pas de filtre). Choix
    /// retenu pour que l'appelant puisse appeler `open` sans suivre lui-même
    /// l'état ; il est cohérent avec [`crate::MockLink::open`].
    fn open(&mut self, bus: Bus) -> Result<()> {
        if self.channels.contains_key(&bus) {
            return Ok(());
        }
        if !self.device_open {
            self.pt.open()?;
            self.device_open = true;
        }
        let (protocol_id, flags) = Self::connect_params(bus);
        let channel = self.pt.connect(protocol_id, flags, bus.bitrate())?;

        // Filtre « tout passer » : masque et motif à 4 octets d'ID nuls. Un
        // masque nul signifie « tous les bits indifférents », donc tout
        // identifiant CAN est accepté. Sans filtre, beaucoup de pilotes J2534
        // ne remontent aucune trame (PassThruReadMsgs reste vide). Les
        // identifiants/filtres fins éventuels sont TODO(verify-on-car).
        let mask = PassThruMsg::new(protocol_id, 0, vec![0x00, 0x00, 0x00, 0x00]);
        let pattern = PassThruMsg::new(protocol_id, 0, vec![0x00, 0x00, 0x00, 0x00]);
        // Si le filtre échoue, le canal est déjà connecté mais pas encore
        // enregistré dans `self.channels` : `Drop` (qui n'itère que
        // `self.channels`) ne le déconnecterait jamais → fuite de canal. On le
        // déconnecte ici en best-effort (`let _ =` : on ne masque pas l'erreur
        // d'origine du filtre, qu'on propage) avant de sortir. Le cas où
        // `connect` lui-même échoue est hors périmètre (aucun canal à rendre).
        if let Err(e) = self.pt.start_pass_filter(channel, &mask, &pattern) {
            let _ = self.pt.disconnect(channel);
            return Err(e);
        }

        self.channels.insert(bus, channel);
        Ok(())
    }

    fn send(&mut self, frame: &CanFrame) -> Result<()> {
        let channel = *self
            .channels
            .get(&frame.bus)
            .ok_or(Error::BusNotOpen(frame.bus))?;
        let (protocol_id, _) = Self::connect_params(frame.bus);
        // TxFlags = 0 par défaut. Le réveil haute tension SW-CAN
        // ([`SW_CAN_HV_TX`]) n'est pas positionné : son application par le
        // firmware Chipsoft n'est pas prouvée (TODO(verify-on-car), §5).
        let tx_flags = 0;
        let msg = can_frame_to_msg(frame, protocol_id, tx_flags)?;
        // On n'émet qu'UNE trame : `n` vaut donc 0 ou 1. `write_msgs` renvoyant
        // `Ok(0)` signifie « rien émis/confirmé dans `WRITE_TIMEOUT` » : le
        // boîtier n'a pas confirmé l'émission, on le remonte en [`Error::Backend`]
        // (et non `Ok(())`, qui laisserait croire la trame partie, ni
        // [`Error::Timeout`] que `recv` réserve à une absence de réception). Tout
        // `n != 1` est anormal pour un seul message et doit remonter.
        let n = self.pt.write_msgs(channel, &[msg], WRITE_TIMEOUT)?;
        if n != 1 {
            return Err(Error::Backend(format!(
                "write_msgs confirmed {n}/1 frame within WRITE_TIMEOUT"
            )));
        }
        Ok(())
    }

    fn recv(&mut self, bus: Bus, timeout: Duration) -> Result<CanFrame> {
        let channel = *self.channels.get(&bus).ok_or(Error::BusNotOpen(bus))?;

        // Sert d'abord le surplus d'un lot précédent (voir `rx_buffer`) : sans
        // cela, un `read_msgs` qui remonte plusieurs trames n'en rendrait qu'une
        // et perdrait les suivantes — fatal au réassemblage ISO-TP multi-trames.
        if let Some(msg) = self.rx_buffer.get_mut(&bus).and_then(VecDeque::pop_front) {
            return msg_to_can_frame(&msg, bus);
        }

        let mut msgs = self.pt.read_msgs(channel, timeout)?.into_iter();
        // Le canal est dédié à un bus : toute trame lue appartient à `bus`. On
        // rend la première ; rien de lu dans le délai → Timeout.
        let first = msgs.next().ok_or(Error::Timeout)?;
        // Empile le surplus (ordre préservé) pour les prochains appels.
        let rest: VecDeque<PassThruMsg> = msgs.collect();
        if !rest.is_empty() {
            self.rx_buffer.entry(bus).or_default().extend(rest);
        }
        msg_to_can_frame(&first, bus)
    }

    fn flush_rx(&mut self, bus: Bus) {
        // Vide le surplus déjà lu d'un lot précédent mais pas encore rendu
        // (voir le champ `rx_buffer`) : c'est là que survit une trame orpheline
        // d'un échange ISO-TP avorté.
        if let Some(q) = self.rx_buffer.get_mut(&bus) {
            q.clear();
        }
        // Draine aussi ce que le pilote J2534 garde en file côté matériel :
        // sans cela, une trame orpheline encore dans le FIFO ressortirait au
        // prochain `read_msgs`. Lecture non bloquante (délai nul), résultat
        // ignoré. N'est exécutée que si le canal du bus est ouvert.
        //
        // Boucle de drain : un seul `read_msgs` peut ne remonter qu'un lot
        // partiel du FIFO (le pilote borne souvent le nombre de trames par
        // appel) ; on relit tant qu'un lot NON vide revient. Plafond
        // `FLUSH_DRAIN_MAX_BATCHES` pour ne pas boucler indéfiniment si un bus
        // actif (p. ex. le trafic périodique GMLAN) réalimente le FIFO plus vite
        // qu'on ne le vide : au plafond on s'arrête en best-effort (une purge
        // parfaite d'un bus vivant est de toute façon impossible). Une erreur de
        // `read_msgs` stoppe aussi la boucle : `flush_rx` renvoie `()` et
        // n'escalade pas.
        // TODO(verify-on-car) : sémantique exacte d'un `PassThruReadMsgs` à
        // délai nul sur le firmware Chipsoft (retour immédiat attendu, non
        // prouvé câble en main).
        if let Some(&channel) = self.channels.get(&bus) {
            for _ in 0..FLUSH_DRAIN_MAX_BATCHES {
                match self.pt.read_msgs(channel, Duration::from_millis(0)) {
                    // Lot non vide : on continue de drainer.
                    Ok(batch) if !batch.is_empty() => {}
                    // FIFO vidé (lot vide) ou erreur : on s'arrête (best-effort).
                    _ => break,
                }
            }
        }
    }
}

impl<P: PassThru> Drop for J2534Link<P> {
    /// Rend les ressources J2534 : déconnecte chaque canal ouvert puis ferme
    /// l'appareil. Les erreurs sont absorbées (un `Drop` ne peut pas les
    /// remonter). Sans cette fermeture, un appareil laissé ouvert par
    /// `PassThruOpen` peut refuser la prochaine ouverture (« device busy »)
    /// jusqu'à la fin du process.
    fn drop(&mut self) {
        let channels: Vec<u32> = self.channels.values().copied().collect();
        for channel in channels {
            let _ = self.pt.disconnect(channel);
        }
        if self.device_open {
            let _ = self.pt.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    /// Compteurs observés **après** la destruction de [`J2534Link`] (qui possède
    /// le backend) : un clone partagé reste lisible une fois le lien détruit, ce
    /// qui permet de vérifier que `Drop` déconnecte les canaux et ferme
    /// l'appareil.
    #[derive(Clone, Default)]
    struct DropSpy {
        disconnects: Rc<Cell<u32>>,
        closes: Rc<Cell<u32>>,
    }

    /// Backend PassThru simulé : file de messages par canal, journal des
    /// connexions/filtres/écritures. Prouve la logique de mise en route sans
    /// matériel. En option, boucle localement les écritures vers la lecture du
    /// même canal (`loopback`) pour éprouver un aller-retour send→recv.
    struct FakePassThru {
        open_calls: u32,
        next_handle: u32,
        /// `(protocol_id, flags, baud, handle)` pour chaque connexion.
        connections: Vec<(u32, u32, u32, u32)>,
        /// `(channel, mask, pattern)` pour chaque filtre posé.
        filters: Vec<(u32, PassThruMsg, PassThruMsg)>,
        /// `(channel, message)` pour chaque écriture.
        writes: Vec<(u32, PassThruMsg)>,
        /// Files de lecture par canal.
        rx: HashMap<u32, VecDeque<PassThruMsg>>,
        loopback: bool,
        /// Si `Some(n)`, `read_msgs` ne rend qu'au plus `n` trames par appel
        /// (comme un pilote J2534 qui borne la taille de lot) ; `None` = tout le
        /// contenu de la file d'un coup. Sert à éprouver le drain multi-lots de
        /// `flush_rx`.
        rx_batch_cap: Option<usize>,
        /// Si vrai, `write_msgs` ne confirme AUCUNE trame (renvoie `Ok(0)`),
        /// comme un boîtier qui n'a rien émis dans le délai. Sert à éprouver la
        /// vérification du compte d'émission dans `send`.
        write_reports_zero: bool,
        /// Si vrai, `start_pass_filter` échoue : sert à éprouver que `open`
        /// déconnecte le canal déjà connecté (pas de fuite).
        fail_filter: bool,
        /// Compteurs de fermeture, partageables pour inspection après `Drop`.
        spy: DropSpy,
    }

    impl FakePassThru {
        fn new() -> Self {
            Self {
                open_calls: 0,
                next_handle: 0,
                connections: Vec::new(),
                filters: Vec::new(),
                writes: Vec::new(),
                rx: HashMap::new(),
                loopback: false,
                rx_batch_cap: None,
                write_reports_zero: false,
                fail_filter: false,
                spy: DropSpy::default(),
            }
        }

        fn with_loopback() -> Self {
            Self {
                loopback: true,
                ..Self::new()
            }
        }

        /// Backend qui borne chaque `read_msgs` à `cap` trames.
        fn with_rx_batch_cap(cap: usize) -> Self {
            Self {
                rx_batch_cap: Some(cap),
                ..Self::new()
            }
        }

        /// Backend dont `write_msgs` ne confirme aucune émission (`Ok(0)`).
        fn with_write_reports_zero() -> Self {
            Self {
                write_reports_zero: true,
                ..Self::new()
            }
        }

        /// Backend dont `start_pass_filter` échoue.
        fn with_failing_filter() -> Self {
            Self {
                fail_filter: true,
                ..Self::new()
            }
        }

        /// Renvoie un handle partagé sur les compteurs de fermeture, à récupérer
        /// **avant** de confier le backend au [`J2534Link`].
        fn spy(&self) -> DropSpy {
            self.spy.clone()
        }

        /// Injecte un message dans la file de lecture d'un canal (comme si un
        /// nœud distant l'avait émis).
        fn inject(&mut self, channel: u32, msg: PassThruMsg) {
            self.rx.entry(channel).or_default().push_back(msg);
        }
    }

    impl PassThru for FakePassThru {
        fn open(&mut self) -> Result<()> {
            self.open_calls += 1;
            Ok(())
        }

        fn connect(&mut self, protocol_id: u32, flags: u32, baud: u32) -> Result<u32> {
            if self.open_calls == 0 {
                return Err(Error::Backend("connect before open".into()));
            }
            let handle = self.next_handle;
            self.next_handle += 1;
            self.connections.push((protocol_id, flags, baud, handle));
            self.rx.entry(handle).or_default();
            Ok(handle)
        }

        fn start_pass_filter(
            &mut self,
            channel: u32,
            mask: &PassThruMsg,
            pattern: &PassThruMsg,
        ) -> Result<u32> {
            if self.fail_filter {
                return Err(Error::Backend("filter rejected".into()));
            }
            self.filters.push((channel, mask.clone(), pattern.clone()));
            Ok(self.filters.len() as u32 - 1)
        }

        fn write_msgs(
            &mut self,
            channel: u32,
            msgs: &[PassThruMsg],
            _timeout: Duration,
        ) -> Result<usize> {
            for m in msgs {
                self.writes.push((channel, m.clone()));
                if self.loopback {
                    self.rx.entry(channel).or_default().push_back(m.clone());
                }
            }
            if self.write_reports_zero {
                // Rien confirmé dans le délai : le boîtier n'a pas émis.
                return Ok(0);
            }
            Ok(msgs.len())
        }

        fn read_msgs(&mut self, channel: u32, _timeout: Duration) -> Result<Vec<PassThruMsg>> {
            let cap = self.rx_batch_cap;
            let q = self.rx.entry(channel).or_default();
            if q.is_empty() {
                return Ok(Vec::new());
            }
            // Avec un plafond de lot, on ne rend qu'au plus `n` trames par appel
            // (le reste attend le prochain `read_msgs`), comme un pilote J2534.
            let take = match cap {
                Some(n) => n.min(q.len()),
                None => q.len(),
            };
            Ok(q.drain(..take).collect())
        }

        fn disconnect(&mut self, _channel: u32) -> Result<()> {
            self.spy.disconnects.set(self.spy.disconnects.get() + 1);
            Ok(())
        }

        fn close(&mut self) -> Result<()> {
            self.spy.closes.set(self.spy.closes.get() + 1);
            Ok(())
        }
    }

    // ---- Conversions pures ----

    #[test]
    fn can_frame_round_trip() {
        let frame = CanFrame {
            bus: Bus::P,
            id: 0x7E0,
            data: vec![0x02, 0x3E, 0x00],
        };
        let msg = can_frame_to_msg(&frame, CAN, 0).unwrap();
        // 4 octets d'ID BE puis les données.
        assert_eq!(msg.data, vec![0x00, 0x00, 0x07, 0xE0, 0x02, 0x3E, 0x00]);
        let back = msg_to_can_frame(&msg, Bus::P).unwrap();
        assert_eq!(back, frame);
    }

    #[test]
    fn to_msg_rejects_id_out_of_11_bits() {
        let frame = CanFrame {
            bus: Bus::P,
            id: 0x800,
            data: vec![],
        };
        assert!(matches!(
            can_frame_to_msg(&frame, CAN, 0),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn from_msg_rejects_short_message() {
        // Moins de 4 octets : pas d'en-tête d'ID complet, pas de panique.
        let msg = PassThruMsg::new(CAN, 0, vec![0x00, 0x00, 0x07]);
        assert!(matches!(
            msg_to_can_frame(&msg, Bus::P),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn from_msg_rejects_id_out_of_11_bits() {
        // ID 0x800 encodé en 4 octets BE : au-delà de 11 bits.
        let msg = PassThruMsg::new(CAN, 0, vec![0x00, 0x00, 0x08, 0x00, 0xAA]);
        assert!(matches!(
            msg_to_can_frame(&msg, Bus::P),
            Err(Error::Malformed(_))
        ));
    }

    // ---- Mise en route des deux canaux ----

    #[test]
    fn open_connects_both_channels_with_saab_params() {
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        link.open(Bus::I).unwrap();

        let pt = link.passthru();
        // L'appareil n'est ouvert qu'une fois pour les deux bus.
        assert_eq!(pt.open_calls, 1);
        // P-bus : CAN / NONE / 500000. I-bus : SW_CAN_PS / J1962_PINS / 33333.
        assert!(pt
            .connections
            .iter()
            .any(|&(p, f, b, _)| p == CAN && f == CONNECT_FLAGS_NONE && b == 500_000));
        assert!(pt
            .connections
            .iter()
            .any(|&(p, f, b, _)| p == SW_CAN_PS && f == J1962_PINS && b == 33_333));
        // Un filtre « tout passer » par canal.
        assert_eq!(pt.filters.len(), 2);
        for (_, mask, pattern) in &pt.filters {
            assert_eq!(mask.data, vec![0, 0, 0, 0]);
            assert_eq!(pattern.data, vec![0, 0, 0, 0]);
        }
    }

    #[test]
    fn open_is_idempotent() {
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        link.open(Bus::P).unwrap();
        // Une seule connexion malgré deux open du même bus.
        assert_eq!(link.passthru().connections.len(), 1);
    }

    // ---- Aller-retour send → recv ----

    #[test]
    fn send_then_recv_round_trip_gmlan_frame() {
        let mut link = J2534Link::new(FakePassThru::with_loopback());
        link.open(Bus::P).unwrap();
        let frame = CanFrame {
            bus: Bus::P,
            id: 0x7E0,
            data: vec![0x02, 0x3E, 0x00], // TesterPresent GMLAN
        };
        link.send(&frame).unwrap();
        let got = link.recv(Bus::P, Duration::from_millis(10)).unwrap();
        assert_eq!(got, frame);
    }

    #[test]
    fn recv_reads_injected_frame_on_i_bus() {
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::I).unwrap();
        // Injecte une trame sur le canal réellement ouvert pour l'I-bus (accès
        // aux champs privés depuis le module de test).
        let channel = link.channels[&Bus::I];
        let msg = can_frame_to_msg(
            &CanFrame {
                bus: Bus::I,
                id: 0x64F,
                data: vec![0x01, 0x7E],
            },
            SW_CAN_PS,
            0,
        )
        .unwrap();
        link.pt.inject(channel, msg);

        let got = link.recv(Bus::I, Duration::from_millis(10)).unwrap();
        assert_eq!(got.id, 0x64F);
        assert_eq!(got.data, vec![0x01, 0x7E]);
    }

    #[test]
    fn recv_times_out_when_nothing_arrives() {
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        let err = link.recv(Bus::P, Duration::from_millis(1)).unwrap_err();
        assert!(matches!(err, Error::Timeout));
    }

    #[test]
    fn send_errors_when_write_confirms_nothing() {
        // `write_msgs` renvoie Ok(0) (rien émis dans le délai) : send doit le
        // remonter en Error::Backend, pas en Ok(()).
        let mut link = J2534Link::new(FakePassThru::with_write_reports_zero());
        link.open(Bus::P).unwrap();
        let frame = CanFrame {
            bus: Bus::P,
            id: 0x7E0,
            data: vec![0x02, 0x3E, 0x00],
        };
        assert!(matches!(link.send(&frame), Err(Error::Backend(_))));
    }

    #[test]
    fn send_ok_when_write_confirms_the_frame() {
        // Écriture normale (compte = 1) → Ok(()).
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        let frame = CanFrame {
            bus: Bus::P,
            id: 0x7E0,
            data: vec![0x02, 0x3E, 0x00],
        };
        assert!(link.send(&frame).is_ok());
    }

    // ---- Échec du filtre à l'ouverture : pas de fuite de canal ----

    #[test]
    fn open_disconnects_channel_when_filter_fails() {
        // start_pass_filter échoue : le canal a été connecté mais ne sera jamais
        // enregistré. open doit le déconnecter avant de propager l'erreur, sinon
        // Drop (qui n'itère que les canaux enregistrés) le laisserait fuir.
        let pt = FakePassThru::with_failing_filter();
        let spy = pt.spy();
        let mut link = J2534Link::new(pt);
        assert!(link.open(Bus::P).is_err());
        // Le canal fraîchement connecté a bien été déconnecté (best-effort).
        assert_eq!(spy.disconnects.get(), 1);
        // Rien n'est enregistré : Drop ne redéconnectera pas ce canal.
        assert!(link.channels.is_empty());
        // Après Drop : pas de double-déconnexion (toujours 1), et l'appareil
        // ouvert par open() est fermé une seule fois.
        drop(link);
        assert_eq!(spy.disconnects.get(), 1);
        assert_eq!(spy.closes.get(), 1);
    }

    // ---- Bus non ouvert ----

    #[test]
    fn send_on_unopened_bus_errors() {
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        let frame = CanFrame {
            bus: Bus::I,
            id: 0x24F,
            data: vec![0x01, 0x3E],
        };
        assert!(matches!(link.send(&frame), Err(Error::BusNotOpen(Bus::I))));
    }

    #[test]
    fn recv_on_unopened_bus_errors() {
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        let err = link.recv(Bus::I, Duration::from_millis(1)).unwrap_err();
        assert!(matches!(err, Error::BusNotOpen(Bus::I)));
    }

    // ---- Lot multi-trames : aucune trame perdue ----

    #[test]
    fn recv_returns_every_frame_of_a_batch_in_order() {
        // Un seul read_msgs remonte plusieurs trames (cas ISO-TP multi-trames) :
        // recv doit toutes les rendre, dans l'ordre, sans en jeter.
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        let channel = link.channels[&Bus::P];
        for marker in [0x10u8, 0x21, 0x22] {
            let msg = can_frame_to_msg(
                &CanFrame {
                    bus: Bus::P,
                    id: 0x7E8,
                    data: vec![marker],
                },
                CAN,
                0,
            )
            .unwrap();
            link.pt.inject(channel, msg);
        }
        // Les trois trames étaient toutes en file au 1er read_msgs.
        let a = link.recv(Bus::P, Duration::from_millis(10)).unwrap();
        let b = link.recv(Bus::P, Duration::from_millis(10)).unwrap();
        let c = link.recv(Bus::P, Duration::from_millis(10)).unwrap();
        assert_eq!((a.data[0], b.data[0], c.data[0]), (0x10, 0x21, 0x22));
        // File vidée → Timeout.
        assert!(matches!(
            link.recv(Bus::P, Duration::from_millis(1)),
            Err(Error::Timeout)
        ));
    }

    // ---- Isolation inter-bus ----

    #[test]
    fn recv_does_not_return_other_bus_frames() {
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        link.open(Bus::I).unwrap();
        // Trame disponible sur le seul I-bus.
        let i_channel = link.channels[&Bus::I];
        let msg = can_frame_to_msg(
            &CanFrame {
                bus: Bus::I,
                id: 0x64F,
                data: vec![0x01, 0x7E],
            },
            SW_CAN_PS,
            0,
        )
        .unwrap();
        link.pt.inject(i_channel, msg);
        // recv(P) ne doit pas voler la trame de l'I-bus : il expire.
        assert!(matches!(
            link.recv(Bus::P, Duration::from_millis(1)),
            Err(Error::Timeout)
        ));
        // Elle reste disponible sur l'I-bus.
        assert_eq!(
            link.recv(Bus::I, Duration::from_millis(10)).unwrap().id,
            0x64F
        );
    }

    // ---- Purge du tampon de réception (flush_rx) ----

    #[test]
    fn flush_rx_empties_pending_software_buffer() {
        // Un lot multi-trames laisse du surplus dans `rx_buffer` après le 1er
        // recv ; flush_rx doit le vider pour qu'il ne contamine pas l'échange
        // suivant.
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        let channel = link.channels[&Bus::P];
        for marker in [0x21u8, 0x22, 0x23] {
            let msg = can_frame_to_msg(
                &CanFrame {
                    bus: Bus::P,
                    id: 0x7E8,
                    data: vec![marker],
                },
                CAN,
                0,
            )
            .unwrap();
            link.pt.inject(channel, msg);
        }
        // 1er recv : rend la 1re trame, met les deux autres en tampon.
        link.recv(Bus::P, Duration::from_millis(10)).unwrap();
        assert!(!link.rx_buffer[&Bus::P].is_empty());

        link.flush_rx(Bus::P);

        // Tampon vidé → plus rien à rendre.
        assert!(matches!(
            link.recv(Bus::P, Duration::from_millis(1)),
            Err(Error::Timeout)
        ));
    }

    #[test]
    fn flush_rx_drains_device_fifo() {
        // Une trame orpheline encore dans le FIFO du pilote (jamais lue) doit
        // aussi être drainée par flush_rx, sinon elle ressortirait au prochain
        // read_msgs.
        let mut link = J2534Link::new(FakePassThru::new());
        link.open(Bus::P).unwrap();
        let channel = link.channels[&Bus::P];
        let msg = can_frame_to_msg(
            &CanFrame {
                bus: Bus::P,
                id: 0x7E8,
                data: vec![0x21, 0xAA],
            },
            CAN,
            0,
        )
        .unwrap();
        link.pt.inject(channel, msg);

        link.flush_rx(Bus::P);

        assert!(matches!(
            link.recv(Bus::P, Duration::from_millis(1)),
            Err(Error::Timeout)
        ));
    }

    #[test]
    fn flush_rx_drains_fifo_across_multiple_batches() {
        // Le pilote ne rend que 16 trames par `read_msgs` alors que 17 sont en
        // file : un seul appel en laisserait une orpheline. flush_rx doit
        // boucler jusqu'à vider le FIFO ; le recv suivant doit expirer.
        let mut link = J2534Link::new(FakePassThru::with_rx_batch_cap(16));
        link.open(Bus::P).unwrap();
        let channel = link.channels[&Bus::P];
        for i in 0..17u8 {
            let msg = can_frame_to_msg(
                &CanFrame {
                    bus: Bus::P,
                    id: 0x7E8,
                    data: vec![i],
                },
                CAN,
                0,
            )
            .unwrap();
            link.pt.inject(channel, msg);
        }

        link.flush_rx(Bus::P);

        // FIFO entièrement drainé malgré le plafond de lot → plus rien à lire.
        assert!(matches!(
            link.recv(Bus::P, Duration::from_millis(1)),
            Err(Error::Timeout)
        ));
    }

    #[test]
    fn flush_rx_on_unopened_bus_is_noop() {
        // flush_rx sur un bus jamais ouvert ne doit pas paniquer.
        let mut link = J2534Link::new(FakePassThru::new());
        link.flush_rx(Bus::I);
    }

    // ---- Fermeture des ressources au Drop ----

    #[test]
    fn drop_disconnects_channels_and_closes_device() {
        let pt = FakePassThru::new();
        let spy = pt.spy();
        {
            let mut link = J2534Link::new(pt);
            link.open(Bus::P).unwrap();
            link.open(Bus::I).unwrap();
        } // Drop ici.
          // Les deux canaux déconnectés, l'appareil fermé une fois.
        assert_eq!(spy.disconnects.get(), 2);
        assert_eq!(spy.closes.get(), 1);
    }

    #[test]
    fn drop_without_open_closes_nothing() {
        // Un lien jamais ouvert ne doit ni déconnecter ni fermer (device_open
        // reste faux).
        let pt = FakePassThru::new();
        let spy = pt.spy();
        drop(J2534Link::new(pt));
        assert_eq!(spy.disconnects.get(), 0);
        assert_eq!(spy.closes.get(), 0);
    }
}
