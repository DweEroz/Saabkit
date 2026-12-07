// SPDX-License-Identifier: AGPL-3.0-only
//! ISO-TP (ISO 15765-2) par-dessus [`CanLink`].
//!
//! Segmentation et réassemblage des messages diagnostiques en trames CAN
//! classiques (≤ 8 octets). Comme tous les outils Saab existants (gocan,
//! TrionicCANLib), saabkit fait son ISO-TP lui-même sur du CAN brut plutôt
//! que de s'appuyer sur l'`ISO15765` du J2534 : contrôle total, portable sur
//! un mode SLCAN/CANHacker (docs/PHASE-0-RECHERCHE.md, §3).
//!
//! Le protocole suit la description publique d'ISO 15765-2 (la norme
//! elle-même est payante) :
//! - **SF** (Single Frame, PCI `0x0_`) : ≤ 7 octets utiles en CAN classique
//!   (6 avec adressage étendu) ;
//! - **FF** (First Frame, `0x1_`) : longueur totale sur 12 bits ;
//! - **CF** (Consecutive Frame, `0x2_`) : numéro de séquence 0..15 cyclique ;
//! - **FC** (Flow Control, `0x3_`) : FlowStatus (0 = CTS, 1 = WAIT, 2 =
//!   OVFLW), BlockSize, STmin.
//!
//! **Adressage étendu** (GMLAN fonctionnel) : un octet d'adresse (0xFE pour le
//! fonctionnel GMLAN, cf. docs/PHASE-0-RECHERCHE.md : `0x101 : FE 01 3E`)
//! précède le PCI quand il est présent ; le SF tombe alors à 6 octets utiles.
//!
//! **Remplissage** : GMLAN remplit chaque trame à 8 octets avec 0x00 (gocan) ;
//! [`IsoTpParams::pad`] le rend configurable (défaut `Some(0x00)`).

use crate::{Bus, CanFrame, CanLink, Error, Result};
use std::fmt;
use std::time::{Duration, Instant};

/// FlowStatus d'une trame de contrôle de flux (ISO 15765-2, PCI `0x3_`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowStatus {
    /// ClearToSend : l'émetteur peut envoyer le bloc de CF suivant.
    Cts,
    /// Wait : attendre une nouvelle FC avant d'émettre.
    Wait,
    /// Overflow : le récepteur ne peut pas accueillir le message, abandon.
    Overflow,
}

impl FlowStatus {
    /// Demi-octet FlowStatus porté par le PCI (`0x3F` → ce nibble).
    pub fn code(self) -> u8 {
        match self {
            FlowStatus::Cts => 0,
            FlowStatus::Wait => 1,
            FlowStatus::Overflow => 2,
        }
    }

    /// Décode le demi-octet FlowStatus.
    pub fn from_code(code: u8) -> std::result::Result<Self, IsoTpError> {
        match code {
            0 => Ok(FlowStatus::Cts),
            1 => Ok(FlowStatus::Wait),
            2 => Ok(FlowStatus::Overflow),
            other => Err(IsoTpError::BadFlowStatus(other)),
        }
    }
}

/// Information de contrôle de protocole (PCI) décodée d'une trame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pci {
    /// Single Frame : message complet de `len` octets (1..=7, ou 1..=6 avec
    /// adressage étendu).
    Single { len: u8 },
    /// First Frame : début d'un message de `len` octets au total (0..=4095).
    First { len: usize },
    /// Consecutive Frame : numéro de séquence `sn` (0..=15, cyclique).
    Consecutive { sn: u8 },
    /// Flow Control.
    Flow { fs: FlowStatus, bs: u8, stmin: u8 },
}

/// Erreur propre à la couche ISO-TP.
///
/// `Display` est un court texte technique anglais (journaux, développeurs) ;
/// les binaires rendent chaque variante depuis leur catalogue FR/EN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsoTpError {
    /// Trame vide (pas même le PCI).
    Empty,
    /// Trame trop courte pour son PCI (`need` octets attendus, `got` reçus).
    Truncated { need: usize, got: usize },
    /// Demi-octet de type PCI inconnu (ni 0x0/0x1/0x2/0x3).
    BadPci(u8),
    /// Single Frame de longueur 0 (interdite en CAN classique).
    ZeroLengthSingle,
    /// FlowStatus réservé/inconnu dans une FC.
    BadFlowStatus(u8),
    /// Message trop long pour un FF (longueur > 4095 octets).
    PayloadTooLong(usize),
    /// Pas de FC reçue dans N_Bs après l'émission d'un FF/bloc.
    FlowControlTimeout,
    /// Pas de CF reçu dans N_Cr pendant le réassemblage.
    ConsecutiveTimeout,
    /// FC `OVFLW` : le récepteur refuse le message.
    Overflow,
    /// Trop de FC `WAIT` consécutives (borne [`IsoTpParams::max_wait`]).
    WaitLimitExceeded(u32),
    /// Numéro de séquence CF inattendu pendant le réassemblage.
    BadSequence { expected: u8, got: u8 },
    /// Trame reçue de type inattendu dans l'état courant (p. ex. une CF
    /// comme première trame, ou autre chose qu'une FC quand on l'attend).
    Unexpected(Pci),
}

impl fmt::Display for IsoTpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IsoTpError::Empty => write!(f, "empty frame"),
            IsoTpError::Truncated { need, got } => {
                write!(f, "truncated frame: need {need} bytes, got {got}")
            }
            IsoTpError::BadPci(b) => write!(f, "unknown PCI type in {b:#04x}"),
            IsoTpError::ZeroLengthSingle => write!(f, "single frame with length 0"),
            IsoTpError::BadFlowStatus(c) => write!(f, "reserved flow status {c:#x}"),
            IsoTpError::PayloadTooLong(n) => write!(f, "payload too long for a first frame: {n}"),
            IsoTpError::FlowControlTimeout => write!(f, "flow control timeout (N_Bs)"),
            IsoTpError::ConsecutiveTimeout => write!(f, "consecutive frame timeout (N_Cr)"),
            IsoTpError::Overflow => write!(f, "receiver overflow (FC OVFLW)"),
            IsoTpError::WaitLimitExceeded(n) => write!(f, "too many FC WAIT ({n})"),
            IsoTpError::BadSequence { expected, got } => {
                write!(f, "bad sequence number: expected {expected}, got {got}")
            }
            IsoTpError::Unexpected(p) => write!(f, "unexpected frame: {p:?}"),
        }
    }
}

impl std::error::Error for IsoTpError {}

/// Convertit un STmin ISO 15765-2 en durée.
///
/// 0x00–0x7F : millisecondes ; 0xF1–0xF9 : 100–900 µs. Les valeurs réservées
/// (0x80–0xF0, 0xFA–0xFF) sont ramenées à la valeur maximale 127 ms, comme le
/// recommande la norme en réception.
pub fn stmin_to_duration(stmin: u8) -> Duration {
    match stmin {
        0x00..=0x7F => Duration::from_millis(stmin as u64),
        0xF1..=0xF9 => Duration::from_micros((stmin as u64 - 0xF0) * 100),
        _ => Duration::from_millis(127),
    }
}

/// Nombre d'octets utiles d'une SF selon la présence d'adressage étendu.
fn sf_max(ext: bool) -> usize {
    if ext {
        6
    } else {
        7
    }
}

/// Nombre d'octets utiles d'une FF (après les 2 octets de PCI).
fn ff_cap(ext: bool) -> usize {
    if ext {
        5
    } else {
        6
    }
}

/// Nombre d'octets utiles d'une CF (après l'octet de PCI).
pub(crate) fn cf_cap(ext: bool) -> usize {
    if ext {
        6
    } else {
        7
    }
}

fn apply_pad(mut data: Vec<u8>, pad: Option<u8>) -> Vec<u8> {
    if let Some(b) = pad {
        while data.len() < 8 {
            data.push(b);
        }
    }
    data
}

/// Encode une Single Frame. Renvoie `None` si `payload` ne tient pas en SF
/// (ou est vide).
pub fn encode_sf(payload: &[u8], ext: Option<u8>, pad: Option<u8>) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > sf_max(ext.is_some()) {
        return None;
    }
    let mut v = Vec::with_capacity(8);
    if let Some(e) = ext {
        v.push(e);
    }
    v.push(payload.len() as u8); // demi-octet haut 0x0 + longueur
    v.extend_from_slice(payload);
    Some(apply_pad(v, pad))
}

/// Encode une First Frame. Renvoie la trame et le nombre d'octets du message
/// qu'elle emporte.
pub fn encode_ff(
    total_len: usize,
    payload: &[u8],
    ext: Option<u8>,
) -> std::result::Result<(Vec<u8>, usize), IsoTpError> {
    if total_len > 0x0FFF {
        return Err(IsoTpError::PayloadTooLong(total_len));
    }
    let cap = ff_cap(ext.is_some());
    let take = payload.len().min(cap);
    let mut v = Vec::with_capacity(8);
    if let Some(e) = ext {
        v.push(e);
    }
    v.push(0x10 | ((total_len >> 8) as u8 & 0x0F));
    v.push((total_len & 0xFF) as u8);
    v.extend_from_slice(&payload[..take]);
    // Une FF d'un vrai message multi-trames est pleine ; pas de remplissage.
    Ok((v, take))
}

/// Encode une Consecutive Frame portant `chunk` (au plus [`cf_cap`] octets).
pub fn encode_cf(sn: u8, chunk: &[u8], ext: Option<u8>, pad: Option<u8>) -> Vec<u8> {
    let mut v = Vec::with_capacity(8);
    if let Some(e) = ext {
        v.push(e);
    }
    v.push(0x20 | (sn & 0x0F));
    v.extend_from_slice(chunk);
    apply_pad(v, pad)
}

/// Encode une Flow Control.
pub fn encode_fc(fs: FlowStatus, bs: u8, stmin: u8, ext: Option<u8>, pad: Option<u8>) -> Vec<u8> {
    let mut v = Vec::with_capacity(8);
    if let Some(e) = ext {
        v.push(e);
    }
    v.push(0x30 | fs.code());
    v.push(bs);
    v.push(stmin);
    apply_pad(v, pad)
}

/// Décode le PCI d'une trame et renvoie les octets utiles qu'elle porte.
///
/// `has_ext` indique si un octet d'adressage étendu précède le PCI. Pour une
/// SF le tranche renvoyé fait exactement la longueur annoncée ; pour FF/CF il
/// couvre tout le reste de la trame (remplissage inclus — c'est à l'appelant
/// de ne garder que ce qu'il attend d'après la longueur totale).
pub fn parse_frame(data: &[u8], has_ext: bool) -> std::result::Result<(Pci, &[u8]), IsoTpError> {
    let off = usize::from(has_ext);
    if data.len() < off + 1 {
        return Err(IsoTpError::Empty);
    }
    let b0 = data[off];
    match b0 >> 4 {
        0x0 => {
            let len = (b0 & 0x0F) as usize;
            if len == 0 {
                return Err(IsoTpError::ZeroLengthSingle);
            }
            let start = off + 1;
            if data.len() < start + len {
                return Err(IsoTpError::Truncated {
                    need: start + len,
                    got: data.len(),
                });
            }
            Ok((Pci::Single { len: len as u8 }, &data[start..start + len]))
        }
        0x1 => {
            if data.len() < off + 2 {
                return Err(IsoTpError::Truncated {
                    need: off + 2,
                    got: data.len(),
                });
            }
            let len = (((b0 & 0x0F) as usize) << 8) | data[off + 1] as usize;
            Ok((Pci::First { len }, &data[off + 2..]))
        }
        0x2 => Ok((Pci::Consecutive { sn: b0 & 0x0F }, &data[off + 1..])),
        0x3 => {
            if data.len() < off + 3 {
                return Err(IsoTpError::Truncated {
                    need: off + 3,
                    got: data.len(),
                });
            }
            let fs = FlowStatus::from_code(b0 & 0x0F)?;
            Ok((
                Pci::Flow {
                    fs,
                    bs: data[off + 1],
                    stmin: data[off + 2],
                },
                &[],
            ))
        }
        _ => Err(IsoTpError::BadPci(b0)),
    }
}

/// Paramètres d'un canal ISO-TP. [`Default`] donne les valeurs usuelles GMLAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsoTpParams {
    /// Octet de remplissage à 8 octets (`None` = pas de remplissage, DLC
    /// égal à la longueur réelle). GMLAN : `Some(0x00)`.
    pub pad: Option<u8>,
    /// BlockSize annoncé dans nos FC quand on reçoit (0 = tout d'un bloc).
    pub block_size: u8,
    /// STmin annoncé dans nos FC quand on reçoit (0 = pas de délai).
    pub st_min: u8,
    /// N_Bs : attente d'une FC après émission d'un FF/bloc (défaut 1000 ms).
    pub n_bs: Duration,
    /// N_Cr : attente d'une CF pendant le réassemblage (défaut 1000 ms).
    pub n_cr: Duration,
    /// Nombre maximal de FC `WAIT` consécutives tolérées (cf. gocan ; défaut 16).
    pub max_wait: u32,
}

impl Default for IsoTpParams {
    fn default() -> Self {
        Self {
            pad: Some(0x00),
            block_size: 0,
            st_min: 0,
            n_bs: Duration::from_millis(1000),
            n_cr: Duration::from_millis(1000),
            max_wait: 16,
        }
    }
}

/// Configuration d'un canal ISO-TP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsoTpConfig {
    /// Bus emprunté.
    pub bus: Bus,
    /// Identifiant CAN d'émission (vers le calculateur).
    pub tx_id: u16,
    /// Identifiant CAN de réception (réponses du calculateur).
    pub rx_id: u16,
    /// Octet d'adressage étendu, s'il y en a un (0xFE pour le fonctionnel
    /// GMLAN). `None` = adressage normal.
    pub ext_addr: Option<u8>,
    /// Minuteries, remplissage, bornes.
    pub params: IsoTpParams,
}

impl IsoTpConfig {
    /// Configuration par adressage normal (sans octet d'adresse étendu),
    /// paramètres par défaut.
    pub fn normal(bus: Bus, tx_id: u16, rx_id: u16) -> Self {
        Self {
            bus,
            tx_id,
            rx_id,
            ext_addr: None,
            params: IsoTpParams::default(),
        }
    }
}

/// Canal ISO-TP bâti au-dessus d'un [`CanLink`] emprunté.
///
/// Un canal parle à **un** calculateur (une paire d'identifiants) sur **un**
/// bus. La couche GMLAN (`sk-gmlan`) ouvrira un canal par calculateur visé.
pub struct IsoTpChannel<'a, L: CanLink + ?Sized> {
    link: &'a mut L,
    cfg: IsoTpConfig,
}

impl<'a, L: CanLink + ?Sized> IsoTpChannel<'a, L> {
    /// Crée un canal au-dessus de `link`.
    pub fn new(link: &'a mut L, cfg: IsoTpConfig) -> Self {
        Self { link, cfg }
    }

    /// Configuration du canal.
    pub fn config(&self) -> &IsoTpConfig {
        &self.cfg
    }

    fn has_ext(&self) -> bool {
        self.cfg.ext_addr.is_some()
    }

    fn frame(&self, data: Vec<u8>) -> CanFrame {
        CanFrame {
            bus: self.cfg.bus,
            id: self.cfg.tx_id,
            data,
        }
    }

    /// Lit la prochaine trame qui nous est destinée (identifiant `rx_id`,
    /// adresse étendue conforme), jusqu'à `deadline`. Les autres trames du
    /// bus sont ignorées.
    fn read_frame(&mut self, deadline: Instant) -> Result<CanFrame> {
        loop {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .ok_or(Error::Timeout)?;
            let f = self.link.recv(self.cfg.bus, rem)?;
            if f.id != self.cfg.rx_id {
                continue;
            }
            if let Some(e) = self.cfg.ext_addr {
                if f.data.first() != Some(&e) {
                    continue;
                }
            }
            return Ok(f);
        }
    }

    /// Émet `payload` (segmenté si besoin) vers `tx_id`.
    ///
    /// Un nouvel échange commence ici : on purge d'abord toute trame orpheline
    /// laissée sur ce bus par un échange précédent avorté (p. ex. une CF
    /// résiduelle après une [`IsoTpError::BadSequence`]), avant d'émettre la
    /// première trame. Sans cette purge, la trame résiduelle ressortirait en
    /// tête du prochain `recv` et parasiterait un échange pourtant sain
    /// (p. ex. une [`IsoTpError::Unexpected`] sur une CF inattendue).
    pub fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.link.flush_rx(self.cfg.bus);
        let ext = self.cfg.ext_addr;
        let pad = self.cfg.params.pad;

        if let Some(sf) = encode_sf(payload, ext, pad) {
            let f = self.frame(sf);
            return self.link.send(&f);
        }

        let (ff, mut sent) = encode_ff(payload.len(), payload, ext)?;
        let f = self.frame(ff);
        self.link.send(&f)?;

        let cap = cf_cap(ext.is_some());
        let mut sn = 1u8;
        loop {
            let (bs, stmin) = self.await_fc()?;
            let st = stmin_to_duration(stmin);
            let mut in_block = 0u8;
            while sent < payload.len() {
                let end = (sent + cap).min(payload.len());
                let cf = encode_cf(sn, &payload[sent..end], ext, pad);
                let f = self.frame(cf);
                self.link.send(&f)?;
                sent = end;
                sn = (sn + 1) & 0x0F;
                in_block += 1;
                if sent >= payload.len() {
                    return Ok(());
                }
                if bs != 0 && in_block >= bs {
                    break; // fin du bloc : attendre la FC suivante
                }
                if !st.is_zero() {
                    std::thread::sleep(st);
                }
            }
        }
    }

    /// Attend une FC exploitable (gère les `WAIT`, borne [`IsoTpParams::max_wait`]).
    fn await_fc(&mut self) -> Result<(u8, u8)> {
        let mut waits = 0u32;
        loop {
            let deadline = Instant::now() + self.cfg.params.n_bs;
            let f = self.read_frame(deadline).map_err(|e| match e {
                Error::Timeout => Error::IsoTp(IsoTpError::FlowControlTimeout),
                other => other,
            })?;
            let (pci, _) = parse_frame(&f.data, self.has_ext())?;
            match pci {
                Pci::Flow {
                    fs: FlowStatus::Cts,
                    bs,
                    stmin,
                } => return Ok((bs, stmin)),
                Pci::Flow {
                    fs: FlowStatus::Wait,
                    ..
                } => {
                    waits += 1;
                    if waits > self.cfg.params.max_wait {
                        return Err(Error::IsoTp(IsoTpError::WaitLimitExceeded(waits)));
                    }
                }
                Pci::Flow {
                    fs: FlowStatus::Overflow,
                    ..
                } => return Err(Error::IsoTp(IsoTpError::Overflow)),
                other => return Err(Error::IsoTp(IsoTpError::Unexpected(other))),
            }
        }
    }

    /// Reçoit et réassemble un message complet.
    ///
    /// `timeout` borne la durée du **message entier**, pas d'une seule trame :
    /// une échéance globale `maintenant + timeout` est posée à l'entrée, et
    /// chaque trame est attendue jusqu'au plus tôt de cette échéance globale et
    /// de l'échéance par-trame N_Cr ([`IsoTpParams::n_cr`]). Un message de
    /// nombreuses CF ne peut donc pas dépasser `timeout`, même si chaque CF
    /// arrive dans son N_Cr.
    pub fn recv(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let ext = self.cfg.ext_addr;
        let pad = self.cfg.params.pad;
        let deadline = Instant::now() + timeout;

        let f = self.read_frame(deadline)?;
        let (pci, first) = parse_frame(&f.data, self.has_ext())?;
        match pci {
            Pci::Single { .. } => Ok(first.to_vec()),
            Pci::First { len } => {
                // Une FF n'est conforme que si la longueur annoncée dépasse ce
                // qu'une SF pourrait porter (ISO 15765-2) : sinon le message
                // aurait dû tenir en SF. Une FF trop courte (ou de longueur 0)
                // est malformée ; on n'émet alors AUCUNE FC, pour ne pas
                // désynchroniser l'échange suivant avec un ECU non conforme.
                if len <= sf_max(self.has_ext()) {
                    return Err(Error::IsoTp(IsoTpError::Unexpected(pci)));
                }
                let mut buf = Vec::with_capacity(len);
                let take = first.len().min(len);
                buf.extend_from_slice(&first[..take]);

                let fc = encode_fc(
                    FlowStatus::Cts,
                    self.cfg.params.block_size,
                    self.cfg.params.st_min,
                    ext,
                    pad,
                );
                let frame = self.frame(fc);
                self.link.send(&frame)?;

                let mut expected_sn = 1u8;
                let mut in_block = 0u8;
                while buf.len() < len {
                    // Plus tôt de l'échéance globale du message et de N_Cr.
                    let cf_deadline = (Instant::now() + self.cfg.params.n_cr).min(deadline);
                    let f = self.read_frame(cf_deadline).map_err(|e| match e {
                        Error::Timeout => Error::IsoTp(IsoTpError::ConsecutiveTimeout),
                        other => other,
                    })?;
                    let (pci, data) = parse_frame(&f.data, self.has_ext())?;
                    match pci {
                        Pci::Consecutive { sn } => {
                            if sn != expected_sn {
                                return Err(Error::IsoTp(IsoTpError::BadSequence {
                                    expected: expected_sn,
                                    got: sn,
                                }));
                            }
                            let need = len - buf.len();
                            let take = data.len().min(need);
                            buf.extend_from_slice(&data[..take]);
                            expected_sn = (expected_sn + 1) & 0x0F;
                            in_block += 1;

                            // Si on a annoncé un BlockSize, relancer une FC CTS
                            // après chaque bloc complet.
                            if self.cfg.params.block_size != 0
                                && in_block >= self.cfg.params.block_size
                                && buf.len() < len
                            {
                                let fc = encode_fc(
                                    FlowStatus::Cts,
                                    self.cfg.params.block_size,
                                    self.cfg.params.st_min,
                                    ext,
                                    pad,
                                );
                                let frame = self.frame(fc);
                                self.link.send(&frame)?;
                                in_block = 0;
                            }
                        }
                        other => return Err(Error::IsoTp(IsoTpError::Unexpected(other))),
                    }
                }
                Ok(buf)
            }
            other => Err(Error::IsoTp(IsoTpError::Unexpected(other))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Fonctions pures d'encodage/décodage sur vecteurs d'octets ----

    #[test]
    fn single_frame_roundtrip() {
        let sf = encode_sf(&[0x3E], None, Some(0x00)).unwrap();
        assert_eq!(sf, vec![0x01, 0x3E, 0, 0, 0, 0, 0, 0]);
        let (pci, data) = parse_frame(&sf, false).unwrap();
        assert_eq!(pci, Pci::Single { len: 1 });
        assert_eq!(data, &[0x3E]);
    }

    #[test]
    fn single_frame_full_seven() {
        let payload = [1, 2, 3, 4, 5, 6, 7];
        let sf = encode_sf(&payload, None, None).unwrap();
        assert_eq!(sf, vec![0x07, 1, 2, 3, 4, 5, 6, 7]);
        // Un octet de plus ne tient plus en SF normale.
        assert!(encode_sf(&[0; 8], None, None).is_none());
    }

    #[test]
    fn single_frame_extended_addressing() {
        // Adressage étendu GMLAN fonctionnel : FE 01 3E ... (docs PHASE-0).
        let sf = encode_sf(&[0x3E], Some(0xFE), Some(0x00)).unwrap();
        assert_eq!(sf, vec![0xFE, 0x01, 0x3E, 0, 0, 0, 0, 0]);
        // Le SF tombe à 6 octets utiles avec l'adresse étendue.
        assert!(encode_sf(&[0; 7], Some(0xFE), None).is_none());
        assert!(encode_sf(&[0; 6], Some(0xFE), None).is_some());
        let (pci, data) = parse_frame(&sf, true).unwrap();
        assert_eq!(pci, Pci::Single { len: 1 });
        assert_eq!(data, &[0x3E]);
    }

    #[test]
    fn first_frame_encoding() {
        // Message de 19 octets (SID+DID+VIN 17) : FF emporte 6 octets.
        let payload: Vec<u8> = (0..19).collect();
        let (ff, took) = encode_ff(payload.len(), &payload, None).unwrap();
        assert_eq!(took, 6);
        assert_eq!(ff[0], 0x10); // 0x1 | (19>>8)
        assert_eq!(ff[1], 19);
        assert_eq!(&ff[2..], &[0, 1, 2, 3, 4, 5]);
        let (pci, data) = parse_frame(&ff, false).unwrap();
        assert_eq!(pci, Pci::First { len: 19 });
        assert_eq!(data, &[0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn first_frame_twelve_bit_length() {
        let (ff, _) = encode_ff(0x123, &[0xAA; 6], None).unwrap();
        assert_eq!(ff[0], 0x11); // 0x1 | 0x1
        assert_eq!(ff[1], 0x23);
        assert!(matches!(
            parse_frame(&ff, false).unwrap().0,
            Pci::First { len: 0x123 }
        ));
        assert_eq!(
            encode_ff(0x1000, &[0], None),
            Err(IsoTpError::PayloadTooLong(0x1000))
        );
    }

    #[test]
    fn consecutive_frame() {
        let cf = encode_cf(1, &[0xDE, 0xAD], None, Some(0x00));
        assert_eq!(cf, vec![0x21, 0xDE, 0xAD, 0, 0, 0, 0, 0]);
        let (pci, data) = parse_frame(&cf, false).unwrap();
        assert_eq!(pci, Pci::Consecutive { sn: 1 });
        assert_eq!(&data[..2], &[0xDE, 0xAD]);
    }

    #[test]
    fn flow_control_roundtrip() {
        let fc = encode_fc(FlowStatus::Cts, 0, 20, None, Some(0x00));
        assert_eq!(fc, vec![0x30, 0x00, 20, 0, 0, 0, 0, 0]);
        let (pci, _) = parse_frame(&fc, false).unwrap();
        assert_eq!(
            pci,
            Pci::Flow {
                fs: FlowStatus::Cts,
                bs: 0,
                stmin: 20
            }
        );
        let wait = encode_fc(FlowStatus::Wait, 0, 0, None, None);
        assert_eq!(wait[0], 0x31);
        let ovflw = encode_fc(FlowStatus::Overflow, 0, 0, None, None);
        assert_eq!(ovflw[0], 0x32);
    }

    #[test]
    fn stmin_decoding() {
        assert_eq!(stmin_to_duration(0x00), Duration::ZERO);
        assert_eq!(stmin_to_duration(0x7F), Duration::from_millis(127));
        assert_eq!(stmin_to_duration(0xF1), Duration::from_micros(100));
        assert_eq!(stmin_to_duration(0xF9), Duration::from_micros(900));
        // Valeur réservée → max 127 ms.
        assert_eq!(stmin_to_duration(0x90), Duration::from_millis(127));
    }

    #[test]
    fn parse_errors() {
        assert_eq!(parse_frame(&[], false), Err(IsoTpError::Empty));
        assert_eq!(
            parse_frame(&[0x00], false),
            Err(IsoTpError::ZeroLengthSingle)
        );
        assert_eq!(
            parse_frame(&[0x05, 1, 2], false),
            Err(IsoTpError::Truncated { need: 6, got: 3 })
        );
        assert!(matches!(
            parse_frame(&[0x40], false),
            Err(IsoTpError::BadPci(0x40))
        ));
        assert_eq!(
            parse_frame(&[0x33, 0, 0], false).map(|(p, _)| p),
            Err(IsoTpError::BadFlowStatus(3))
        );
    }
}
