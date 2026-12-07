// SPDX-License-Identifier: AGPL-3.0-only
//! Couche transport de saabkit : CAN brut sur les deux bus de la Saab 9-3 II,
//! et ISO-TP (ISO 15765-2) par-dessus.
//!
//! Deux bus arrivent à la prise OBD (docs/PHASE-0-RECHERCHE.md, source WIS) :
//! - [`Bus::P`] : P-bus, CAN 2 fils 500 kbit/s, broches 6/14 ;
//! - [`Bus::I`] : I-bus, CAN monofilaire (SW-CAN GMLAN), 33,3 kbit/s, broche 1.
//!
//! Comme tous les outils Saab existants (gocan, TrionicCANLib), saabkit fait
//! son **ISO-TP lui-même** sur du CAN brut : le trait [`CanLink`] ne connaît
//! que la trame CAN ; le module `isotp` (à venir) réassemble les messages
//! multi-trames ; la couche GMLAN (`sk-gmlan`) parle au-dessus de l'ISO-TP.
//!
//! Implémentations prévues du trait, à ajouter par les chantiers suivants :
//! - `mock` : bus et calculateurs simulés (tests, sans voiture) ;
//! - `j2534` : **seam enfichable** [`j2534::PassThru`] (J2534-1/-2) testé sur
//!   un PassThru simulé ; le binding réel de l'adaptateur Chipsoft (DLL 32 bits
//!   ou pilote série) est différé, câble en main (phase 1d).
//!
//! Le trait et les types ci-dessous sont un **point de départ** posé par
//! l'orchestrateur ; le chantier `sk-transport` peut les affiner selon les
//! besoins du mock et de l'ISO-TP (filtres, lecture non bloquante...).

pub mod isotp;
pub mod j2534;
pub mod j2534_dll;
pub mod mock;

pub use isotp::{FlowStatus, IsoTpChannel, IsoTpConfig, IsoTpError, IsoTpParams, Pci};
pub use j2534::{J2534Link, PassThru, PassThruMsg};
#[cfg(windows)]
pub use j2534_dll::{enumerate_installed, DllPassThru};
pub use j2534_dll::{J2534Device, J2534Status, PassThruMsgC};
pub use mock::MockLink;

use std::fmt;
use std::time::Duration;

/// Les deux bus de diagnostic de la 9-3 II.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bus {
    /// P-bus : CAN haute vitesse 2 fils, 500 kbit/s, broches OBD 6/14.
    P,
    /// I-bus : CAN monofilaire (SW-CAN GMLAN), 33,3 kbit/s, broche OBD 1.
    I,
}

impl Bus {
    /// Débit nominal du bus, en bit/s.
    pub fn bitrate(self) -> u32 {
        match self {
            Bus::P => 500_000,
            Bus::I => 33_333,
        }
    }
}

/// Une trame CAN classique (identifiant 11 bits, 0 à 8 octets de données).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanFrame {
    /// Bus sur lequel la trame circule.
    pub bus: Bus,
    /// Identifiant CAN 11 bits (p. ex. 0x7E0 requête ECM, 0x101 fonctionnel).
    pub id: u16,
    /// Octets de données (au plus 8 en CAN classique).
    pub data: Vec<u8>,
}

/// Erreur de la couche transport.
///
/// `Display` est un court texte technique anglais, pour les développeurs et
/// les journaux ; les binaires rendront chaque variante depuis leur
/// catalogue FR/EN (voir la doctrine « Langues » de bimmerkit).
#[derive(Debug)]
pub enum Error {
    /// Aucune trame reçue dans le délai imparti.
    Timeout,
    /// Erreur d'entrée/sortie de l'adaptateur.
    Io(std::io::Error),
    /// Un bus utilisé sans avoir été ouvert.
    BusNotOpen(Bus),
    /// Trame invalide (longueur, identifiant hors 11 bits...).
    Malformed(String),
    /// Erreur propre à un backend d'adaptateur (p. ex. code J2534), qui n'est
    /// ni une [`Error::Io`] Rust ni une trame [`Error::Malformed`].
    Backend(String),
    /// Erreur de la couche ISO-TP (ISO 15765-2) : voir [`IsoTpError`].
    IsoTp(IsoTpError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Timeout => write!(f, "timeout"),
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::BusNotOpen(bus) => write!(f, "bus {bus:?} not open"),
            Error::Malformed(s) => write!(f, "malformed frame: {s}"),
            Error::Backend(s) => write!(f, "backend error: {s}"),
            Error::IsoTp(e) => write!(f, "ISO-TP: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Error::Timeout,
            _ => Error::Io(e),
        }
    }
}

impl From<IsoTpError> for Error {
    fn from(e: IsoTpError) -> Self {
        Error::IsoTp(e)
    }
}

/// Résultat de la couche transport.
pub type Result<T> = std::result::Result<T, Error>;

/// Lien CAN brut : envoie et reçoit des trames CAN sur l'un ou l'autre bus.
///
/// C'est le seul contrat que connaît l'adaptateur. Tout le reste (ISO-TP,
/// GMLAN) est bâti par-dessus dans saabkit. Un backend doit pouvoir ouvrir
/// les deux bus en parallèle : P-bus 500k (broches 6/14) **et** I-bus 33,3k
/// (broche 1), combinaison autorisée par le Chipsoft J2534 Pro
/// (docs/PHASE-0-RECHERCHE.md, §5).
pub trait CanLink {
    /// Ouvre un bus (configure débit et broches) avant tout échange.
    fn open(&mut self, bus: Bus) -> Result<()>;
    /// Émet une trame CAN.
    fn send(&mut self, frame: &CanFrame) -> Result<()>;
    /// Attend la prochaine trame reçue sur `bus`, jusqu'à `timeout`.
    fn recv(&mut self, bus: Bus, timeout: Duration) -> Result<CanFrame>;
    /// Purge, sans les rendre, les trames déjà reçues et mises en tampon pour
    /// `bus`.
    ///
    /// Appelée au tout début d'un nouvel échange ISO-TP (voir
    /// [`isotp::IsoTpChannel::send`]) pour qu'une trame orpheline laissée par un
    /// échange précédent avorté — p. ex. une CF résiduelle après une
    /// [`IsoTpError::BadSequence`] — ne ressorte pas en tête du prochain `recv`
    /// et ne parasite pas un échange pourtant sain.
    ///
    /// Implémentation par défaut : no-op. Un backend qui ne tamponne rien
    /// (ni file logicielle, ni FIFO matériel observable) n'a rien à purger ;
    /// les backends qui tamponnent ([`MockLink`], [`J2534Link`]) la redéfinissent.
    fn flush_rx(&mut self, bus: Bus) {
        let _ = bus;
    }
}
