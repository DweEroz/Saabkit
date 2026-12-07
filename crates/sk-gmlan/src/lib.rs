// SPDX-License-Identifier: AGPL-3.0-only
//! GMLAN (GM GMW3110) — couche protocole de saabkit, au-dessus de l'ISO-TP de
//! `sk-transport`.
//!
//! Forme reprise de `bk-uds` de bimmerkit (AGPL-3.0, commit 41dcddc) :
//! - [`services`] : construction des requêtes et analyse des réponses, en
//!   fonctions pures (octets en entrée, structures en sortie) ;
//! - [`nrc`] : codes de réponse négative (NRC) nommés ;
//! - [`dtc`] : code défaut GMLAN (2 octets + octet de type de panne + octet
//!   d'état) et sa forme lisible ;
//! - [`client`] : [`GmlanClient`] au-dessus d'un [`sk_transport::IsoTpChannel`],
//!   avec gestion de `7F <sid> 78` (requestCorrectlyReceived-ResponsePending).
//!
//! # Périmètre : lectures et contrôle de session, aucune écriture persistante
//!
//! Ce module n'implémente **aucune écriture** (`3B`, `AE`, `04`, `27`, `34`,
//! `36`…) : ces services sont retenus par la garde de lecture seule et seront
//! ajoutés ailleurs, sous `WriteGuard`. Il contient deux familles de services,
//! à ne pas confondre (« lecture seule » serait inexact pour la seconde) :
//!
//! - **Lectures pures**, sans effet sur l'état du bus : `3E` (TesterPresent),
//!   `1A`, `22`, `A9`, `AA`.
//! - **Contrôle de session** à effet bus **temporaire et réversible** (rien de
//!   persistant en mémoire) : `10` InitiateDiagnosticOperation et `20`
//!   ReturnToNormalMode. Attention : certains niveaux de `10` ne sont **pas**
//!   des lectures — `DISABLE_ALL_DTCS` (0x02) et
//!   `ENABLE_DTCS_AND_DISABLE_NORMAL_COMMUNICATION` (0x03) ont un effet temps
//!   réel sur le bus (les modules visés cessent d'émettre leur trafic normal),
//!   annulé par `20` ou le cycle de contact. Pour cette raison,
//!   [`GmlanClient::initiate_diagnostic_operation`] **refuse** de diffuser un
//!   tel niveau sur l'adresse fonctionnelle (0x101) : seul un niveau sûr en
//!   diffusion (réveil des liens) y est permis ; un niveau désactivant exige
//!   un adressage physique. Voir [`services::diag_operation`] et
//!   [`services::diag_level_broadcast_safe`].
//!
//! # Adressage GMLAN
//!
//! Voir [`addr`]. En résumé (docs/PHASE-0-RECHERCHE.md, sources TrionicCANLib
//! et roffe/gocan) :
//! - **Physique** : requête 0x7E0 → réponse USDT 0x7E8 (ECM), plus un flux
//!   UUDT périodique 0x5E8 ;
//! - **Fonctionnel** : identifiant 0x101 avec **adresse étendue 0xFE** (gocan :
//!   `0x101 : FE 01 3E` pour TesterPresent).
//!
//! On distingue l'**USDT** (requête/réponse ISO-TP, 0x7E8) de l'**UUDT** (flux
//! périodique non segmenté, identifiants 0x5xx). Le client s'appuie
//! uniquement sur l'USDT. Le traitement du flux UUDT (réponses périodiques de
//! `0xAA` ReadDataByPacketIdentifier) n'est **pas** implémenté ici :
//! `TODO(verify-on-car)` — il faudra écouter les identifiants 0x5xx bruts,
//! hors canal ISO-TP.
//!
//! # EDC16C39 diesel : repli KWP non implémenté
//!
//! Le calculateur moteur diesel (Z19DTH) a un cœur KWP2000 mais l'intégration
//! GM l'habille très probablement en GMLAN (docs/EDC16.md). saabkit vise
//! GMLAN sur 0x7E0/0x7E8 comme le Trionic 8. Si la voiture répond en KWP, le
//! repli documenté — **non codé ici, `TODO(verify-on-car)`** — serait :
//! - `0x18` readDTCByStatus (défauts) à la place de `0xA9` ;
//! - `0x21` readDataByLocalIdentifier (valeurs) à la place de `0xAA`/`0x22` ;
//! - `0x1A 97` pour la référence Bosch (format BCD) à la place de `1A <DID>`.
//!
//! On adaptera quand la voiture aura dit ce qu'elle parle ; on ne code pas un
//! jeu de services KWP complet par anticipation (consigne de chantier).

pub mod client;
pub mod dtc;
pub mod nrc;
pub mod services;

use std::fmt;

pub use client::GmlanClient;
pub use dtc::{Dtc, DtcStatus, GmlanDtc, StatusBit};
pub use nrc::Nrc;

/// Identifiants de service (SID) GMLAN implémentés.
///
/// Source de la liste et des codes : docs/PHASE-0-RECHERCHE.md (liste publique
/// Scapy `gm/gmlan.py`, GPL-2.0 — **faits seulement**) et roffe/gocan (MIT).
/// La réponse positive vaut `SID + 0x40`, comme en UDS (confirmé pour GMLAN
/// par la table de services Scapy).
pub mod sid {
    /// 0x10 InitiateDiagnosticOperation (contrôle de session).
    pub const INITIATE_DIAGNOSTIC_OPERATION: u8 = 0x10;
    /// 0x1A ReadDataByIdentifier (DID 1 octet) — identification.
    pub const READ_DATA_BY_IDENTIFIER: u8 = 0x1A;
    /// 0x20 ReturnToNormalMode (retour au mode normal).
    pub const RETURN_TO_NORMAL_MODE: u8 = 0x20;
    /// 0x22 ReadDataByParameterIdentifier (PID 2 octets).
    pub const READ_DATA_BY_PARAMETER_IDENTIFIER: u8 = 0x22;
    /// 0x3E TesterPresent.
    pub const TESTER_PRESENT: u8 = 0x3E;
    /// 0xA9 ReadDiagnosticInformation (défauts).
    pub const READ_DIAGNOSTIC_INFORMATION: u8 = 0xA9;
    /// 0xAA ReadDataByPacketIdentifier (DPID).
    pub const READ_DATA_BY_PACKET_IDENTIFIER: u8 = 0xAA;
    /// 0x7F : préfixe d'une réponse négative.
    pub const NEGATIVE_RESPONSE: u8 = 0x7F;
    /// Décalage entre SID de requête et SID de réponse positive.
    pub const POSITIVE_OFFSET: u8 = 0x40;
}

/// Adressage GMLAN de la 9-3 II (docs/PHASE-0-RECHERCHE.md).
///
/// Les identifiants ECM 0x7E0/0x7E8/0x5E8 sont confirmés pour le Trionic 8
/// essence (TrionicCANLib) ; pour l'**EDC16C39 diesel** ils sont une
/// hypothèse de conception, `TODO(verify-on-car)` (docs/EDC16.md). Le
/// fonctionnel 0x101 + 0xFE vient de roffe/gocan et de la liste Scapy.
pub mod addr {
    use sk_transport::{Bus, IsoTpConfig, IsoTpParams};

    /// Requête physique vers l'ECM (USDT).
    pub const ECM_REQUEST: u16 = 0x7E0;
    /// Réponse physique de l'ECM (USDT).
    pub const ECM_RESPONSE: u16 = 0x7E8;
    /// Flux UUDT périodique de l'ECM (non traité ici, `TODO(verify-on-car)`).
    pub const ECM_UUDT: u16 = 0x5E8;

    /// Identifiant de requête fonctionnelle GMLAN (diffusion).
    pub const FUNCTIONAL_REQUEST: u16 = 0x101;
    /// Octet d'adresse étendue du fonctionnel GMLAN.
    pub const FUNCTIONAL_EXT_ADDR: u8 = 0xFE;

    /// Canal ISO-TP pour l'adressage **physique** d'un calculateur
    /// (`tx`/`rx`), sans adresse étendue, paramètres GMLAN par défaut.
    pub fn physical(bus: Bus, tx: u16, rx: u16) -> IsoTpConfig {
        IsoTpConfig::normal(bus, tx, rx)
    }

    /// Canal ISO-TP pour l'ECM physique (0x7E0 → 0x7E8) sur le `bus` donné.
    pub fn ecm(bus: Bus) -> IsoTpConfig {
        IsoTpConfig::normal(bus, ECM_REQUEST, ECM_RESPONSE)
    }

    /// Canal ISO-TP pour l'adressage **fonctionnel** GMLAN (0x101 + 0xFE).
    ///
    /// **Usage prévu : diffusion sans réponse** — TesterPresent via
    /// [`crate::GmlanClient::send_only`] /
    /// [`crate::GmlanClient::tester_present_broadcast`]. Les lectures
    /// requête/réponse (`read_did`, `read_pid`…) ne sont **pas** destinées à
    /// ce canal et ne sont pas fiables dessus, pour deux raisons, toutes deux
    /// `TODO(verify-on-car)` :
    /// - en diffusion plusieurs modules répondent à la fois (contention de
    ///   bus, collisions) ; `rx` ne lit de toute façon qu'un seul identifiant ;
    /// - `ext_addr: Some(0xFE)` s'applique aussi en **réception** : le canal
    ///   exige alors que la réponse commence par 0xFE, alors que la réponse
    ///   USDT réelle revient sur l'identifiant physique (p. ex. 0x7E8)
    ///   **sans** octet d'adresse étendu — le filtre ne correspondrait pas.
    ///
    /// `rx` est l'identifiant de réponse attendu (p. ex. 0x7E8 pour écouter
    /// l'ECM). Le comportement multi-réponses reste `TODO(verify-on-car)`.
    pub fn functional(bus: Bus, rx: u16) -> IsoTpConfig {
        IsoTpConfig {
            bus,
            tx_id: FUNCTIONAL_REQUEST,
            rx_id: rx,
            ext_addr: Some(FUNCTIONAL_EXT_ADDR),
            params: IsoTpParams::default(),
        }
    }
}

/// Erreurs GMLAN.
///
/// `Display` is a short English technical text for developers and logs; the
/// binaries render each variant from their own French/English catalogue (as
/// in bimmerkit, docs « Langues »).
#[derive(Debug)]
pub enum GmlanError {
    /// Erreur du transport/ISO-TP sous-jacent.
    Transport(sk_transport::Error),
    /// Le calculateur a répondu `7F <sid> <nrc>`.
    Negative { sid: u8, nrc: Nrc },
    /// Réponse positive d'un autre service que celui demandé.
    UnexpectedResponse { expected: u8, got: Vec<u8> },
    /// Réponse (ou requête) trop courte ou incohérente.
    Malformed(Malformed),
    /// Trop de `7F <sid> 78` successifs (responsePending).
    TooManyPending,
    /// A session-control level with a bus-wide, real-time side effect (e.g.
    /// disabling normal communication) was requested on the functional
    /// (broadcast) address. Refused before any frame is sent on the bus.
    BroadcastUnsafe { sid: u8, level: u8 },
}

/// Champ concerné par une réponse trop courte ([`Malformed::TooShort`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    InitiateDiagnosticOperation,
    ReadDataByIdentifier,
    ReturnToNormalMode,
    ReadDataByParameterIdentifier,
    TesterPresent,
    ReadDiagnosticInformation,
    ReadDataByPacketIdentifier,
    /// Identifiant d'un DID (réponse 0x5A).
    DidIdentifier,
    /// Valeur d'un DID.
    DidValue,
    /// Identifiant d'un PID (réponse 0x62).
    PidIdentifier,
    /// Valeur d'un PID.
    PidValue,
    /// Enregistrement DTC (code + type de panne + état).
    DtcRecord,
}

impl Field {
    /// Nom technique (service ou champ), identique dans toutes les langues.
    pub fn name(self) -> &'static str {
        match self {
            Field::InitiateDiagnosticOperation => "InitiateDiagnosticOperation",
            Field::ReadDataByIdentifier => "ReadDataByIdentifier",
            Field::ReturnToNormalMode => "ReturnToNormalMode",
            Field::ReadDataByParameterIdentifier => "ReadDataByParameterIdentifier",
            Field::TesterPresent => "TesterPresent",
            Field::ReadDiagnosticInformation => "ReadDiagnosticInformation",
            Field::ReadDataByPacketIdentifier => "ReadDataByPacketIdentifier",
            Field::DidIdentifier => "DID identifier",
            Field::DidValue => "DID value",
            Field::PidIdentifier => "PID identifier",
            Field::PidValue => "PID value",
            Field::DtcRecord => "DTC record",
        }
    }
}

/// Ce qui ne va pas dans une requête ou une réponse ([`GmlanError::Malformed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Malformed {
    /// Réponse vide.
    EmptyResponse,
    /// Requête vide (rien à envoyer).
    EmptyRequest,
    /// ReadDataByIdentifier sans aucun DID.
    NoDid,
    /// ReadDataByParameterIdentifier sans aucun PID.
    NoPid,
    /// `field` fait `len` octets, au moins `min` attendus.
    TooShort {
        field: Field,
        len: usize,
        min: usize,
    },
    /// Une autre sous-fonction que celle demandée.
    SubFunction { got: u8, expected: u8 },
    /// Un autre DID que celui demandé.
    DidMismatch { got: u8, expected: u8 },
    /// Un autre PID que celui demandé.
    PidMismatch { got: u16, expected: u16 },
    /// Longueur inconnue permise pour le dernier identifiant seulement.
    UnknownLengthNotLast,
    /// `len` octets restants après le dernier identifiant.
    TrailingBytes { len: usize },
    /// Liste de DTC de `len` octets, pas un multiple de 4.
    DtcListLength { len: usize },
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Malformed::EmptyResponse => write!(f, "empty response"),
            Malformed::EmptyRequest => write!(f, "empty request"),
            Malformed::NoDid => write!(f, "no DID requested"),
            Malformed::NoPid => write!(f, "no PID requested"),
            Malformed::TooShort { field, len, min } => {
                write!(
                    f,
                    "{}: {len} byte(s), at least {min} expected",
                    field.name()
                )
            }
            Malformed::SubFunction { got, expected } => write!(
                f,
                "sub-function {got:#04x} received, {expected:#04x} expected"
            ),
            Malformed::DidMismatch { got, expected } => {
                write!(f, "DID {got:#04x} received, {expected:#04x} expected")
            }
            Malformed::PidMismatch { got, expected } => {
                write!(f, "PID {got:#06x} received, {expected:#06x} expected")
            }
            Malformed::UnknownLengthNotLast => {
                write!(f, "unknown length allowed for the last identifier only")
            }
            Malformed::TrailingBytes { len } => {
                write!(f, "{len} byte(s) left after the last identifier")
            }
            Malformed::DtcListLength { len } => {
                write!(f, "DTC list of {len} bytes, not a multiple of 4")
            }
        }
    }
}

impl fmt::Display for GmlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GmlanError::Transport(e) => write!(f, "transport: {e}"),
            GmlanError::Negative { sid, nrc } => write!(
                f,
                "negative response to service {sid:#04x}: {:#04x} {}",
                nrc.code(),
                nrc.name()
            ),
            GmlanError::UnexpectedResponse { expected, got } => {
                write!(
                    f,
                    "unexpected response (expected {expected:#04x}): {got:02X?}"
                )
            }
            GmlanError::Malformed(m) => write!(f, "invalid message: {m}"),
            GmlanError::TooManyPending => {
                write!(f, "too many 0x78 responses (responsePending)")
            }
            GmlanError::BroadcastUnsafe { sid, level } => write!(
                f,
                "refused: service {sid:#04x} level {level:#04x} is not safe to broadcast on the functional address"
            ),
        }
    }
}

impl std::error::Error for GmlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GmlanError::Transport(e) => Some(e),
            _ => None,
        }
    }
}

impl From<sk_transport::Error> for GmlanError {
    fn from(e: sk_transport::Error) -> Self {
        GmlanError::Transport(e)
    }
}

/// Résultat GMLAN.
pub type Result<T> = std::result::Result<T, GmlanError>;
