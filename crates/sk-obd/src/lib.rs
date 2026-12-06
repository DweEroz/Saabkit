// SPDX-License-Identifier: AGPL-3.0-only
//! OBD-II standard (SAE J1979 / ISO 15031-5) — couche protocole de saabkit,
//! au-dessus de l'ISO-TP de `sk-transport`.
//!
//! Forme reprise de [`sk_gmlan`](../sk_gmlan/index.html) (même auteur) :
//! - [`services`] : construction des requêtes et analyse des réponses, en
//!   fonctions pures (octets en entrée, structures en sortie) ;
//! - [`dtc`] : code défaut OBD-II (2 octets → forme SAE J2012) propre à cette
//!   crate ;
//! - [`client`] : [`ObdClient`] au-dessus d'un [`sk_transport::IsoTpChannel`],
//!   avec absorption de `7F <sid> 78` (requestCorrectlyReceived-ResponsePending)
//!   comme le client GMLAN.
//!
//! # Norme publique, pas de donnée propriétaire
//!
//! L'OBD-II est une norme **publique** (SAE J1979, ISO 15031-5, ISO 15765-4
//! pour le CAN). Aucune donnée GM/Saab n'intervient ici. Chaque mode, PID et
//! formule de décodage porte sa source en commentaire (SAE J1979 / tables
//! OBD-II publiques), ou `TODO(verify-on-car)` quand le support réel du
//! calculateur diesel Z19DTH (EDC16C39) est inconnu : la **norme** définit le
//! format, mais rien ne garantit qu'un calculateur donné implémente tel PID.
//!
//! # Périmètre : lecture seule (CLAUDE.md, « garde lecture seule »)
//!
//! Ce module n'implémente que des **lectures** :
//! - mode `0x01` (current data) ;
//! - mode `0x03` (DTC stockés) ;
//! - mode `0x07` (DTC en attente) ;
//! - mode `0x09` (informations véhicule, dont le VIN).
//!
//! Le mode `0x04` (clearEmissionRelatedDiagnosticInformation) est une
//! **remise à zéro** de données d'émission : c'est une écriture. Il est
//! **hors périmètre** de cette crate et n'y figure pas ; il sera ajouté
//! ailleurs, sous `WriteGuard` (sk-coding). Les modes à effet (`0x08`
//! contrôle de composant, etc.) ne sont pas non plus implémentés.
//!
//! # Adressage (ISO 15765-4)
//!
//! Voir [`addr`]. En résumé :
//! - **Physique** : requête 0x7E0 → réponse 0x7E8 (un calculateur,
//!   déterministe). C'est ce que le client et les tests utilisent.
//! - **Fonctionnel** : requête de diffusion 0x7DF, réponses 0x7E8–0x7EF
//!   (plusieurs calculateurs peuvent répondre). Documenté comme forme normale
//!   multi-ECU, mais **non fiable** pour un échange requête/réponse parsé
//!   (multi-réponses), au même titre que le fonctionnel GMLAN de `sk-gmlan` :
//!   `TODO(verify-on-car)`. Non utilisé pour le parsing v1.

pub mod client;
pub mod dtc;
pub mod services;

use std::fmt;

pub use client::ObdClient;
pub use dtc::ObdDtc;
pub use services::{CurrentData, DtcList, PidValue};

/// Modes de service OBD-II implémentés (lecture seule) et constantes associées.
///
/// Source : SAE J1979 / ISO 15031-5 (liste des modes de diagnostic), tables
/// OBD-II publiques. La réponse positive vaut `mode + 0x40` (0x41/0x43/0x47/
/// 0x49), convention standard des modes de diagnostic.
pub mod mode {
    /// 0x01 : show current data.
    pub const CURRENT_DATA: u8 = 0x01;
    /// 0x03 : show stored (confirmed) DTCs.
    pub const STORED_DTC: u8 = 0x03;
    /// 0x07 : show pending DTCs (current or last driving cycle).
    pub const PENDING_DTC: u8 = 0x07;
    /// 0x09 : request vehicle information (VIN, calibration IDs, ECU name…).
    pub const VEHICLE_INFO: u8 = 0x09;

    /// 0x7F : préfixe d'une réponse négative.
    pub const NEGATIVE_RESPONSE: u8 = 0x7F;
    /// Décalage entre mode de requête et mode de réponse positive.
    pub const POSITIVE_OFFSET: u8 = 0x40;

    // Hors périmètre lecture seule (documentés, non implémentés) :
    //
    // 0x04 clearEmissionRelatedDiagnosticInformation : efface les DTC et les
    //      données figées. C'est une écriture/remise à zéro ; à faire plus
    //      tard sous WriteGuard, pas ici.
    // 0x08 requestControlOfOnBoardComponent : contrôle actif ; effet matériel.
}

/// PID du mode `0x09` (vehicle information).
///
/// Source : SAE J1979 / ISO 15031-5, tables OBD-II publiques.
pub mod info_pid {
    /// 0x02 : VIN (Vehicle Identification Number), 17 caractères.
    pub const VIN: u8 = 0x02;
    /// 0x0A : ECU name (nom du calculateur, ASCII).
    pub const ECU_NAME: u8 = 0x0A;
}

/// Adressage OBD-II de la 9-3 II (ISO 15765-4, broches OBD 6/14 = P-bus).
///
/// Les identifiants physiques 0x7E0/0x7E8 sont ceux de la famille GMLAN
/// (Trionic 8 confirmé par TrionicCANLib, docs/PHASE-0-RECHERCHE.md) et sont
/// aussi les identifiants OBD légaux par défaut (ISO 15765-4 : 0x7E0–0x7E7 en
/// requête physique, 0x7E8–0x7EF en réponse). Leur prise en charge OBD par
/// l'EDC16C39 diesel est `TODO(verify-on-car)` (docs/EDC16.md).
pub mod addr {
    use sk_transport::{Bus, IsoTpConfig};

    /// Requête physique OBD vers le premier calculateur (ECM).
    pub const ECM_REQUEST: u16 = 0x7E0;
    /// Réponse physique de l'ECM.
    pub const ECM_RESPONSE: u16 = 0x7E8;

    /// Identifiant de requête **fonctionnelle** OBD (diffusion, ISO 15765-4).
    pub const FUNCTIONAL_REQUEST: u16 = 0x7DF;
    /// Première réponse possible à une requête fonctionnelle.
    pub const FUNCTIONAL_RESPONSE_FIRST: u16 = 0x7E8;
    /// Dernière réponse possible à une requête fonctionnelle.
    pub const FUNCTIONAL_RESPONSE_LAST: u16 = 0x7EF;

    /// Canal ISO-TP pour l'adressage **physique** d'un calculateur
    /// (`tx`/`rx`), adressage normal, paramètres par défaut.
    pub fn physical(bus: Bus, tx: u16, rx: u16) -> IsoTpConfig {
        IsoTpConfig::normal(bus, tx, rx)
    }

    /// Canal ISO-TP pour l'ECM physique (0x7E0 → 0x7E8) sur le `bus` donné.
    pub fn ecm(bus: Bus) -> IsoTpConfig {
        IsoTpConfig::normal(bus, ECM_REQUEST, ECM_RESPONSE)
    }

    /// Canal ISO-TP pour l'adressage **fonctionnel** OBD (0x7DF → `rx`).
    ///
    /// **Usage prévu : diffusion.** Les lectures requête/réponse parsées
    /// (`read_current_data`, `read_vin`…) ne sont **pas** fiables sur ce canal
    /// et ne sont pas destinées à l'être pour la v1, pour la même raison que le
    /// fonctionnel de `sk-gmlan` : en diffusion plusieurs calculateurs peuvent
    /// répondre en même temps (contention de bus, collisions), alors que `rx`
    /// ne lit qu'un seul identifiant. Choisir un `rx` dans 0x7E8–0x7EF pour
    /// n'écouter qu'un calculateur. Comportement multi-réponses :
    /// `TODO(verify-on-car)`. L'adressage fonctionnel OBD n'utilise **pas**
    /// d'adresse étendue (contrairement au fonctionnel GMLAN 0x101 + 0xFE).
    pub fn functional(bus: Bus, rx: u16) -> IsoTpConfig {
        IsoTpConfig::normal(bus, FUNCTIONAL_REQUEST, rx)
    }
}

/// Noms des codes de réponse négative (NRC) utiles en OBD-II.
///
/// OBD-II (ISO 15031-5 sur ISO 14229/KWP) n'utilise qu'un petit sous-ensemble
/// des NRC ISO 14229-1 (annexe A.1) ; les valeurs numériques sont les mêmes.
/// On garde cette table **locale** à sk-obd (petite, autonome) pour ne pas
/// dépendre de `sk-gmlan` juste pour nommer un NRC. L'octet brut est toujours
/// conservé dans [`ObdError::Negative`].
pub mod nrc {
    /// Nom ISO (camelCase) d'un NRC, ou `"unknown"` s'il n'est pas répertorié.
    pub fn name(code: u8) -> &'static str {
        match code {
            0x10 => "generalReject",
            0x11 => "serviceNotSupported",
            0x12 => "subFunctionNotSupported",
            0x13 => "incorrectMessageLengthOrInvalidFormat",
            0x21 => "busyRepeatRequest",
            0x22 => "conditionsNotCorrect",
            0x31 => "requestOutOfRange",
            0x78 => "requestCorrectlyReceived-ResponsePending",
            _ => "unknown",
        }
    }

    /// `0x78` requestCorrectlyReceived-ResponsePending.
    pub const RESPONSE_PENDING: u8 = 0x78;
}

/// Erreurs OBD-II.
///
/// `Display` est un court texte technique anglais pour les développeurs et les
/// journaux ; les binaires rendent chaque variante depuis leur propre
/// catalogue FR/EN (comme dans bimmerkit / sk-gmlan).
#[derive(Debug)]
pub enum ObdError {
    /// Erreur du transport/ISO-TP sous-jacent.
    Transport(sk_transport::Error),
    /// Le calculateur a répondu `7F <mode> <nrc>` (octet NRC brut conservé).
    Negative { mode: u8, nrc: u8 },
    /// Réponse positive d'un autre mode que celui demandé.
    UnexpectedResponse { expected: u8, got: Vec<u8> },
    /// Réponse (ou requête) trop courte ou incohérente.
    Malformed(Malformed),
    /// Trop de `7F <mode> 78` successifs (responsePending).
    TooManyPending,
}

/// Champ concerné par une réponse trop courte ([`Malformed::TooShort`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    CurrentData,
    StoredDtc,
    PendingDtc,
    VehicleInfo,
    /// Écho du PID dans une réponse (mode 0x01 / 0x09).
    PidIdentifier,
    /// Valeur d'un PID (octets de données attendus pour la formule).
    PidValue,
    /// Octet de nombre d'éléments (NODI) d'une réponse mode 0x09.
    ItemCount,
    /// Un enregistrement DTC (2 octets).
    DtcRecord,
}

impl Field {
    /// Nom technique, identique dans toutes les langues.
    pub fn name(self) -> &'static str {
        match self {
            Field::CurrentData => "mode 0x01 current data",
            Field::StoredDtc => "mode 0x03 stored DTC",
            Field::PendingDtc => "mode 0x07 pending DTC",
            Field::VehicleInfo => "mode 0x09 vehicle info",
            Field::PidIdentifier => "PID identifier",
            Field::PidValue => "PID value",
            Field::ItemCount => "item count",
            Field::DtcRecord => "DTC record",
        }
    }
}

/// Ce qui ne va pas dans une requête ou une réponse ([`ObdError::Malformed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Malformed {
    /// Réponse vide.
    EmptyResponse,
    /// Requête vide (rien à envoyer).
    EmptyRequest,
    /// `field` fait `len` octets, au moins `min` attendus.
    TooShort {
        field: Field,
        len: usize,
        min: usize,
    },
    /// Un autre PID que celui demandé (écho).
    PidMismatch { got: u8, expected: u8 },
    /// Liste de DTC de `len` octets, pas un multiple de 2.
    DtcListLength { len: usize },
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Malformed::EmptyResponse => write!(f, "empty response"),
            Malformed::EmptyRequest => write!(f, "empty request"),
            Malformed::TooShort { field, len, min } => {
                write!(
                    f,
                    "{}: {len} byte(s), at least {min} expected",
                    field.name()
                )
            }
            Malformed::PidMismatch { got, expected } => {
                write!(f, "PID {got:#04x} received, {expected:#04x} expected")
            }
            Malformed::DtcListLength { len } => {
                write!(f, "DTC list of {len} bytes, not a multiple of 2")
            }
        }
    }
}

impl fmt::Display for ObdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ObdError::Transport(e) => write!(f, "transport: {e}"),
            ObdError::Negative { mode, nrc } => write!(
                f,
                "negative response to mode {mode:#04x}: {nrc:#04x} {}",
                nrc::name(*nrc)
            ),
            ObdError::UnexpectedResponse { expected, got } => {
                write!(
                    f,
                    "unexpected response (expected {expected:#04x}): {got:02X?}"
                )
            }
            ObdError::Malformed(m) => write!(f, "invalid message: {m}"),
            ObdError::TooManyPending => {
                write!(f, "too many 0x78 responses (responsePending)")
            }
        }
    }
}

impl std::error::Error for ObdError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ObdError::Transport(e) => Some(e),
            _ => None,
        }
    }
}

impl From<sk_transport::Error> for ObdError {
    fn from(e: sk_transport::Error) -> Self {
        ObdError::Transport(e)
    }
}

/// Résultat OBD-II.
pub type Result<T> = std::result::Result<T, ObdError>;
