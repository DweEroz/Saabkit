// SPDX-License-Identifier: AGPL-3.0-only
//! `sk-secaccess` — client d'**accès sécurité GMLAN (service 0x27) en direct**
//! sur le bus : requestSeed / sendKey.
//!
//! Cette crate est le **pont** entre deux crates qui, elles, ne se connaissent
//! pas :
//! - [`sk_gmlan`] pour l'émission/réception (l'échange passe **uniquement** par
//!   [`sk_gmlan::GmlanClient::request`], qui émet des octets quelconques et
//!   absorbe les `7F <sid> 78` ; `sk-gmlan` reste lecture seule, non modifié) ;
//! - [`sk_seckey`] pour le **calcul de clé hors ligne**. Le client est
//!   **agnostique de l'algorithme** : il reçoit un [`sk_seckey::SeedKeyAlgorithm`]
//!   fourni par l'appelant (typiquement récupéré depuis des paires capturées).
//!   **Aucune constante d'algorithme réelle** n'est inscrite ici.
//!
//! # Accès sécurité 0x27 : autorisé
//!
//! Décision du propriétaire du 6 décembre 2026 (`docs/SECURITY-ACCESS.md`) :
//! saabkit est autorisé à déverrouiller les modules (marque disparue, ses
//! propres voitures, interopérabilité/réparation).
//!
//! # Doctrine anti-verrouillage (NON négociable)
//!
//! Les ECU GMLAN verrouillent le service 0x27 après ~3 échecs. Sur les NRC de
//! verrouillage — `0x35` invalidKey, `0x36` exceededNumberOfAttempts,
//! `0x37` requiredTimeDelayNotExpired — ce client **ne réessaie jamais**
//! automatiquement : [`SecurityAccess::unlock`] émet **une** requestSeed et
//! **au plus une** sendKey, puis renvoie un [`UnlockOutcome`] structuré
//! (`InvalidKey` / `Locked` / `TimeDelayActive`) pour que l'appelant décide.
//! **Marteler enferme dehors** : toute boucle d'essais de clés est bannie.
//! Source de la sémantique NRC : docs/SECKEY.md §4 (ISO 14229-1 annexe A.1 /
//! GMW3110), docs/SECURITY-ACCESS.md.
//!
//! # Périmètre : l'échange 0x27 et rien d'autre
//!
//! Cette crate n'émet **que** l'échange 0x27 (plus TesterPresent `0x3E` pour le
//! maintien de session, cf. [`SecurityAccess::keep_alive`]). Aucun des services
//! d'écriture GMLAN n'est émis — writeDataByIdentifier `0x3B`, deviceControl
//! `0xAE`, requestDownload `0x34`, transferData `0x36` —, ni écriture VIN ni
//! codage : déverrouiller n'écrit rien de persistant, c'est l'ouverture
//! d'une session de sécurité. Ce qui se fait **une fois déverrouillé** (écriture
//! réelle) vit ailleurs, plus tard, et reste sous `WriteGuard` (sk-coding /
//! sk-write). Le CIM, l'antidémarrage et les clés ne sont jamais ciblés en
//! écriture (docs/SECURITY-ACCESS.md).
//!
//! # `Display`
//!
//! Comme les autres crates de bibliothèque de saabkit, celle-ci n'affiche rien :
//! erreurs structurées, `Display` en anglais technique pour les logs ; le texte
//! utilisateur FR/EN vit dans les catalogues des binaires.

pub mod client;
pub mod service;

use std::fmt;

pub use client::{SecAccessEvent, SecAccessSink, SecurityAccess, UnlockOutcome};
pub use service::{parse_key, parse_seed, request_seed, send_key, SeedOutcome};

use sk_gmlan::{GmlanError, Nrc};

/// Erreur **opérationnelle** de l'accès sécurité : ce qui empêche de conclure
/// l'échange, par opposition aux issues de protocole attendues (verrouillage,
/// clé refusée…) qui sont des [`UnlockOutcome`], pas des erreurs.
///
/// `Display` est un anglais technique court pour les logs ; les binaires
/// formulent depuis leur catalogue FR/EN.
#[derive(Debug)]
pub enum SecAccessError {
    /// Erreur de transport/protocole remontée par [`sk_gmlan::GmlanClient`]
    /// (bus fermé, timeout, trop de `7F <sid> 78`…).
    Gmlan(GmlanError),
    /// Réponse négative `7F 27 <nrc>` qui n'est **pas** un des NRC de
    /// verrouillage cartographiés en [`UnlockOutcome`] (0x35/0x36/0x37) —
    /// p. ex. `0x33` securityAccessDenied, `0x12` subFunctionNotSupported,
    /// `0x22` conditionsNotCorrect. L'appelant **ne doit pas** réessayer.
    Negative { nrc: Nrc },
    /// Réponse positive d'un service inattendu (ni `0x67`, ni la réponse
    /// négative attendue). Les octets reçus sont joints pour le journal.
    Unexpected { expected: u8, got: Vec<u8> },
    /// Sous-fonction inattendue dans une réponse positive `67 <sub>`.
    SubFunction { got: u8, expected: u8 },
    /// `level` **pair** passé à [`SecurityAccess::unlock`] : requestSeed exige
    /// une sous-fonction **impaire**. Rejeté **avant toute émission** (aucune
    /// trame 0x27 n'est envoyée) — erreur d'appelant, pas une réponse du module.
    EvenLevel { level: u8 },
    /// Réponse trop courte ou incohérente.
    Malformed(Malformed),
}

/// Ce qui ne va pas dans une réponse 0x27 trop courte ([`SecAccessError::Malformed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Malformed {
    /// Réponse de graine plus courte que `67 <level> <hi> <lo>` (4 octets).
    SeedTooShort { len: usize },
    /// Réponse de graine **plus longue** que 4 octets. La taille de graine est
    /// supposée 2 octets mais non confirmée sur l'EDC16C39
    /// (`TODO(verify-on-car)`, docs/SECKEY.md §3) : plutôt que lire en aveugle
    /// les deux premiers octets et risquer une clé fausse (un essai gaspillé),
    /// on refuse tant que la taille réelle n'est pas prouvée câble en main.
    SeedUnexpectedLength { len: usize },
    /// Réponse de clé plus courte que `67 <level+1>` (2 octets).
    KeyTooShort { len: usize },
    /// Réponse négative plus courte que `7F <sid> <nrc>` (3 octets).
    NegativeTooShort { len: usize },
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Malformed::SeedTooShort { len } => {
                write!(f, "seed response: {len} byte(s), at least 4 expected")
            }
            Malformed::SeedUnexpectedLength { len } => {
                write!(f, "seed response: {len} byte(s), exactly 4 expected (seed size unconfirmed on this ECU)")
            }
            Malformed::KeyTooShort { len } => {
                write!(f, "key response: {len} byte(s), at least 2 expected")
            }
            Malformed::NegativeTooShort { len } => {
                write!(f, "negative response: {len} byte(s), at least 3 expected")
            }
        }
    }
}

impl fmt::Display for SecAccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecAccessError::Gmlan(e) => write!(f, "gmlan: {e}"),
            SecAccessError::Negative { nrc } => write!(
                f,
                "negative response to service 0x27: {:#04x} {}",
                nrc.code(),
                nrc.name()
            ),
            SecAccessError::Unexpected { expected, got } => write!(
                f,
                "unexpected response (expected {expected:#04x}): {got:02X?}"
            ),
            SecAccessError::SubFunction { got, expected } => write!(
                f,
                "sub-function {got:#04x} received, {expected:#04x} expected"
            ),
            SecAccessError::EvenLevel { level } => write!(
                f,
                "even security level {level:#04x}: requestSeed requires an odd sub-function"
            ),
            SecAccessError::Malformed(m) => write!(f, "invalid message: {m}"),
        }
    }
}

impl std::error::Error for SecAccessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SecAccessError::Gmlan(e) => Some(e),
            _ => None,
        }
    }
}

impl From<GmlanError> for SecAccessError {
    fn from(e: GmlanError) -> Self {
        SecAccessError::Gmlan(e)
    }
}

/// Résultat d'une opération d'accès sécurité.
pub type Result<T> = std::result::Result<T, SecAccessError>;
