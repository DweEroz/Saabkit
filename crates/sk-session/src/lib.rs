// SPDX-License-Identifier: AGPL-3.0-only
//! Logique commune aux deux binaires de saabkit (`sk-cli`, `sk-gui`) pour les
//! opérations de **lecture seule** de la phase 2. Elle relie la couche
//! transport (`sk-transport` : CAN + ISO-TP, backends mock/J2534) à la couche
//! protocole (`sk-gmlan` : GMLAN GMW3110), de sorte qu'un correctif se fasse
//! une seule fois.
//!
//! Forme reprise de `bk-session` de bimmerkit (AGPL-3.0, commit 41dcddc) :
//! résultats structurés, événements via un `Sink`, aucune sortie texte dans la
//! bibliothèque. Les binaires mettent en forme chaque résultat et chaque
//! événement depuis leur propre catalogue FR/EN.
//!
//! - [`inventory`] : la table des calculateurs de la 9-3 II
//!   (`{ nom, bus, requête, réponse }`, avec la source de chaque identifiant) ;
//! - [`ops`] : les opérations de lecture seule — [`scan`] (balayage de
//!   l'inventaire par TesterPresent), [`identify`] (VIN) et [`read_dtcs`]
//!   (défauts) — avec leurs résultats typés et un [`EventSink`] de progression.
//! - [`bringup`] : la séquence de mise en route [`bring_up`], qui enchaîne
//!   [`scan`] puis [`identify`]/[`read_dtcs`] sur les modules présents en une
//!   passe (toujours lecture seule, aucun service nouveau).
//!
//! # Périmètre : lecture seule, adressage physique (phase 2)
//!
//! Cette crate **n'écrit jamais** vers un calculateur. Elle n'émet que des
//! services de lecture (`0x3E`, `0x1A`, `0xA9`) sur des canaux ISO-TP
//! **physiques** ; le canal fonctionnel 0x101/0xFE n'est jamais employé pour un
//! échange requête/réponse (voir [`ops`] et `sk_gmlan::addr::functional`).
//! Aucun service à effet de bord n'est émis (ni `0x10`, ni `0x20`, ni aucune
//! écriture). La garde de lecture seule (équivalent `WriteGuard` de bimmerkit)
//! reste la frontière : tout ajout d'écriture vivra ailleurs, sous garde
//! explicite (CLAUDE.md).
//!
//! Le CIM (passerelle / antidémarrage) figure dans l'inventaire uniquement
//! pour être **lu** ; son écriture reste hors périmètre v1
//! (docs/SECURITY-ACCESS.md).

pub mod bringup;
pub mod inventory;
pub mod ops;

pub use bringup::{bring_up, BringUpReport};
pub use inventory::{ModuleId, ModuleInfo};
pub use ops::{
    identify, read_dtcs, scan, DtcReport, DtcView, Event, EventSink, FaultOutcome, ModuleIdentity,
    Presence, ScanEntry, ScanReport, DTC_STATUS_ALL, PROBE_TIMEOUT,
};
