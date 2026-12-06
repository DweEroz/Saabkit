// SPDX-License-Identifier: AGPL-3.0-only
//! Inventaire des calculateurs de la Saab 9-3 II (9440) : une table
//! `{ nom, bus, identifiant de requête, identifiant de réponse }`, avec la
//! source de chaque identifiant (ou `TODO(verify-on-car)`).
//!
//! C'est la liste que [`crate::scan`] sonde, que [`crate::identify`] et
//! [`crate::read_dtcs`] interrogent. Elle est **facilement extensible** :
//! ajouter une ligne à [`saab_93`] (ou construire sa propre `Vec<ModuleInfo>`)
//! suffit. Chaque entrée porte sa provenance ; les identifiants non confirmés
//! restent marqués comme tels.
//!
//! # Lecture seule
//!
//! Figurer dans l'inventaire n'autorise **que** la lecture (sonde, VIN, DTC).
//! Aucune écriture n'est faite vers ces modules. Le CIM (passerelle /
//! antidémarrage) est listé pour pouvoir le **lire** ; son écriture reste hors
//! périmètre v1 (docs/SECURITY-ACCESS.md).
//!
//! # Adressage physique
//!
//! Les champs `request`/`response` sont les identifiants d'un canal ISO-TP
//! **physique** (requête → réponse USDT). L'inventaire ne contient jamais le
//! canal fonctionnel 0x101/0xFE : celui-ci est réservé à la diffusion sans
//! réponse et n'est pas utilisé pour sonder/lire (voir `sk_gmlan::addr`).

use sk_transport::Bus;

/// Identité stable d'un module, indépendante de ses identifiants CAN (qui
/// peuvent être corrigés câble en main sans casser le code appelant).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub enum ModuleId {
    /// Calculateur moteur (ECM). Sur la voiture de test : diesel EDC16C39.
    Ecm,
    /// Calculateur de boîte de vitesses (TCM).
    Tcm,
    /// Module colonne de direction (CIM) : passerelle P↔I, antidémarrage.
    Cim,
    /// Unité électrique centrale (UEC), confort, I-bus.
    Uec,
    /// Module électronique arrière (REC), I-bus.
    Rec,
}

impl ModuleId {
    /// Nom court technique, identique dans toutes les langues.
    pub fn short_name(self) -> &'static str {
        match self {
            ModuleId::Ecm => "ECM",
            ModuleId::Tcm => "TCM",
            ModuleId::Cim => "CIM",
            ModuleId::Uec => "UEC",
            ModuleId::Rec => "REC",
        }
    }
}

/// Une entrée de l'inventaire : un module, son bus et sa paire d'identifiants
/// de diagnostic physique.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ModuleInfo {
    /// Identité stable du module.
    pub id: ModuleId,
    /// Nom court (= `id.short_name()`), dupliqué pour une sortie directe.
    pub name: &'static str,
    /// Bus sur lequel on adresse le module (sérialisé « P » / « I »).
    #[serde(serialize_with = "serialize_bus")]
    pub bus: Bus,
    /// Identifiant CAN de requête physique (p. ex. 0x7E0).
    pub request: u16,
    /// Identifiant CAN de réponse physique USDT (p. ex. 0x7E8).
    pub response: u16,
    /// Provenance des identifiants (ou `TODO(verify-on-car)` / « non vérifié »).
    pub source: &'static str,
}

impl ModuleInfo {
    fn new(id: ModuleId, bus: Bus, request: u16, response: u16, source: &'static str) -> Self {
        Self {
            id,
            name: id.short_name(),
            bus,
            request,
            response,
            source,
        }
    }
}

/// Sérialise un [`Bus`] comme « P » ou « I » (le type de `sk-transport`
/// n'implémente pas `Serialize` ; on ne modifie pas cette crate).
fn serialize_bus<S>(bus: &Bus, s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    s.serialize_str(match bus {
        Bus::P => "P",
        Bus::I => "I",
    })
}

/// Inventaire par défaut de la 9-3 II (sources : docs/PHASE-0-RECHERCHE.md §1,
/// docs/EDC16.md). Table de départ, à compléter câble en main.
///
/// Les identifiants ECM 0x7E0/0x7E8 sont confirmés pour le Trionic 8 essence
/// (TrionicCANLib) ; pour l'**EDC16C39 diesel** ils restent une hypothèse de
/// conception, `TODO(verify-on-car)`. Les autres identifiants viennent de la
/// table partielle de la phase 0 (sources de force variable, signalées).
pub fn saab_93() -> Vec<ModuleInfo> {
    vec![
        // ECM : famille GMLAN. T8 confirmé 0x7E0/0x7E8 (TrionicCANLib) ;
        // EDC16C39 diesel = hypothèse de conception, TODO(verify-on-car)
        // (docs/EDC16.md). Simulé par MockLink::saab_93().
        ModuleInfo::new(
            ModuleId::Ecm,
            Bus::P,
            0x7E0,
            0x7E8,
            "T8 confirmed TrionicCANLib; EDC16C39 diesel hypothesis, TODO(verify-on-car) (docs/EDC16.md)",
        ),
        // TCM : source faible, non vérifié (docs/PHASE-0-RECHERCHE.md §1).
        ModuleInfo::new(
            ModuleId::Tcm,
            Bus::P,
            0x7E1,
            0x7E9,
            "weak source, not verified (docs/PHASE-0-RECHERCHE.md)",
        ),
        // CIM : 0x245/0x645 (TrionicCANLib, contexte T8). Passerelle et
        // antidémarrage : LECTURE seule ici, écriture hors périmètre v1
        // (docs/SECURITY-ACCESS.md). Bus de diagnostic TODO(verify-on-car)
        // (le CIM est présent sur les deux bus).
        ModuleInfo::new(
            ModuleId::Cim,
            Bus::P,
            0x245,
            0x645,
            "TrionicCANLib (T8 context); read-only, write out of scope v1; diag bus TODO(verify-on-car)",
        ),
        // UEC : 0x24F/0x64F (roffe/hcd). I-bus SW-CAN 33,3k. Simulé par
        // MockLink::saab_93().
        ModuleInfo::new(
            ModuleId::Uec,
            Bus::I,
            0x24F,
            0x64F,
            "roffe/hcd (docs/PHASE-0-RECHERCHE.md); I-bus diag IDs TODO(verify-on-car)",
        ),
        // REC : 0x249/0x649 (roffe/hcd). I-bus.
        ModuleInfo::new(
            ModuleId::Rec,
            Bus::I,
            0x249,
            0x649,
            "roffe/hcd (docs/PHASE-0-RECHERCHE.md); I-bus diag IDs TODO(verify-on-car)",
        ),
    ]
}
