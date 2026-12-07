// SPDX-License-Identifier: AGPL-3.0-only
//! Séquence de **mise en route** (« bring-up ») : enchaîne, en une passe, tout
//! le diagnostic de **lecture seule** de la phase 2. Le jour où le câble est
//! branché, une seule commande balaie toute la surface diagnostique et rend un
//! rapport agrégé.
//!
//! # Strictement lecture seule
//!
//! Ce module **n'émet aucun service nouveau** : il se contente d'orchestrer
//! les opérations existantes de [`crate::ops`] — [`scan`] (TesterPresent
//! `0x3E`), [`identify`] (ReadDataByIdentifier `0x1A 0x90`, VIN) et
//! [`read_dtcs`] (ReadDiagnosticInformation `0xA9 0x80 0xFF`). Aucune écriture, pas
//! de `0x27` (accès sécurité), pas d'effacement de défauts : l'effacement reste
//! la commande séparée `clear-dtc`, sous `--confirm` et garde d'écriture
//! (CLAUDE.md, docs/SECURITY-ACCESS.md). La garde de lecture seule reste la
//! frontière ; cette séquence vit entièrement de ce côté.
//!
//! # Robustesse
//!
//! `bring_up` ne panique jamais : il délègue aux ops de [`crate::ops`], qui
//! gèrent déjà le module muet (timeout) et le NRC sans échouer en bloc. Un
//! module absent n'est tout simplement ni identifié ni interrogé pour ses
//! défauts (on n'interroge que les présents, cf. [`ScanReport::present`]).

use crate::inventory::ModuleInfo;
use crate::ops::{identify, read_dtcs, scan, DtcReport, EventSink, ModuleIdentity, ScanReport};
use sk_transport::CanLink;

/// Rapport agrégé d'une mise en route : le balayage de l'inventaire, puis
/// l'identification et les défauts de **chaque module présent**.
///
/// `identities` et `dtcs` ne couvrent que les modules présents du [`scan`] :
/// leur longueur vaut le nombre de modules ayant répondu, pas la taille de
/// l'inventaire.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BringUpReport {
    /// Présence par module de l'inventaire (tous sondés).
    pub scan: ScanReport,
    /// Identification (VIN) des modules présents, dans l'ordre du balayage.
    pub identities: Vec<ModuleIdentity>,
    /// Défauts des modules présents, dans l'ordre du balayage.
    pub dtcs: Vec<DtcReport>,
}

/// Exécute la séquence de mise en route **en lecture seule** d'un bloc :
///
/// 1. [`scan`] sur tout l'`inventory` (présence par module) ;
/// 2. pour chaque module **présent** ([`ScanReport::present`]) :
///    [`identify`] (VIN) puis [`read_dtcs`] (défauts).
///
/// Les mêmes [`crate::ops::Event`] que les commandes individuelles sont émis
/// vers `sink` (Probing/Probed pendant le balayage, Identified puis Dtcs par
/// module présent), de sorte qu'un binaire réutilise son affichage existant
/// sans rien de spécifique à la mise en route. N'émet aucun service nouveau et
/// ne panique jamais.
pub fn bring_up<L: CanLink + ?Sized>(
    link: &mut L,
    inventory: &[ModuleInfo],
    sink: &mut impl EventSink,
) -> BringUpReport {
    let scan_report = scan(link, inventory, sink);

    // On ne parle qu'aux modules qui ont répondu : un absent n'est ni
    // identifié ni interrogé pour ses défauts. Les présents sont collectés
    // d'abord (le balayage emprunte `link`), puis traités l'un après l'autre.
    let present: Vec<ModuleInfo> = scan_report.present().cloned().collect();

    let mut identities = Vec::with_capacity(present.len());
    let mut dtcs = Vec::with_capacity(present.len());
    for module in &present {
        identities.push(identify(link, module, sink));
        dtcs.push(read_dtcs(link, module, sink));
    }

    BringUpReport {
        scan: scan_report,
        identities,
        dtcs,
    }
}

// ----------------------------------------------------------------------------
// Tests (backend simulé uniquement)
// ----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{self, ModuleId};
    use crate::ops::{Event, Presence};
    use sk_transport::MockLink;

    /// VIN fictif de test, tel que le pose `MockLink::saab_93()` (préfixe `BK`,
    /// consigne CLAUDE.md).
    const TEST_VIN: &str = "BK3SIM0000TEST001";

    /// Compte les événements, pour vérifier qu'ils sont bien émis en une passe.
    #[derive(Default)]
    struct Collector {
        probed: usize,
        identified: usize,
        dtcs: usize,
    }

    impl EventSink for Collector {
        fn emit(&mut self, ev: Event<'_>) {
            match ev {
                Event::Probing(_) => {}
                Event::Probed { .. } => self.probed += 1,
                Event::Identified(_) => self.identified += 1,
                Event::Dtcs(_) => self.dtcs += 1,
            }
        }
    }

    #[test]
    fn bring_up_covers_only_present_modules() {
        let mut link = MockLink::saab_93();
        let inv = inventory::saab_93();
        let mut sink = Collector::default();
        let report = bring_up(&mut link, &inv, &mut sink);

        // Le balayage couvre tout l'inventaire ; ECM et UEC sont simulés présents.
        assert_eq!(sink.probed, inv.len());
        let present: Vec<ModuleId> = report.scan.present().map(|m| m.id).collect();
        assert_eq!(present, vec![ModuleId::Ecm, ModuleId::Uec]);
        assert!(report
            .scan
            .entries
            .iter()
            .any(|e| e.module.id == ModuleId::Ecm && e.presence == Presence::Present));

        // Identités et défauts ne couvrent que les deux présents.
        assert_eq!(report.identities.len(), 2);
        assert_eq!(report.dtcs.len(), 2);
        assert_eq!(sink.identified, 2);
        assert_eq!(sink.dtcs, 2);
    }

    #[test]
    fn bring_up_reads_ecm_vin() {
        let mut link = MockLink::saab_93();
        let inv = inventory::saab_93();
        let report = bring_up(&mut link, &inv, &mut ());

        let ecm = report
            .identities
            .iter()
            .find(|id| id.module.id == ModuleId::Ecm)
            .expect("ECM identified");
        assert_eq!(ecm.vin_ascii.as_deref(), Some(TEST_VIN));
    }

    #[test]
    fn bring_up_on_empty_link_reads_nothing() {
        // Aucun calculateur : tout absent, aucune identité ni DTC, pas de panique.
        let mut link = MockLink::new();
        let inv = inventory::saab_93();
        let report = bring_up(&mut link, &inv, &mut ());
        assert!(!report.scan.any_present());
        assert!(report.identities.is_empty());
        assert!(report.dtcs.is_empty());
    }

    #[test]
    fn bring_up_report_serializes_to_json() {
        let mut link = MockLink::saab_93();
        let inv = inventory::saab_93();
        let report = bring_up(&mut link, &inv, &mut ());
        let json = serde_json::to_string(&report).expect("bring-up report serialises");
        assert!(json.contains("\"ECM\""));
        assert!(json.contains("BK3SIM0000TEST001"));
    }
}
