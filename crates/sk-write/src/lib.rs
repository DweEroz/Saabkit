// SPDX-License-Identifier: AGPL-3.0-only
//! `sk-write` — le foyer de la **doctrine d'écriture** de saabkit (phase 3) et
//! sa première capacité : l'**effacement des défauts (DTC) sous garde**.
//!
//! C'est la première écriture du projet. Elle rend réelle la règle
//! « lecture seule par défaut, écriture seulement sous garde explicite +
//! sauvegarde vérifiée préalable » (CLAUDE.md ; docs/SECURITY-ACCESS.md).
//! L'effacement des défauts n'exige **pas** l'accès sécurité 0x27
//! (docs/SECURITY-ACCESS.md).
//!
//! # Architecture (imposée)
//!
//! - `sk-gmlan` **reste lecture seule** : aucun constructeur d'écriture ne lui
//!   est ajouté. La requête d'effacement est construite ici en octets
//!   ([`service`]) et émise via [`sk_gmlan::GmlanClient::request`], qui envoie
//!   des octets quelconques et absorbe les `7F..78`.
//! - La garde et la sauvegarde viennent de `sk-coding`
//!   ([`sk_coding::guard::WriteGuard`], [`sk_coding::backup`]). `sk-coding` ne
//!   connaît pas le bus : [`reader::GmlanEcuReader`] est le pont qui branche le
//!   transport GMLAN derrière le trait injecté `EcuReader`.
//! - Les types de module et de défauts viennent de `sk-session`.
//!
//! # Garantie centrale
//!
//! [`clear_stored_dtcs`] exige une [`sk_coding::guard::WriteGuard`] par
//! paramètre. Une telle garde ne s'obtient que par les constructeurs vérifiés
//! de `sk-coding` : **pas de garde → pas d'écriture**, garanti par le type.
//!
//! Crate de bibliothèque : rien n'est affiché. Erreurs structurées, `Display`
//! en anglais technique ; le texte utilisateur FR/EN vit dans les catalogues
//! des binaires. Les événements passent par un [`WriteSink`].

pub mod clear;
pub mod reader;
pub mod service;

pub use clear::{
    backup_and_clear, backup_id, clear_stored_dtcs, ClearReport, ClearStatus, WriteError,
    WriteEvent, WriteSink,
};
pub use reader::{dtc_snapshot_job, identity_snapshot_job, GmlanEcuReader};
pub use service::{
    parse_clear_response, request_clear_diagnostic_information, CLEAR_DIAGNOSTIC_INFORMATION,
    CLEAR_POSITIVE_RESPONSE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use sk_coding::guard::{GuardPolicy, WriteGuard};
    use sk_session::inventory::{self, ModuleId, ModuleInfo};
    use sk_session::FaultOutcome;
    use sk_transport::mock::SimEcu;
    use sk_transport::{Bus, CanLink, MockLink};
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    const T0: u64 = 1_791_037_501;

    fn at(s: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(s)
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sk-write-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// VIN fictif de test (préfixe `BK`, consigne CLAUDE.md).
    const TEST_VIN: &[u8; 17] = b"BK3SIM0000TEST001";

    /// ECM de test gérant la chaîne complète : 3E, 1A 90 (VIN multi-trames
    /// précédé d'un responsePending), A9 80 (deux DTC) et 04 (effacement →
    /// 0x44). `clear_count` compte les effacements réellement reçus.
    fn ecm_full() -> SimEcu {
        SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| match req.first().copied() {
            Some(0x3E) => vec![vec![0x7E]],
            Some(0x1A) => {
                let did = req.get(1).copied().unwrap_or(0x90);
                let mut resp = vec![0x5A, did];
                resp.extend_from_slice(TEST_VIN);
                vec![vec![0x7F, 0x1A, 0x78], resp]
            }
            Some(0xA9) => vec![vec![
                0xE9, 0x80, //
                0x01, 0x01, 0x00, 0x09, // P0101-00
                0x41, 0x23, 0x04, 0x24, // C0123-04
            ]],
            // Effacement des défauts : réponse positive 0x44 (SID + 0x40).
            Some(0x04) => vec![vec![0x44]],
            Some(sid) => vec![vec![0x7F, sid, 0x11]],
            None => Vec::new(),
        })
        .with_functional(0x101, 0xFE)
    }

    fn ecm_module() -> ModuleInfo {
        inventory::saab_93()
            .into_iter()
            .find(|m| m.id == ModuleId::Ecm)
            .unwrap()
    }

    /// Compte les WriteEvent, pour vérifier la séquence.
    #[derive(Default)]
    struct Spy {
        backup_ready: usize,
        faults_before: Option<String>,
        announced: Option<u32>,
        emitting: usize,
        finished: Option<String>,
    }

    impl WriteSink for Spy {
        fn emit(&mut self, ev: WriteEvent<'_>) {
            match ev {
                WriteEvent::BackupReady { .. } => self.backup_ready += 1,
                WriteEvent::FaultsBeforeClear(f) => {
                    self.faults_before = Some(format!("{f:?}"));
                }
                WriteEvent::WriteAnnounced { id } => self.announced = Some(id),
                WriteEvent::Emitting => self.emitting += 1,
                WriteEvent::Finished(s) => self.finished = Some(s.to_string()),
            }
        }
    }

    #[test]
    fn full_flow_backup_guard_emit_and_record() {
        let root = tmp("full-flow");
        let mut link = MockLink::new().with_ecu(ecm_full());
        let module = ecm_module();
        let mut spy = Spy::default();

        let report = backup_and_clear(
            &mut link,
            &module,
            &root,
            GuardPolicy::default(),
            at(T0),
            "test",
            &mut spy,
        )
        .expect("backup, guard and clear succeed");

        // Les DTC lus avant effacement figurent dans le rapport.
        match &report.faults_before {
            FaultOutcome::Dtcs { dtcs, .. } => assert_eq!(dtcs.len(), 2),
            other => panic!("expected decoded DTCs before clear, got {other:?}"),
        }
        assert_eq!(report.faults_before_decoded.len(), 2);
        assert_eq!(report.faults_before_decoded[0].code, "P0101-00");

        // Effacement confirmé positif, une écriture enregistrée.
        assert!(report.status.is_cleared(), "{}", report.status);
        assert!(report.backup.is_some());

        // Séquence des événements : sauvegarde, puis annonce, puis émission.
        assert_eq!(spy.backup_ready, 1);
        assert!(spy.faults_before.is_some());
        assert_eq!(spy.announced, Some(1));
        assert_eq!(spy.emitting, 1);
        assert!(spy.finished.unwrap().contains("cleared"));

        // L'écriture est inscrite comme `done` dans le manifeste du lot.
        let bundle = sk_coding::backup::Bundle::open(&root.join(report.backup.unwrap())).unwrap();
        assert_eq!(bundle.manifest.writes.len(), 1);
        assert_eq!(
            bundle.manifest.writes[0].status,
            sk_coding::backup::WriteStatus::Done
        );
        assert!(bundle.manifest.writes[0]
            .outcome
            .as_deref()
            .unwrap()
            .contains("cleared"));
        // La requête d'effacement 0x04 a bien été émise sur le bus : trame SF
        // ISO-TP `01 04 …` (PCI longueur 1, puis le SID 0x04).
        assert!(link.log.iter().any(|f| f.id == 0x7E0
            && f.data.first() == Some(&0x01)
            && f.data.get(1) == Some(&0x04)));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn no_backup_means_no_guard_means_no_clear() {
        // Sans sauvegarde, impossible d'obtenir une WriteGuard : la porte de
        // l'effacement (son paramètre `&mut WriteGuard`) ne peut être franchie.
        let root = tmp("no-guard");
        let p = GuardPolicy::default();
        let refusal = WriteGuard::for_ecu(&root, backup_id(&ecm_module()), p, at(T0));
        assert!(
            matches!(refusal, Err(sk_coding::guard::Refusal::NoBackup { .. })),
            "no bundle => no guard => clear_stored_dtcs is uncallable"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_stale_guard_refuses_and_emits_nothing() {
        // Garde construite, mais périmée au moment de l'annonce : l'effacement
        // est refusé et **rien n'est émis** sur le bus.
        let root = tmp("stale");
        let mut link = MockLink::new().with_ecu(ecm_full());
        let module = ecm_module();
        let ecu = backup_id(&module);

        // Sauvegarde + vérification à T0, politique de 10 minutes.
        {
            let mut reader =
                GmlanEcuReader::new(&mut link, module.bus, module.request, module.response);
            let nb = sk_coding::backup::NewBundle {
                ecu,
                label: "stale".into(),
                tool_version: "test".into(),
                connection: None,
                mask_vin: true,
                jobs: vec![identity_snapshot_job()],
            };
            let mut b = sk_coding::backup::Bundle::create(&root, &mut reader, nb, at(T0)).unwrap();
            b.verify(&mut reader, at(T0)).unwrap();
        }
        let policy = GuardPolicy::minutes(10);
        let mut guard = WriteGuard::for_ecu(&root, ecu, policy, at(T0 + 60)).unwrap();

        // 11 minutes plus tard : l'annonce est refusée (TooOld).
        let before = link.log.len();
        link.open(module.bus).unwrap();
        // `clear_stored_dtcs` dérive l'adressage de `module` lui-même.
        let report = clear_stored_dtcs(&mut link, &mut guard, &module, at(T0 + 660), &mut ());
        match &report.status {
            ClearStatus::Refused { reason } => assert!(reason.contains("min")),
            other => panic!("expected refusal, got {other}"),
        }
        assert!(!report.status.was_emitted());
        // Aucune nouvelle trame 0x04 émise après le refus.
        assert!(!link.log[before..]
            .iter()
            .any(|f| f.data.get(1) == Some(&0x04)));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_negative_clear_is_captured_cleanly() {
        // ECM qui refuse l'effacement (7F 04 22 conditionsNotCorrect) mais
        // gère le VIN (pour la sauvegarde).
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| match req.first().copied() {
            Some(0x3E) => vec![vec![0x7E]],
            Some(0x1A) => {
                let mut resp = vec![0x5A, 0x90];
                resp.extend_from_slice(TEST_VIN);
                vec![vec![0x7F, 0x1A, 0x78], resp]
            }
            Some(0x04) => vec![vec![0x7F, 0x04, 0x22]],
            Some(sid) => vec![vec![0x7F, sid, 0x11]],
            None => Vec::new(),
        });
        let root = tmp("negative");
        let mut link = MockLink::new().with_ecu(ecu);
        let module = ecm_module();

        let report = backup_and_clear(
            &mut link,
            &module,
            &root,
            GuardPolicy::default(),
            at(T0),
            "test",
            &mut (),
        )
        .unwrap();

        match &report.status {
            ClearStatus::Negative { nrc, nrc_name, .. } => {
                assert_eq!(*nrc, 0x22);
                assert_eq!(*nrc_name, "conditionsNotCorrect");
            }
            other => panic!("expected negative clear, got {other}"),
        }
        // Cet ECM ne gère pas 0xA9 : les défauts avant effacement sont
        // rapportés comme non gérés (NRC), sans échec de l'opération.
        assert!(matches!(
            report.faults_before,
            FaultOutcome::Negative { .. }
        ));
        // L'écriture est enregistrée comme échouée dans le manifeste.
        let bundle = sk_coding::backup::Bundle::open(&root.join(report.backup.unwrap())).unwrap();
        assert_eq!(
            bundle.manifest.writes[0].status,
            sk_coding::backup::WriteStatus::Failed
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_truncated_clear_response_does_not_panic() {
        // ECM qui répond à 0x04 par une réponse tronquée/inattendue.
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| match req.first().copied() {
            Some(0x3E) => vec![vec![0x7E]],
            Some(0x1A) => {
                let mut resp = vec![0x5A, 0x90];
                resp.extend_from_slice(TEST_VIN);
                vec![vec![0x7F, 0x1A, 0x78], resp]
            }
            // Réponse d'un autre service (ni 0x44 ni 7F 04 ..).
            Some(0x04) => vec![vec![0x50]],
            Some(sid) => vec![vec![0x7F, sid, 0x11]],
            None => Vec::new(),
        });
        let root = tmp("truncated");
        let mut link = MockLink::new().with_ecu(ecu);
        let module = ecm_module();

        let report = backup_and_clear(
            &mut link,
            &module,
            &root,
            GuardPolicy::default(),
            at(T0),
            "test",
            &mut (),
        )
        .unwrap();
        assert!(matches!(report.status, ClearStatus::Failed { .. }));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_cim_is_refused_for_writing() {
        // Le CIM (passerelle/antidémarrage) ne doit jamais être ciblé en
        // écriture : backup_and_clear refuse avant toute sauvegarde ou émission.
        let root = tmp("cim");
        let mut link = MockLink::saab_93();
        let cim = inventory::saab_93()
            .into_iter()
            .find(|m| m.id == ModuleId::Cim)
            .unwrap();
        let err = backup_and_clear(
            &mut link,
            &cim,
            &root,
            GuardPolicy::default(),
            at(T0),
            "test",
            &mut (),
        )
        .unwrap_err();
        assert!(matches!(err, WriteError::OutOfScope { .. }));
        // Rien n'a été écrit sur le disque.
        assert!(!root.exists() || std::fs::read_dir(&root).unwrap().next().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clear_primitive_refuses_cim_even_with_a_valid_guard() {
        // Défense en profondeur : la primitive d'émission elle-même refuse un
        // module hors périmètre (CIM), même si on lui fournit une garde valide
        // (construite ici sur l'ECM) — et rien n'est émis sur le bus.
        let root = tmp("cim-primitive");
        let mut link = MockLink::new().with_ecu(ecm_full());
        let module = ecm_module();
        let ecu = backup_id(&module);
        {
            let mut reader =
                GmlanEcuReader::new(&mut link, module.bus, module.request, module.response);
            let nb = sk_coding::backup::NewBundle {
                ecu,
                label: "dd".into(),
                tool_version: "test".into(),
                connection: None,
                mask_vin: true,
                jobs: vec![identity_snapshot_job()],
            };
            let mut b = sk_coding::backup::Bundle::create(&root, &mut reader, nb, at(T0)).unwrap();
            b.verify(&mut reader, at(T0)).unwrap();
        }
        let mut guard =
            WriteGuard::for_ecu(&root, ecu, GuardPolicy::default(), at(T0 + 60)).unwrap();
        let cim = inventory::saab_93()
            .into_iter()
            .find(|m| m.id == ModuleId::Cim)
            .unwrap();
        link.open(module.bus).unwrap();
        let before = link.log.len();
        // Garde valide (ECM) mais module hors périmètre (CIM) : la primitive
        // dérive l'adressage du CIM et refuse avant toute émission.
        let report = clear_stored_dtcs(&mut link, &mut guard, &cim, at(T0 + 60), &mut ());
        assert!(matches!(report.status, ClearStatus::Refused { .. }));
        assert!(!report.status.was_emitted());
        assert!(!link.log[before..]
            .iter()
            .any(|f| f.data.get(1) == Some(&0x04)));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_guard_for_another_module_is_refused_and_emits_nothing() {
        // Invariant central : la trame 0x04 ne doit jamais partir vers un autre
        // calculateur que celui que la garde a vérifié. Ici la garde est bâtie
        // et vérifiée sur l'ECM (lot ecu 0xE8), mais on appelle la primitive en
        // visant le TCM — un module pourtant **autorisé** en écriture (donc non
        // écarté par le contrôle de périmètre), d'étiquette de lot 0xE9. La
        // garde ne couvrant pas le TCM, l'effacement est refusé **avant toute
        // émission** : aucune trame 0x04 ne part, ni vers l'ECM ni vers le TCM.
        let root = tmp("guard-other-module");
        let mut link = MockLink::new().with_ecu(ecm_full());
        let ecm = ecm_module();
        let ecu = backup_id(&ecm);
        {
            let mut reader = GmlanEcuReader::new(&mut link, ecm.bus, ecm.request, ecm.response);
            let nb = sk_coding::backup::NewBundle {
                ecu,
                label: "ecm backup".into(),
                tool_version: "test".into(),
                connection: None,
                mask_vin: true,
                jobs: vec![identity_snapshot_job()],
            };
            let mut b = sk_coding::backup::Bundle::create(&root, &mut reader, nb, at(T0)).unwrap();
            b.verify(&mut reader, at(T0)).unwrap();
        }
        // Garde valide, bâtie sur le lot de l'ECM.
        let mut guard =
            WriteGuard::for_ecu(&root, ecu, GuardPolicy::default(), at(T0 + 60)).unwrap();

        // Cible réelle : le TCM (write_allowed, mais backup_id 0xE9 != 0xE8).
        let tcm = inventory::saab_93()
            .into_iter()
            .find(|m| m.id == ModuleId::Tcm)
            .unwrap();
        assert_ne!(backup_id(&tcm), ecu, "test premise: TCM != ECM bundle id");

        link.open(ecm.bus).unwrap();
        let before = link.log.len();
        let report = clear_stored_dtcs(&mut link, &mut guard, &tcm, at(T0 + 60), &mut ());

        // Refus structuré, rien émis sur le bus.
        match &report.status {
            ClearStatus::Refused { reason } => {
                assert!(reason.contains("mismatch"), "{reason}");
            }
            other => panic!("expected guard/module mismatch refusal, got {other}"),
        }
        assert!(!report.status.was_emitted());
        assert!(!link.log[before..]
            .iter()
            .any(|f| f.data.get(1) == Some(&0x04)));
        // Rien n'a été inscrit comme écriture dans le manifeste du lot.
        let bundle = sk_coding::backup::Bundle::open(&root.join(report.backup.unwrap())).unwrap();
        assert!(bundle.manifest.writes.is_empty());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn report_serializes_to_json() {
        let root = tmp("json");
        let mut link = MockLink::new().with_ecu(ecm_full());
        let module = ecm_module();
        let report = backup_and_clear(
            &mut link,
            &module,
            &root,
            GuardPolicy::default(),
            at(T0),
            "test",
            &mut (),
        )
        .unwrap();
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"cleared\""));
        assert!(json.contains("\"P0101-00\""));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
