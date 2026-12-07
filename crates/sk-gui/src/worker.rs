// SPDX-License-Identifier: AGPL-3.0-only
//! Travaux de fond. Chaque opération tourne sur son propre thread pour que la
//! fenêtre ne se fige jamais ; le thread rend compte par un canal
//! ([`crate::link::WorkerMsg`]) via le [`GuiSink`].
//!
//! [`run_job`] est synchrone et sans egui : les tests le pilotent directement
//! sur le backend simulé. Les deux opérations de v1 — [`Job::Scan`] et
//! [`Job::BringUp`] — sont strictement en **lecture seule** (elles délèguent à
//! `sk_session::scan` / `sk_session::bring_up`, qui n'émettent que des services
//! de lecture ; aucune écriture, pas d'accès sécurité 0x27).
//!
//! Forme reprise de bimmerkit bk-gui (AGPL-3.0, C:\Users\Max\Bimmerkit,
//! crates/bk-gui/src/worker.rs) : un `enum Job`, un `run_job` sans egui testé
//! sur le simulateur, et un `spawn` qui lance le travail sur un thread.

use crate::link::{GuiSink, WorkerMsg};
use sk_session::{bring_up, inventory, scan};
use sk_transport::MockLink;
use std::sync::mpsc::Sender;

/// Ce que l'utilisateur a demandé. Deux opérations de lecture seule en v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// Balaye l'inventaire (présence par module).
    Scan,
    /// Mise en route : balayage, puis identification et défauts des présents.
    BringUp,
}

/// Exécute `job` jusqu'au bout sur le thread courant, en poussant les
/// événements (lignes) via `sink`, puis un dernier [`WorkerMsg::Done`]. Sans
/// egui et sans ouvrir de câble : `link` est le backend simulé. Ne panique
/// jamais (les ops de `sk-session` gèrent déjà module muet et NRC).
pub fn run_job(job: Job, link: &mut MockLink, sink: &mut GuiSink) {
    let inv = inventory::saab_93();
    match job {
        Job::Scan => {
            scan(link, &inv, sink);
        }
        Job::BringUp => {
            bring_up(link, &inv, sink);
        }
    }
    let _ = sink.tx.send(WorkerMsg::Done);
}

/// Lance `job` sur un nouveau thread, contre une 9-3 II **simulée**
/// (`MockLink::saab_93`), en envoyant les messages dans `tx`. Seul le backend
/// simulé existe en v1 : la GUI n'ouvre jamais un vrai câble.
pub fn spawn(job: Job, tx: Sender<WorkerMsg>) {
    std::thread::spawn(move || {
        let mut link = MockLink::saab_93();
        let mut sink = GuiSink::new(tx);
        run_job(job, &mut link, &mut sink);
    });
}

// ----------------------------------------------------------------------------
// Tests (backend simulé uniquement, sans egui)
// ----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// VIN fictif posé par `MockLink::saab_93()` (préfixe `BK`, consigne
    /// CLAUDE.md) : jeton neutre, identique dans les deux langues.
    const TEST_VIN: &str = "BK3SIM0000TEST001";

    /// Exécute `job` sur le simulateur et draine toutes les lignes jusqu'au
    /// `Done`. On n'assène que des jetons neutres (noms de modules, VIN) pour
    /// ne pas dépendre de la langue globale (partagée entre tests).
    fn run_and_collect(job: Job) -> Vec<String> {
        let (tx, rx) = mpsc::channel();
        let mut link = MockLink::saab_93();
        let mut sink = GuiSink::new(tx);
        run_job(job, &mut link, &mut sink);
        drop(sink); // ferme le canal : try_recv finira par rendre Err

        let mut lines = Vec::new();
        let mut done = false;
        while let Ok(msg) = rx.try_recv() {
            match msg {
                WorkerMsg::Line(l) => lines.push(l),
                WorkerMsg::Done => done = true,
            }
        }
        assert!(done, "run_job doit se terminer par Done");
        lines
    }

    #[test]
    fn scan_reports_every_inventory_module() {
        let lines = run_and_collect(Job::Scan);
        // Une ligne de présence par module de l'inventaire (5 pour la 9-3 II).
        assert_eq!(lines.len(), inventory::saab_93().len());
        // ECM et UEC sont simulés présents : leur étiquette apparaît.
        assert!(lines.iter().any(|l| l.contains("ECM")));
        assert!(lines.iter().any(|l| l.contains("UEC")));
        // CIM figure aussi dans l'inventaire (lu, jamais écrit).
        assert!(lines.iter().any(|l| l.contains("CIM")));
    }

    #[test]
    fn bringup_reads_ecm_vin_and_covers_present_modules() {
        let lines = run_and_collect(Job::BringUp);
        // Le balayage (5 modules) + identification et défauts des 2 présents.
        assert!(lines.iter().any(|l| l.contains("ECM")));
        // Le VIN du simulateur apparaît dans une ligne d'identification.
        assert!(
            lines.iter().any(|l| l.contains(TEST_VIN)),
            "bring-up doit lire le VIN de l'ECM simulé ; lignes : {lines:?}"
        );
    }

    #[test]
    fn empty_link_does_not_panic_and_still_finishes() {
        // Un lien sans calculateur : tout est absent, mais run_job finit par
        // Done sans paniquer (robustesse héritée de sk-session).
        let (tx, rx) = mpsc::channel();
        let mut link = MockLink::new();
        let mut sink = GuiSink::new(tx);
        run_job(Job::BringUp, &mut link, &mut sink);
        drop(sink);
        let msgs: Vec<WorkerMsg> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        assert!(msgs.contains(&WorkerMsg::Done));
    }
}
