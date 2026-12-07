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
use crate::messages::Msg;
use sk_obd::services::pid;
use sk_obd::{addr, CurrentData, DtcList, ObdClient, PidValue};
use sk_session::inventory::{self, ModuleInfo};
use sk_session::{bring_up, identify, read_dtcs, scan};
use sk_transport::{Bus, CanLink, IsoTpChannel, MockLink};
use std::error::Error;
use std::sync::mpsc::Sender;

/// Ce que l'utilisateur a demandé. Toutes les opérations sont en **lecture
/// seule** (aucune écriture, pas d'accès sécurité 0x27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// Balaye l'inventaire (présence par module).
    Scan,
    /// Identifie (VIN) chaque module présent d'un balayage.
    Identify,
    /// Lit les défauts de chaque module présent d'un balayage.
    Dtc,
    /// Relève l'ECM en OBD-II (régime, vitesse, température, DTC stockés, VIN).
    Obd,
    /// Mise en route : balayage, identification et défauts des présents, puis
    /// relevé OBD-II de l'ECM.
    BringUp,
}

/// Exécute `job` jusqu'au bout sur le thread courant, en poussant les
/// événements (lignes) via `sink`, puis un dernier [`WorkerMsg::Done`]. Sans
/// egui et sans ouvrir de câble : `link` est le backend simulé. Ne panique
/// jamais (les ops de `sk-session` gèrent déjà module muet et NRC ; la lecture
/// OBD en échec est rapportée par une ligne, non fatale).
pub fn run_job(job: Job, link: &mut MockLink, sink: &mut GuiSink) {
    let inv = inventory::saab_93();
    match job {
        Job::Scan => {
            scan(link, &inv, sink);
        }
        Job::Identify => {
            // Sans module ciblé : les présents d'un balayage silencieux (sink
            // muet `()`), puis identification de chacun via le GuiSink — qui
            // émet déjà les lignes VIN. Même séquence que `saabkit identify`.
            let present = present_modules(link, &inv);
            for m in &present {
                identify(link, m, sink);
            }
        }
        Job::Dtc => {
            // Idem : balayage silencieux, puis défauts de chaque présent via le
            // GuiSink (lignes de défauts / NRC). Même séquence que `saabkit dtc`.
            let present = present_modules(link, &inv);
            for m in &present {
                read_dtcs(link, m, sink);
            }
        }
        Job::Obd => {
            emit_obd(link, sink, |e| Msg::ObdError { e });
        }
        Job::BringUp => {
            bring_up(link, &inv, sink);
            // Parité avec `saabkit bringup` : on enchaîne le relevé OBD-II de
            // l'ECM, précédé de son en-tête de section. Un échec OBD n'avorte
            // pas la mise en route, et le message le dit (« le reste tient »),
            // comme le CLI (voir `emit_obd`).
            sink.push_msg(Msg::ObdSectionHeader);
            emit_obd(link, sink, |e| Msg::BringUpObdError { e });
        }
    }
    let _ = sink.tx.send(WorkerMsg::Done);
}

/// Modules présents d'un balayage **silencieux** (sink muet) : on ne veut pas
/// doubler l'affichage avec des lignes de présence quand l'opération visée est
/// l'identification ou les défauts. Même choix que le CLI (`run_identify` /
/// `run_dtc` sans argument).
fn present_modules(link: &mut MockLink, inv: &[ModuleInfo]) -> Vec<ModuleInfo> {
    scan(link, inv, &mut ()).present().cloned().collect()
}

// ----------------------------------------------------------------------------
// OBD-II (SAE J1979, lecture seule)
// ----------------------------------------------------------------------------

/// Relevé OBD-II (SAE J1979, **lecture seule**) de l'ECM : régime, vitesse,
/// température liquide, défauts stockés et VIN. Repris de la commande `obd` du
/// CLI (`crates/sk-cli/src/main.rs`, `ObdReadout`). Aucun mode à effet (pas de
/// 0x04).
struct ObdReadout {
    rpm: CurrentData,
    speed: CurrentData,
    coolant: CurrentData,
    stored: DtcList,
    vin: String,
}

/// Lit l'ECM en OBD-II sur le P-bus. Contrairement à scan/identify/dtc (qui
/// passent par `sk-session` et ouvrent leurs bus eux-mêmes), on parle ici
/// directement l'ISO-TP : il faut donc ouvrir le P-bus. Repris de `read_obd`
/// du CLI.
fn read_obd(link: &mut MockLink) -> Result<ObdReadout, Box<dyn Error>> {
    link.open(Bus::P)?;
    let chan = IsoTpChannel::new(link, addr::ecm(Bus::P));
    let mut client = ObdClient::new(chan);
    Ok(ObdReadout {
        rpm: client.read_current_data(pid::ENGINE_RPM)?,
        speed: client.read_current_data(pid::VEHICLE_SPEED)?,
        coolant: client.read_current_data(pid::ENGINE_COOLANT_TEMP)?,
        stored: client.read_stored_dtcs()?,
        vin: client.read_vin()?,
    })
}

/// Lit l'ECM en OBD-II et pousse les lignes de relevé via `sink`. Un échec de
/// lecture (ECM muet, NRC, transport) **n'avorte pas** le job : il pousse une
/// ligne d'erreur (choisie par `on_error` selon le contexte — écran OBD seul ou
/// section d'une mise en route) et rend la main, comme le CLI qui n'avorte pas
/// sur un ECM sans OBD (lecture seule, aucune écriture).
fn emit_obd(link: &mut MockLink, sink: &mut GuiSink, on_error: fn(String) -> Msg) {
    match read_obd(link) {
        Ok(r) => push_obd(&r, sink),
        Err(e) => sink.push_msg(on_error(e.to_string())),
    }
}

/// Pousse les lignes d'un relevé OBD-II via `sink`, avec les mêmes replis hex
/// que `print_obd` du CLI quand un PID n'est pas décodé en valeur typée.
fn push_obd(r: &ObdReadout, sink: &mut GuiSink) {
    sink.push_msg(Msg::ObdRpm {
        rpm: rpm_of(&r.rpm).map_or_else(|| join_hex(&r.rpm.raw), |v| format!("{v:.0}")),
    });
    sink.push_msg(Msg::ObdSpeed {
        speed: speed_of(&r.speed).map_or_else(|| join_hex(&r.speed.raw), |v| v.to_string()),
    });
    sink.push_msg(Msg::ObdCoolant {
        temp: coolant_of(&r.coolant).map_or_else(|| join_hex(&r.coolant.raw), |v| v.to_string()),
    });
    if r.stored.dtcs.is_empty() {
        sink.push_msg(Msg::ObdDtcNone);
    } else {
        sink.push_msg(Msg::ObdDtcHeader {
            n: r.stored.dtcs.len(),
        });
        for d in &r.stored.dtcs {
            sink.push_msg(Msg::ObdDtcItem {
                code: d.code(),
                raw: d.raw_hex(),
            });
        }
    }
    sink.push_msg(Msg::ObdVin { vin: r.vin.clone() });
}

/// Régime (PID 0x0C) décodé, ou `None` si la crate n'a pas reconnu la valeur.
fn rpm_of(cd: &CurrentData) -> Option<f32> {
    match cd.value {
        PidValue::EngineRpm(v) => Some(v),
        _ => None,
    }
}

/// Vitesse (PID 0x0D) décodée en km/h, ou `None`.
fn speed_of(cd: &CurrentData) -> Option<u8> {
    match cd.value {
        PidValue::VehicleSpeedKmh(v) => Some(v),
        _ => None,
    }
}

/// Température du liquide (PID 0x05) décodée en °C, ou `None`.
fn coolant_of(cd: &CurrentData) -> Option<i16> {
    match cd.value {
        PidValue::CoolantTempC(v) => Some(v),
        _ => None,
    }
}

/// Octets bruts en hexadécimal espacé (`1A F8`) : repli d'affichage si un PID
/// n'a pas été décodé en valeur typée (jeton neutre, hors catalogue).
fn join_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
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
    fn identify_reports_ecm_vin() {
        // Identify = balayage silencieux + VIN des présents : pas de lignes de
        // présence, mais la ligne VIN de l'ECM simulé.
        let lines = run_and_collect(Job::Identify);
        assert!(
            lines.iter().any(|l| l.contains(TEST_VIN)),
            "identify doit lire le VIN de l'ECM simulé ; lignes : {lines:?}"
        );
    }

    #[test]
    fn dtc_reports_at_least_one_line() {
        // L'ECM simulé répond NRC 0x11 (serviceNotSupported) à 0xA9 : une ligne
        // « non géré », non fatale. On n'exige qu'au moins une ligne et le
        // jeton neutre du NRC (indépendant de la langue).
        let lines = run_and_collect(Job::Dtc);
        assert!(!lines.is_empty(), "dtc doit produire au moins une ligne");
        assert!(
            lines.iter().any(|l| l.contains("0x11")),
            "dtc doit rapporter le NRC 0x11 de l'ECM simulé ; lignes : {lines:?}"
        );
    }

    #[test]
    fn obd_reports_rpm_and_vin() {
        // L'ECM de saab_93() répond 41 0C 0D 48 → 850 tr/min, et le VIN en 09 02.
        let lines = run_and_collect(Job::Obd);
        assert!(
            lines.iter().any(|l| l.contains("850")),
            "obd doit relever un régime de 850 ; lignes : {lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains(TEST_VIN)),
            "obd doit relever le VIN ; lignes : {lines:?}"
        );
    }

    #[test]
    fn bringup_now_includes_obd_readout() {
        // La mise en route couvre les modules (VIN de l'ECM) ET enchaîne l'OBD
        // (ligne de régime 850), parité avec `saabkit bringup`.
        let lines = run_and_collect(Job::BringUp);
        assert!(
            lines.iter().any(|l| l.contains(TEST_VIN)),
            "bring-up doit couvrir les modules (VIN) ; lignes : {lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("850")),
            "bring-up doit maintenant relever l'OBD (régime 850) ; lignes : {lines:?}"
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
