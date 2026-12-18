// SPDX-License-Identifier: MPL-2.0
//! Travaux de fond. Chaque opération tourne sur son propre thread pour que la
//! fenêtre ne se fige jamais ; le thread rend compte par un canal
//! ([`crate::link::WorkerMsg`]) via le [`GuiSink`].
//!
//! [`run_job`] est synchrone et sans egui : les tests le pilotent directement
//! sur le backend simulé. Les opérations de lecture — [`Job::Scan`],
//! [`Job::Identify`], [`Job::Dtc`], [`Job::Obd`] et [`Job::BringUp`] — sont
//! strictement en **lecture seule** (elles délèguent à `sk-session` / `sk-obd`,
//! qui n'émettent que des services de lecture ; aucun accès sécurité 0x27).
//! [`Job::ClearDtc`] est la seule écriture, sous garde (`sk_write`).
//!
//! Forme reprise de bimmerkit bk-gui (AGPL-3.0, C:\Users\Max\Bimmerkit,
//! crates/bk-gui/src/worker.rs) : un `enum Job`, un `run_job` sans egui testé
//! sur le simulateur, et un `spawn` qui lance le travail sur un thread.

use crate::link::{GuiSink, GuiWriteSink, WorkerMsg};
use crate::messages::Msg;
use crate::state::Backend;
use sk_coding::backup::DEFAULT_DIR;
use sk_coding::guard::GuardPolicy;
use sk_obd::services::pid;
use sk_obd::{addr, CurrentData, DtcList, ObdClient, PidValue};
use sk_session::inventory::{self, ModuleId, ModuleInfo};
use sk_session::{bring_up, identify, read_dtcs, scan, ScanReport};
use sk_transport::{Bus, CanLink, IsoTpChannel, MockLink};
// Le binding réel du boîtier et l'énumération par le registre n'existent que
// sous Windows (DLL PassThru 32/64 bits ; `enumerate_installed` lit le registre).
#[cfg(windows)]
use sk_transport::{enumerate_installed, DllPassThru, J2534Link};
use sk_write::{backup_and_clear, ClearStatus};
use std::error::Error;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::time::SystemTime;

/// Ce que l'utilisateur a demandé. Toutes les opérations sont en **lecture
/// seule** sauf [`Job::ClearDtc`], la seule écriture de la GUI (effacement des
/// défauts de l'ECM sous garde). Aucun accès sécurité 0x27.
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
    /// **Écriture (ECM uniquement).** Efface les défauts de l'ECM via
    /// `sk_write::backup_and_clear` : sauvegarde vérifiée → `WriteGuard` →
    /// effacement `0x04` sous garde. N'est lancé qu'après confirmation explicite
    /// dans la fenêtre (voir state.rs / ui.rs) ; n'émet aucune autre écriture,
    /// pas de 0x27. Le CIM est refusé par la bibliothèque (hors périmètre).
    ClearDtc,
}

/// Exécute `job` jusqu'au bout sur le thread courant, en poussant les
/// événements (lignes) via `sink`, puis un dernier [`WorkerMsg::Done`]. Sans
/// egui et sans ouvrir de câble : `link` est le backend simulé. Ne panique
/// jamais (les ops de `sk-session` gèrent déjà module muet et NRC ; la lecture
/// OBD en échec est rapportée par une ligne, non fatale).
pub fn run_job(job: Job, link: &mut dyn CanLink, sink: &mut GuiSink) {
    let inv = inventory::saab_93();
    match job {
        Job::Scan => {
            let report = scan(link, &inv, sink);
            // Parité avec `saabkit scan` : après les lignes de présence par
            // module, un résumé « présents/total » (et le cas « aucun module »).
            push_scan_summary(sink, &report, inv.len());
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
            let report = bring_up(link, &inv, sink);
            // Parité avec `saabkit bringup` : le résumé de balayage clôt la
            // section « modules » (comme la commande `scan`), AVANT la section
            // OBD-II — même ordre que `run_bringup` du CLI (print_scan_summary
            // puis la section OBD).
            push_scan_summary(sink, &report.scan, inv.len());
            // On enchaîne le relevé OBD-II de l'ECM, précédé de son en-tête de
            // section. Un échec OBD n'avorte pas la mise en route, et le message
            // le dit (« le reste tient »), comme le CLI (voir `emit_obd`).
            sink.push_msg(Msg::ObdSectionHeader);
            emit_obd(link, sink, |e| Msg::BringUpObdError { e });
        }
        Job::ClearDtc => clear_ecm_dtc(link, &inv, sink),
    }
    let _ = sink.tx.send(WorkerMsg::Done);
}

/// Pousse le résumé de balayage, parité mot pour mot avec `print_scan_summary`
/// du CLI (`crates/sk-cli/src/main.rs`) : une ligne dédiée quand aucun module
/// n'a répondu, puis le décompte « présents/total ». Partagé par [`Job::Scan`]
/// et [`Job::BringUp`], comme le CLI partage `print_scan_summary` entre `scan`
/// et `bringup`. Logique hors egui (testée sur le backend simulé).
fn push_scan_summary(sink: &mut GuiSink, report: &ScanReport, total: usize) {
    let present = report.present().count();
    if present == 0 {
        sink.push_msg(Msg::ScanNonePresent);
    }
    sink.push_msg(Msg::ScanSummary { present, total });
}

// ----------------------------------------------------------------------------
// Écriture : effacement des défauts de l'ECM sous garde (seule écriture de la GUI)
// ----------------------------------------------------------------------------

/// Efface les défauts de l'**ECM** via l'unique point d'écriture
/// `sk_write::backup_and_clear` (sauvegarde vérifiée → `WriteGuard` → effacement
/// `0x04` sous garde). Cible l'ECM comme le CLI `clear-dtc` sans argument ; le
/// CIM et les autres modules ne sont jamais ciblés (la bibliothèque refuse de
/// toute façon tout module hors périmètre d'écriture v1).
///
/// Chaque étape est poussée en ligne de journal : la progression via un
/// [`GuiWriteSink`], l'issue finale (`ClearStatus`) via `push_clear_outcome`
/// (parité avec `print_clear_outcome` du CLI). Une erreur **avant émission**
/// (module hors périmètre, bus, sauvegarde ou garde) donne une ligne
/// [`Msg::ClearWriteError`]. Ne panique jamais ; se termine toujours (le `Done`
/// final est émis par `run_job`).
fn clear_ecm_dtc(link: &mut dyn CanLink, inv: &[ModuleInfo], sink: &mut GuiSink) {
    // Cible : l'ECM de l'inventaire. Absent (ne devrait pas arriver sur la 9-3
    // II simulée) → ligne d'erreur, pas de panique.
    let Some(ecm) = inv.iter().find(|m| m.id == ModuleId::Ecm) else {
        sink.push_msg(Msg::ClearWriteError {
            e: "ECM not found in inventory".to_string(),
        });
        return;
    };

    let mut write_sink = GuiWriteSink::new(sink.tx.clone());
    match backup_and_clear(
        link,
        ecm,
        Path::new(DEFAULT_DIR),
        GuardPolicy::default(),
        SystemTime::now(),
        env!("CARGO_PKG_VERSION"),
        &mut write_sink,
    ) {
        Ok(report) => push_clear_outcome(sink, &report.status),
        // Erreur avant toute émission (hors périmètre, transport, sauvegarde,
        // garde) : aucune requête d'effacement n'a été envoyée.
        Err(e) => sink.push_msg(Msg::ClearWriteError { e: e.to_string() }),
    }
}

/// Met en forme l'issue finale d'un effacement en une ligne de journal, comme
/// `print_clear_outcome` du CLI (`crates/sk-cli/src/main.rs`). Le module étant
/// toujours l'ECM, les messages n'ont pas de champ `{m}`.
fn push_clear_outcome(sink: &mut GuiSink, status: &ClearStatus) {
    match status {
        ClearStatus::Cleared { .. } => sink.push_msg(Msg::ClearDone),
        ClearStatus::Negative { nrc, nrc_name, .. } => sink.push_msg(Msg::ClearNegative {
            nrc: *nrc,
            name: (*nrc_name).to_string(),
        }),
        ClearStatus::Failed { error, .. } => sink.push_msg(Msg::ClearFailed { e: error.clone() }),
        ClearStatus::Refused { reason } => sink.push_msg(Msg::ClearRefused { e: reason.clone() }),
    }
}

/// Modules présents d'un balayage **silencieux** (sink muet) : on ne veut pas
/// doubler l'affichage avec des lignes de présence quand l'opération visée est
/// l'identification ou les défauts. Même choix que le CLI (`run_identify` /
/// `run_dtc` sans argument).
fn present_modules(link: &mut dyn CanLink, inv: &[ModuleInfo]) -> Vec<ModuleInfo> {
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
fn read_obd(link: &mut dyn CanLink) -> Result<ObdReadout, Box<dyn Error>> {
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
fn emit_obd(link: &mut dyn CanLink, sink: &mut GuiSink, on_error: fn(String) -> Msg) {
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

/// Lance `job` sur un nouveau thread, contre le backend choisi au lancement :
/// la 9-3 II **simulée** ([`Backend::Mock`], `MockLink::saab_93`) ou un vrai
/// boîtier PassThru J2534 ([`Backend::J2534`]). Les messages partent dans `tx`.
///
/// L'ouverture du boîtier J2534 peut échouer (aucun appareil, DLL absente ou
/// KO) : dans ce cas le thread **ne panique pas**, il pousse une ligne d'erreur
/// lisible puis un [`WorkerMsg::Done`] sans exécuter le job. Le simulateur, lui,
/// ne peut pas échouer à s'ouvrir.
pub fn spawn(job: Job, backend: Backend, selected: Option<String>, tx: Sender<WorkerMsg>) {
    std::thread::spawn(move || {
        let mut sink = GuiSink::new(tx);
        match open_link(backend, selected.as_deref(), &mut sink) {
            // `&mut *link` : réemprunt du contenu de la boîte en `&mut dyn CanLink`.
            Some(mut link) => run_job(job, &mut *link, &mut sink),
            // Échec d'ouverture déjà rapporté par `open_link` : on ne lance pas
            // le job, mais on termine proprement pour que l'UI sorte de l'état
            // « En cours… » (parité avec le `Done` final de `run_job`).
            None => {
                let _ = sink.tx.send(WorkerMsg::Done);
            }
        }
    });
}

/// Construit le lien du backend demandé. Rend `None` (après avoir poussé une
/// ligne d'erreur via `sink`) si l'ouverture échoue ; le simulateur réussit
/// toujours. `selected` est l'adaptateur J2534 choisi par l'utilisateur
/// (`None` = le premier détecté) ; ignoré par le simulateur.
fn open_link(
    backend: Backend,
    selected: Option<&str>,
    sink: &mut GuiSink,
) -> Option<Box<dyn CanLink>> {
    match backend {
        Backend::Mock => Some(Box::new(MockLink::saab_93())),
        Backend::J2534 => open_j2534(selected, sink),
    }
}

/// Ouvre le boîtier J2534 `selected` déclaré au registre (ou le premier si
/// `None`), via `DllPassThru` + `J2534Link`. En cas d'échec (aucun appareil, DLL
/// introuvable ou qui refuse de se charger), pousse [`Msg::LinkOpenError`] et
/// rend `None` — jamais de panique.
#[cfg(windows)]
fn open_j2534(selected: Option<&str>, sink: &mut GuiSink) -> Option<Box<dyn CanLink>> {
    match DllPassThru::from_registry(selected) {
        Ok(pt) => {
            // Ouverture réussie : l'UI peut afficher « connecté ».
            sink.link_opened();
            Some(Box::new(J2534Link::new(pt)))
        }
        Err(e) => {
            // Ligne d'erreur lisible, puis état « indisponible » pour la barre.
            sink.push_msg(Msg::LinkOpenError { e: e.to_string() });
            sink.link_failed();
            None
        }
    }
}

/// Hors Windows, le binding réel n'existe pas (DLL PassThru) : on le signale par
/// une ligne lisible et on ne lance pas le job, sans panique. `selected` est
/// sans objet (aucun boîtier n'est ouvrable ici).
#[cfg(not(windows))]
fn open_j2534(_selected: Option<&str>, sink: &mut GuiSink) -> Option<Box<dyn CanLink>> {
    sink.push_msg(Msg::LinkWindowsRequired);
    sink.link_failed();
    None
}

// ----------------------------------------------------------------------------
// Énumération des adaptateurs J2534 (lecture du registre, sans câble)
// ----------------------------------------------------------------------------

/// Énumère les adaptateurs J2534 sur un **thread de fond** (la lecture du
/// registre ne doit pas figer la fenêtre), pousse le résultat via
/// [`WorkerMsg::Devices`] puis clôt par [`WorkerMsg::Done`]. Ne panique jamais :
/// une erreur d'énumération donne une ligne lisible et une liste vide ; hors
/// Windows, la liste est vide sans erreur (comportement dégradé propre).
pub fn spawn_enumerate(tx: Sender<WorkerMsg>) {
    std::thread::spawn(move || {
        let mut sink = GuiSink::new(tx);
        let names = enumerate_device_names(&mut sink);
        sink.send_devices(names);
        let _ = sink.tx.send(WorkerMsg::Done);
    });
}

/// Noms lisibles des adaptateurs J2534 déclarés au registre. Une erreur de
/// lecture pousse [`Msg::DeviceEnumError`] et rend une liste vide (pas de
/// panique). Un registre vide rend naturellement une liste vide.
#[cfg(windows)]
fn enumerate_device_names(sink: &mut GuiSink) -> Vec<String> {
    match enumerate_installed() {
        Ok(devices) => devices.into_iter().map(|d| d.name).collect(),
        Err(e) => {
            sink.push_msg(Msg::DeviceEnumError { e: e.to_string() });
            Vec::new()
        }
    }
}

/// Hors Windows, l'énumération par le registre n'existe pas : liste vide, sans
/// erreur ni ligne (le sélecteur affichera « aucun adaptateur détecté »).
#[cfg(not(windows))]
fn enumerate_device_names(_sink: &mut GuiSink) -> Vec<String> {
    Vec::new()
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
                // run_job (backend simulé) n'émet ni signal d'ouverture de
                // boîtier (ceux-ci viennent d'open_j2534) ni liste d'adaptateurs
                // (celle-ci vient de spawn_enumerate) : hors de ce chemin.
                WorkerMsg::LinkOpened | WorkerMsg::LinkOpenFailed | WorkerMsg::Devices(_) => {}
            }
        }
        assert!(done, "run_job doit se terminer par Done");
        lines
    }

    #[test]
    fn mock_backend_opens_and_runs_a_job_through_a_boxed_link() {
        // Le chemin de `spawn` : `open_link` construit un `Box<dyn CanLink>` pour
        // le simulateur (qui ne peut pas échouer à s'ouvrir), puis `run_job`
        // tourne via `&mut dyn CanLink`. On ne teste pas le vrai boîtier J2534
        // (pas de matériel, et son binding est derrière `#[cfg(windows)]`).
        let (tx, rx) = mpsc::channel();
        let mut sink = GuiSink::new(tx);
        let mut link =
            open_link(Backend::Mock, None, &mut sink).expect("le simulateur s'ouvre toujours");
        run_job(Job::Scan, &mut *link, &mut sink);
        drop(sink);

        let mut lines = 0usize;
        let mut done = false;
        while let Ok(msg) = rx.try_recv() {
            match msg {
                WorkerMsg::Line(_) => lines += 1,
                WorkerMsg::Done => done = true,
                WorkerMsg::LinkOpened | WorkerMsg::LinkOpenFailed | WorkerMsg::Devices(_) => {}
            }
        }
        assert!(done, "le job doit se terminer par Done");
        assert_eq!(
            lines,
            inventory::saab_93().len() + 1,
            "le balayage via le lien boxé couvre tout l'inventaire, plus le résumé"
        );
    }

    #[test]
    fn scan_reports_every_inventory_module_then_a_summary() {
        let inv_len = inventory::saab_93().len();
        let lines = run_and_collect(Job::Scan);
        // Une ligne de présence par module de l'inventaire (5 pour la 9-3 II),
        // puis une ligne de résumé (parité avec `saabkit scan`).
        assert_eq!(lines.len(), inv_len + 1);
        // ECM et UEC sont simulés présents : leur étiquette apparaît.
        assert!(lines.iter().any(|l| l.contains("ECM")));
        assert!(lines.iter().any(|l| l.contains("UEC")));
        // CIM figure aussi dans l'inventaire (lu, jamais écrit).
        assert!(lines.iter().any(|l| l.contains("CIM")));
        // La dernière ligne est le résumé : 2 présents (ECM, UEC) sur le total.
        // Jeton neutre « 2/5 » (chiffres), identique dans les deux langues.
        assert!(
            lines.last().unwrap().contains(&format!("2/{inv_len}")),
            "la dernière ligne est le résumé de balayage « présents/total » ; lignes : {lines:?}"
        );
    }

    #[test]
    fn scan_on_empty_link_reports_none_present_then_summary() {
        // Aucun calculateur : chaque sonde « absent », puis la ligne dédiée
        // « aucun module » et le résumé « 0/total » (parité avec le cas
        // `ScanNonePresent` du CLI). On ne teste pas le texte (langue globale
        // partagée entre tests), seulement le jeton neutre « 0/total » et le
        // compte de lignes.
        let (tx, rx) = mpsc::channel();
        let mut link = MockLink::new();
        let mut sink = GuiSink::new(tx);
        run_job(Job::Scan, &mut link, &mut sink);
        drop(sink);

        let lines: Vec<String> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|m| match m {
                WorkerMsg::Line(l) => Some(l),
                _ => None,
            })
            .collect();
        let inv_len = inventory::saab_93().len();
        // Présences (toutes absentes) + ligne « aucun module » + résumé.
        assert_eq!(
            lines.len(),
            inv_len + 2,
            "présences + « aucun module » + résumé ; lignes : {lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains(&format!("0/{inv_len}"))),
            "le résumé « 0/total » attendu quand rien ne répond ; lignes : {lines:?}"
        );
    }

    #[test]
    fn bringup_emits_scan_summary_before_obd_section() {
        // Parité avec `saabkit bringup` : le résumé de balayage clôt les modules
        // AVANT la section OBD-II (même ordre que le CLI). 2 présents (ECM, UEC).
        let inv_len = inventory::saab_93().len();
        let lines = run_and_collect(Job::BringUp);
        let summary_idx = lines
            .iter()
            .position(|l| l.contains(&format!("2/{inv_len}")))
            .expect("bring-up doit émettre le résumé de balayage « présents/total »");
        let obd_idx = lines
            .iter()
            .position(|l| l.contains("850"))
            .expect("bring-up doit enchaîner le relevé OBD (régime 850)");
        assert!(
            summary_idx < obd_idx,
            "le résumé de balayage précède la section OBD (parité CLI) ; lignes : {lines:?}"
        );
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
    fn clear_dtc_runs_under_guard_and_finishes() {
        // L'effacement des défauts de l'ECM simulé : backup_and_clear écrit un
        // lot de sauvegarde vérifié dans DEFAULT_DIR (« backups », gitignoré)
        // puis émet 0x04. L'ECM de saab_93() répond 0x44 → Cleared. On vérifie
        // que le job finit par Done sans panique et produit des lignes d'issue
        // (jeton neutre « ECM », identique dans les deux langues).
        //
        // run_job utilise DEFAULT_DIR en chemin relatif (comme le CLI) : le lot
        // atterrit sous `backups/` dans le dossier de travail des tests. On
        // nettoie après coup, et seulement si ce dossier n'existait pas avant,
        // pour ne pas effacer d'éventuelles sauvegardes locales.
        let backups = Path::new(DEFAULT_DIR);
        let existed_before = backups.exists();

        let lines = run_and_collect(Job::ClearDtc);
        assert!(
            !lines.is_empty(),
            "clear-dtc doit produire au moins une ligne d'issue"
        );
        assert!(
            lines.iter().any(|l| l.contains("ECM")),
            "clear-dtc doit rapporter une issue pour l'ECM ; lignes : {lines:?}"
        );

        // Nettoyage : ne touche au dossier que si le job l'a créé.
        if !existed_before {
            let _ = std::fs::remove_dir_all(backups);
        }
    }

    #[test]
    fn spawn_enumerate_reports_a_device_list_then_done() {
        // L'énumération tourne sur son thread, pousse exactement une liste
        // d'adaptateurs (`Devices`) puis termine par `Done`, sans panique. Le
        // contenu dépend de l'hôte (registre vide en phase 0 → liste vide ; hors
        // Windows → vide) : on vérifie la forme du protocole, pas la longueur.
        let (tx, rx) = mpsc::channel();
        spawn_enumerate(tx);

        let mut devices: Option<Vec<String>> = None;
        let mut done = false;
        // Le thread vit tant que `tx` existe ; on draine en bloquant sur recv
        // jusqu'au `Done`, qui est toujours le dernier message.
        while let Ok(msg) = rx.recv() {
            match msg {
                WorkerMsg::Devices(d) => devices = Some(d),
                WorkerMsg::Done => {
                    done = true;
                    break;
                }
                // Une erreur d'énumération (Windows) peut pousser une ligne
                // avant la liste ; non fatale, on l'ignore ici.
                WorkerMsg::Line(_) | WorkerMsg::LinkOpened | WorkerMsg::LinkOpenFailed => {}
            }
        }
        assert!(
            devices.is_some(),
            "l'énumération doit pousser une liste d'adaptateurs (même vide)"
        );
        assert!(done, "l'énumération doit se terminer par Done");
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
