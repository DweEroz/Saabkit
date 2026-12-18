// SPDX-License-Identifier: MPL-2.0
//! Pont entre les opérations de `sk-session` (qui n'impriment rien) et le
//! thread de la fenêtre : le [`GuiSink`] implémente [`sk_session::EventSink`],
//! met en forme chaque [`sk_session::Event`] en une ou plusieurs lignes depuis
//! le catalogue FR/EN (dans la langue courante, [`crate::i18n::current`]) et
//! les pousse dans un canal [`WorkerMsg`] que l'UI draine à chaque rendu.
//!
//! Sans egui : testé directement sur le backend simulé (voir worker.rs).
//!
//! Forme reprise de bimmerkit bk-gui (AGPL-3.0, C:\Users\Max\Bimmerkit,
//! crates/bk-gui/src/link.rs) : un `GuiSink` qui transforme les événements de
//! la couche session en messages pour le thread de fenêtre, et un drapeau
//! `Stop` prêt pour l'annulation. La mise en forme des lignes (module_tag,
//! présence/VIN/défauts) reprend `sk-cli` (`crates/sk-cli/src/sink.rs`), pour
//! que CLI et GUI disent la même chose.

use crate::i18n::t;
use crate::messages::Msg;
use sk_session::inventory::ModuleInfo;
use sk_session::{DtcView, Event, EventSink, FaultOutcome, Presence};
use sk_transport::Bus;
use sk_write::{WriteEvent, WriteSink};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;

/// Ce que le thread de travail envoie à la fenêtre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerMsg {
    /// Une ligne de journal, déjà mise en forme dans la langue courante.
    Line(String),
    /// L'ouverture du boîtier a réussi : l'UI peut afficher « connecté ». N'est
    /// émis que pour un vrai boîtier (le simulateur n'a pas de connexion).
    LinkOpened,
    /// L'ouverture du boîtier a échoué : l'UI affiche « indisponible ». La
    /// ligne d'erreur lisible est poussée séparément ([`Msg::LinkOpenError`] /
    /// [`Msg::LinkWindowsRequired`]) ; ce message ne porte que l'état.
    LinkOpenFailed,
    /// Résultat d'une énumération des adaptateurs J2534 (noms lisibles, dans
    /// l'ordre du registre). Poussé par `worker::spawn_enumerate` ; l'état le
    /// range dans la liste des adaptateurs disponibles (voir
    /// [`crate::state::AppState::set_devices`]). Liste vide = aucun adaptateur
    /// (registre vide, ou plateforme non-Windows). Ne va PAS au journal.
    Devices(Vec<String>),
    /// L'opération est terminée (toujours le dernier message d'un job).
    Done,
}

/// Drapeau d'annulation coopératif, prêt pour une annulation future depuis la
/// fenêtre (« Annuler »). Inutilisé en v1 : les opérations vont au bout sans
/// point d'arrêt ; il est posé ici pour que le thread de travail puisse le
/// consulter quand l'annulation arrivera (comme le `Stop` de bk-gui).
#[derive(Debug, Default)]
#[allow(dead_code)]
pub struct Stop(AtomicBool);

#[allow(dead_code)]
impl Stop {
    /// Demande l'arrêt.
    pub fn request(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    /// `true` si l'arrêt a été demandé.
    pub fn is_requested(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Reçoit les [`sk_session::Event`] d'une opération et les transmet, mis en
/// forme, au thread de la fenêtre via `tx`.
pub struct GuiSink {
    pub tx: Sender<WorkerMsg>,
}

impl GuiSink {
    pub fn new(tx: Sender<WorkerMsg>) -> Self {
        Self { tx }
    }

    /// Pousse une ligne de catalogue brute (rendue dans la langue courante) vers
    /// la fenêtre, hors du mécanisme d'[`Event`] de `sk-session`. Utilisé par
    /// l'écran OBD : les lectures OBD-II (`sk-obd`) ne sont pas des
    /// [`sk_session::Event`] ; le worker construit ses `Msg` et les pousse ici,
    /// comme le GuiSink met en forme les événements de session. Si la fenêtre
    /// s'est fermée (récepteur disparu), l'envoi est ignoré sans bruit.
    pub fn push_msg(&mut self, msg: Msg) {
        let _ = self.tx.send(WorkerMsg::Line(t(msg)));
    }

    /// Signale à la fenêtre que le boîtier s'est ouvert (met l'état de connexion
    /// à « connecté »). Fenêtre fermée (récepteur disparu) : envoi ignoré.
    pub fn link_opened(&mut self) {
        let _ = self.tx.send(WorkerMsg::LinkOpened);
    }

    /// Signale à la fenêtre un échec d'ouverture du boîtier (état « indisponible
    /// »). La ligne d'erreur lisible est poussée à part via [`push_msg`].
    pub fn link_failed(&mut self) {
        let _ = self.tx.send(WorkerMsg::LinkOpenFailed);
    }

    /// Transmet à la fenêtre la liste des adaptateurs J2534 énumérés (noms
    /// lisibles). Fenêtre fermée (récepteur disparu) : envoi ignoré sans bruit.
    pub fn send_devices(&mut self, names: Vec<String>) {
        let _ = self.tx.send(WorkerMsg::Devices(names));
    }
}

impl EventSink for GuiSink {
    fn emit(&mut self, ev: Event<'_>) {
        for line in lines_for(&ev) {
            // Si la fenêtre s'est fermée (récepteur disparu), on ignore :
            // l'opération en cours se termine sans bruit.
            let _ = self.tx.send(WorkerMsg::Line(line));
        }
    }
}

/// Sink d'écriture de la GUI : reçoit les [`WriteEvent`] de l'unique opération
/// d'écriture (`sk_write::backup_and_clear`, effacement des défauts de l'ECM) et
/// pousse chacun, mis en forme depuis le catalogue FR/EN, dans le même canal que
/// [`GuiSink`]. Équivalent de `CliWriteSink` du CLI
/// (`crates/sk-cli/src/sink.rs`), pour que CLI et GUI disent la même chose.
///
/// Comme `CliWriteSink`, il ne rend pas de ligne pour l'annonce interne
/// ([`WriteEvent::WriteAnnounced`]) ni pour l'issue finale
/// ([`WriteEvent::Finished`]) : l'issue est mise en forme par le worker depuis le
/// `ClearStatus` du rapport (parité avec `print_clear_outcome` du CLI). Les DTC
/// lus avant effacement ([`WriteEvent::FaultsBeforeClear`]) ne sont pas affichés
/// par la GUI v1 (son seul jeu de lignes d'écriture est celui des issues).
pub struct GuiWriteSink {
    tx: Sender<WorkerMsg>,
}

impl GuiWriteSink {
    /// Construit le sink sur un clone de l'émetteur du [`GuiSink`] : les deux
    /// écrivent dans le même canal, dans l'ordre (le worker est synchrone).
    pub fn new(tx: Sender<WorkerMsg>) -> Self {
        Self { tx }
    }

    fn push(&self, msg: Msg) {
        // Fenêtre fermée (récepteur disparu) : envoi ignoré sans bruit.
        let _ = self.tx.send(WorkerMsg::Line(t(msg)));
    }
}

impl WriteSink for GuiWriteSink {
    fn emit(&mut self, ev: WriteEvent<'_>) {
        match ev {
            WriteEvent::BackupReady { bundle } => self.push(Msg::ClearBackupReady {
                id: bundle.to_string(),
            }),
            WriteEvent::Emitting => self.push(Msg::ClearEmitting),
            // Annonce interne, DTC d'avant effacement et issue finale : pas de
            // ligne ici (voir la doc du type).
            WriteEvent::FaultsBeforeClear(_)
            | WriteEvent::WriteAnnounced { .. }
            | WriteEvent::Finished(_) => {}
        }
    }
}

/// Étiquette neutre d'un module (hors catalogue : noms et hexadécimal sont les
/// mêmes dans toutes les langues), p. ex. `ECM (P 0x7E0->0x7E8)`. Identique à
/// celle du CLI (`sk-cli::sink::module_tag`).
pub fn module_tag(m: &ModuleInfo) -> String {
    format!(
        "{} ({} 0x{:03X}->0x{:03X})",
        m.name,
        bus_letter(m.bus),
        m.request,
        m.response
    )
}

fn bus_letter(bus: Bus) -> char {
    match bus {
        Bus::P => 'P',
        Bus::I => 'I',
    }
}

/// Octets en hexadécimal espacé, p. ex. `BB 01 02`.
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Les lignes de journal produites par un événement, dans la langue courante.
/// `Probing` ne produit aucune ligne (le résultat vient avec `Probed`), pour ne
/// pas doubler l'affichage — même choix que le CLI.
fn lines_for(ev: &Event<'_>) -> Vec<String> {
    match ev {
        Event::Probing(_) => Vec::new(),
        Event::Probed { module, presence } => {
            let m = module_tag(module);
            vec![match presence {
                Presence::Present => t(Msg::ScanPresent { m }),
                Presence::Absent => t(Msg::ScanAbsent { m }),
                Presence::Error(e) => t(Msg::ScanError { m, e: e.clone() }),
            }]
        }
        Event::Identified(id) => {
            let m = module_tag(&id.module);
            let line = if let Some(e) = &id.error {
                t(Msg::IdentError { m, e: e.clone() })
            } else if let Some(ascii) = &id.vin_ascii {
                t(Msg::IdentVin {
                    m,
                    vin: ascii.clone(),
                })
            } else if let Some(raw) = &id.vin {
                t(Msg::IdentVinRaw { m, raw: hex(raw) })
            } else {
                t(Msg::IdentNoVin { m })
            };
            vec![line]
        }
        Event::Dtcs(report) => {
            let m = module_tag(&report.module);
            match &report.outcome {
                FaultOutcome::Dtcs { dtcs, .. } => {
                    if dtcs.is_empty() {
                        vec![t(Msg::DtcNone { m })]
                    } else {
                        let mut out = vec![t(Msg::DtcListHeader { m, n: dtcs.len() })];
                        for d in dtcs {
                            let v = DtcView::from(d);
                            let state = if v.active {
                                t(Msg::DtcStateActive)
                            } else {
                                t(Msg::DtcStateInactive)
                            };
                            out.push(t(Msg::DtcItem {
                                code: v.code,
                                raw: v.raw,
                                state,
                                flags: v.flags.join(", "),
                            }));
                        }
                        out
                    }
                }
                FaultOutcome::Negative { nrc, nrc_name } => vec![t(Msg::DtcNrc {
                    m,
                    nrc: *nrc,
                    name: (*nrc_name).to_string(),
                })],
                FaultOutcome::Failed { error } => vec![t(Msg::DtcFailed {
                    m,
                    e: error.clone(),
                })],
            }
        }
    }
}
