// SPDX-License-Identifier: AGPL-3.0-only
//! Le `EventSink` du binaire : c'est **ici**, dans le binaire, que l'on
//! imprime. Les crates de bibliothèque (`sk-session`…) n'affichent rien ;
//! elles émettent des [`Event`] que ce sink met en forme depuis le catalogue
//! FR/EN (`messages.rs`), dans la langue courante (`i18n`).
//!
//! Forme reprise des commandes de `bk-cli` (bimmerkit, AGPL-3.0, dépôt modèle
//! `C:\Users\Max\Bimmerkit`, `crates/bk-cli/src/*_cmd.rs`) : la logique vit
//! dans la lib, le binaire n'est qu'affichage et i18n.

use crate::i18n::t;
use crate::messages::Msg;
use sk_session::inventory::ModuleInfo;
use sk_session::{DtcView, Event, EventSink, FaultOutcome, Presence};
use sk_transport::Bus;
use sk_write::{WriteEvent, WriteSink};

/// Étiquette neutre (hors catalogue : noms et hexadécimal sont les mêmes dans
/// toutes les langues), p. ex. `ECM (P 0x7E0->0x7E8)`.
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

/// Sink texte : imprime une ligne par événement, dans la langue courante.
/// Utilisé en mode texte ; en mode `--json`, les opérations tournent avec le
/// sink muet `()` de `sk-session` et le binaire sérialise le résultat final.
pub struct CliSink;

impl EventSink for CliSink {
    fn emit(&mut self, ev: Event<'_>) {
        match ev {
            // La progression vit sur Probed (résultat par module) ; Probing
            // n'imprime rien pour ne pas doubler les lignes.
            Event::Probing(_) => {}
            Event::Probed { module, presence } => {
                let m = module_tag(module);
                let line = match presence {
                    Presence::Present => t(Msg::ScanPresent { m }),
                    Presence::Absent => t(Msg::ScanAbsent { m }),
                    Presence::Error(e) => t(Msg::ScanError { m, e: e.clone() }),
                };
                println!("{line}");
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
                println!("{line}");
            }
            Event::Dtcs(report) => {
                let m = module_tag(&report.module);
                match &report.outcome {
                    FaultOutcome::Dtcs { dtcs, .. } => {
                        if dtcs.is_empty() {
                            println!("{}", t(Msg::DtcNone { m }));
                        } else {
                            println!("{}", t(Msg::DtcListHeader { m, n: dtcs.len() }));
                            for d in dtcs {
                                let v = DtcView::from(d);
                                let state = if v.active {
                                    t(Msg::DtcStateActive)
                                } else {
                                    t(Msg::DtcStateInactive)
                                };
                                println!(
                                    "{}",
                                    t(Msg::DtcItem {
                                        code: v.code,
                                        raw: v.raw,
                                        state,
                                        flags: v.flags.join(", "),
                                    })
                                );
                            }
                        }
                    }
                    FaultOutcome::Negative { nrc, nrc_name } => {
                        println!(
                            "{}",
                            t(Msg::DtcNrc {
                                m,
                                nrc: *nrc,
                                name: (*nrc_name).to_string(),
                            })
                        );
                    }
                    FaultOutcome::Failed { error } => {
                        println!(
                            "{}",
                            t(Msg::DtcFailed {
                                m,
                                e: error.clone(),
                            })
                        );
                    }
                }
            }
        }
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

/// Imprime les défauts d'un module (ceux qui seraient / vont être effacés).
/// `would` choisit l'en-tête « seraient effacés » (simulation) ou « à effacer »
/// (confirmé). Réutilisé par la simulation (`clear-dtc` sans `--confirm`) et par
/// le sink d'écriture.
pub fn print_faults(tag: &str, outcome: &FaultOutcome, would: bool) {
    match outcome {
        FaultOutcome::Dtcs { dtcs, .. } => {
            if dtcs.is_empty() {
                println!("{}", t(Msg::ClearFaultsNone { m: tag.to_string() }));
            } else {
                let header = if would {
                    Msg::ClearWouldEraseHeader {
                        m: tag.to_string(),
                        n: dtcs.len(),
                    }
                } else {
                    Msg::ClearErasedFaultsHeader {
                        m: tag.to_string(),
                        n: dtcs.len(),
                    }
                };
                println!("{}", t(header));
                for d in dtcs {
                    let v = DtcView::from(d);
                    println!(
                        "{}",
                        t(Msg::ClearFaultItem {
                            code: v.code,
                            raw: v.raw,
                        })
                    );
                }
            }
        }
        FaultOutcome::Negative { nrc, nrc_name } => {
            println!(
                "{}",
                t(Msg::ClearFaultsUnsupported {
                    m: tag.to_string(),
                    nrc: *nrc,
                    name: (*nrc_name).to_string(),
                })
            );
        }
        FaultOutcome::Failed { error } => {
            println!(
                "{}",
                t(Msg::ClearFaultsFailed {
                    m: tag.to_string(),
                    e: error.clone(),
                })
            );
        }
    }
}

/// Sink d'écriture : imprime la progression d'un effacement `clear-dtc` (mode
/// texte confirmé). L'issue finale est imprimée par le binaire depuis le
/// rapport (voir `print_clear_outcome`), pour décider aussi du message.
pub struct CliWriteSink {
    /// Étiquette neutre du module (`ECM (P 0x7E0->0x7E8)`).
    pub tag: String,
}

impl WriteSink for CliWriteSink {
    fn emit(&mut self, ev: WriteEvent<'_>) {
        match ev {
            WriteEvent::BackupReady { bundle } => {
                println!(
                    "{}",
                    t(Msg::ClearBackupReady {
                        id: bundle.to_string()
                    })
                );
            }
            WriteEvent::FaultsBeforeClear(outcome) => print_faults(&self.tag, outcome, false),
            // L'annonce interne de l'écriture n'a pas de ligne utilisateur.
            WriteEvent::WriteAnnounced { .. } => {}
            WriteEvent::Emitting => println!("{}", t(Msg::ClearEmitting)),
            // Issue finale imprimée par le binaire depuis le ClearReport.
            WriteEvent::Finished(_) => {}
        }
    }
}
