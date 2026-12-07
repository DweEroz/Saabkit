// SPDX-License-Identifier: AGPL-3.0-only
//! Dessin avec egui : une barre du haut (titre, sous-titre, libellé du backend
//! actif « Simulateur »/« Boîtier J2534 » en lecture seule, bascule de langue),
//! un panneau gauche avec les boutons des opérations de lecture seule
//! (désactivés pendant un travail), et un panneau central qui déroule les
//! lignes de journal reçues du thread de travail. Le backend est choisi au
//! lancement (comme le CLI) : la barre l'affiche sans permettre de le changer.
//!
//! Seul fichier de la crate qui dépend d'egui. Il ne fait que lire
//! [`AppState`] et lancer un [`Job`] ; toute la logique testable vit dans
//! state.rs, worker.rs et link.rs.
//!
//! Forme reprise de bimmerkit bk-gui (AGPL-3.0, C:\Users\Max\Bimmerkit,
//! crates/bk-gui/src/ui.rs), adaptée à egui/eframe 0.36 : le trait
//! `eframe::App` y expose `fn ui(&mut self, ui, frame)` (et non `update(ctx)`
//! des versions antérieures) ; les panneaux sont `egui::Panel::top/left(id)` et
//! `egui::CentralPanel`, dont `show` prend un `&mut Ui`.
//!
//! N'est jamais exécuté dans cet environnement sans affichage : seule la
//! logique hors-egui est testée (state.rs, worker.rs, link.rs).

use crate::i18n::t;
use crate::link::WorkerMsg;
use crate::messages::Msg;
use crate::state::{Action, AppState, ACTIONS};
use crate::worker::{self, Job};
use eframe::egui;
use std::sync::mpsc::Receiver;

pub struct GuiApp {
    state: AppState,
    /// Le canal du travail en cours, `None` quand rien ne tourne.
    rx: Option<Receiver<WorkerMsg>>,
}

impl GuiApp {
    pub fn new(state: AppState) -> Self {
        Self { state, rx: None }
    }

    /// Lance une opération : vide le journal, passe en « en cours », démarre le
    /// thread de travail et retient son canal.
    fn launch(&mut self, action: Action, ctx: &egui::Context) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.state.begin(action);
        worker::spawn(action.job(), self.state.backend, tx);
        self.rx = Some(rx);
        ctx.request_repaint();
    }

    /// Lance l'**écriture** confirmée : effacement des défauts de l'ECM
    /// ([`Job::ClearDtc`]). Même mécanique que [`launch`](Self::launch) (thread
    /// de fond + canal), mais passe par [`AppState::begin_clear`] : ce chemin
    /// n'est atteint qu'après le clic « Confirmer l'effacement » de la modale,
    /// jamais au seul clic sur le bouton « Effacer les défauts ».
    fn launch_clear(&mut self, ctx: &egui::Context) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.state.begin_clear();
        worker::spawn(Job::ClearDtc, self.state.backend, tx);
        self.rx = Some(rx);
        ctx.request_repaint();
    }

    /// Draine le canal du travail (non bloquant) : chaque ligne va au journal,
    /// `Done` termine l'opération et referme le canal.
    fn drain(&mut self) {
        let Some(rx) = &self.rx else { return };
        loop {
            match rx.try_recv() {
                Ok(WorkerMsg::Line(line)) => self.state.push(line),
                // Signaux de connexion du boîtier : ils ne vont pas au journal,
                // ils mettent à jour l'état affiché par la barre du haut.
                Ok(WorkerMsg::LinkOpened) => self.state.link_opened(),
                Ok(WorkerMsg::LinkOpenFailed) => self.state.link_failed(),
                Ok(WorkerMsg::Done) => self.state.finish(),
                // Canal vide pour l'instant : on sortira et on re-sondera à la
                // prochaine frame.
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                // Thread disparu sans avoir émis `Done` (panique improbable
                // d'un futur backend non-mock) : on termine proprement plutôt
                // que de rester figé sur « En cours… » et de repeindre en vain.
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.state.finish();
                    break;
                }
            }
        }
        if !self.state.running {
            self.rx = None;
        }
    }
}

impl eframe::App for GuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain();
        let ctx = ui.ctx().clone();
        let busy = self.state.running;
        let mut toggle = false;
        let mut launch: Option<Action> = None;
        // Clic sur « Effacer les défauts » : n'écrit rien, demande seulement la
        // confirmation (la modale s'affiche plus bas dans ce même rendu).
        let mut ask_clear = false;

        egui::Panel::top("sk_top").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(t(Msg::Title));
                ui.separator();
                ui.label(t(Msg::Subtitle));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(t(Msg::LangToggle)).clicked() {
                        toggle = true;
                    }
                    ui.separator();
                    // Libellé du backend actif, en lecture seule : le choix se
                    // fait au lancement (comme le CLI), pas de bascule ici. Pour
                    // le J2534, le libellé reflète l'état de connexion réel (non
                    // connecté tant qu'aucune ouverture n'a réussi) plutôt que
                    // d'affirmer un appareil branché dès le lancement.
                    ui.label(t(self.state.backend_label()));
                });
            });
        });

        egui::Panel::left("sk_side")
            .resizable(false)
            .default_size(220.0)
            .show(ui, |ui| {
                ui.add_space(8.0);
                for action in ACTIONS {
                    let button =
                        egui::Button::new(t(action.button())).min_size(egui::vec2(180.0, 36.0));
                    if ui.add_enabled(!busy, button).clicked() {
                        launch = Some(action);
                    }
                }
                ui.add_space(12.0);
                if busy {
                    ui.label(t(Msg::Running));
                } else if !self.state.log.is_empty() {
                    ui.label(t(Msg::Done));
                }

                // Section « Écriture », visuellement détachée des lectures, en
                // bas de la colonne : la seule opération qui écrit dans un
                // calculateur. Le clic n'écrit rien (il ouvre la confirmation).
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.add_space(8.0);
                    let clear_btn =
                        egui::Button::new(t(Msg::BtnClear)).min_size(egui::vec2(180.0, 36.0));
                    if ui.add_enabled(!busy, clear_btn).clicked() {
                        ask_clear = true;
                    }
                    ui.label(t(Msg::WriteSection));
                    ui.separator();
                });
            });

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in &self.state.log {
                        ui.monospace(line.as_str());
                    }
                });
        });

        // Le clic sur « Effacer les défauts » lève seulement la demande de
        // confirmation ; aucune écriture ici.
        if ask_clear {
            self.state.request_clear_confirm();
        }

        // Boîte de dialogue modale de confirmation d'écriture : l'écriture ne
        // part qu'au clic sur « Confirmer l'effacement ». « Annuler » referme
        // sans rien écrire. Tant qu'elle est ouverte, le fond est bloqué (c'est
        // le rôle d'`egui::Modal`), donc aucun autre bouton n'est actionnable.
        if self.state.confirm_clear {
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Modal::new(egui::Id::new("sk_clear_confirm")).show(&ctx, |ui| {
                ui.set_width(380.0);
                ui.heading(t(Msg::BtnClear));
                ui.add_space(8.0);
                ui.label(t(Msg::ClearConfirmPrompt));
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.button(t(Msg::ConfirmClear)).clicked() {
                        confirmed = true;
                    }
                    if ui.button(t(Msg::CancelClear)).clicked() {
                        cancelled = true;
                    }
                });
            });
            if confirmed {
                self.launch_clear(&ctx);
            } else if cancelled {
                self.state.cancel_clear();
            }
        }

        if toggle {
            self.state.toggle_lang();
        }
        if let Some(action) = launch {
            self.launch(action, &ctx);
        }
        if self.state.running {
            // Sonde le canal du worker à cadence modérée plutôt qu'en boucle
            // serrée au framerate max (inutile de brûler un cœur pour drainer
            // un mpsc).
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
    }
}
