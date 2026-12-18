// SPDX-License-Identifier: MPL-2.0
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
use crate::state::{Action, AppState, Backend, ACTIONS};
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
        worker::spawn(
            action.job(),
            self.state.backend,
            self.state.selected_device.clone(),
            tx,
        );
        self.rx = Some(rx);
        ctx.request_repaint();
    }

    /// Lance une **énumération des adaptateurs** J2534 sur le thread de fond
    /// (lecture du registre), et retient son canal. N'écrit pas dans un
    /// calculateur ni dans le journal : au retour, [`AppState::set_devices`]
    /// remplit seulement la liste du sélecteur. Sans effet si une opération
    /// tourne déjà (garde `!running` de [`AppState::begin_enumerate`]).
    fn refresh_devices(&mut self, ctx: &egui::Context) {
        if !self.state.begin_enumerate() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        worker::spawn_enumerate(tx);
        self.rx = Some(rx);
        ctx.request_repaint();
    }

    /// Lance l'**écriture** confirmée : effacement des défauts de l'ECM
    /// ([`Job::ClearDtc`]). Même mécanique que [`launch`](Self::launch) (thread
    /// de fond + canal), mais passe par [`AppState::begin_clear`] : ce chemin
    /// n'est atteint qu'après le clic « Confirmer l'effacement » de la modale,
    /// jamais au seul clic sur le bouton « Effacer les défauts ».
    fn launch_clear(&mut self, ctx: &egui::Context) {
        // On ne spawne l'écriture que si `begin_clear` a réellement démarré :
        // si un job tourne déjà, la garde `!running` refuse, et aucun second
        // `Job::ClearDtc` ne part (ni n'écrase `self.rx`).
        if !self.state.begin_clear() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        worker::spawn(
            Job::ClearDtc,
            self.state.backend,
            self.state.selected_device.clone(),
            tx,
        );
        self.rx = Some(rx);
        ctx.request_repaint();
    }

    /// Draine le canal du travail (non bloquant) puis lâche le récepteur quand
    /// l'opération est finie. Toute la machine à états du canal (push des lignes,
    /// signaux de connexion, `Done`, canal clos) vit hors egui dans
    /// [`AppState::drain`], testée sans fenêtre ; ici on ne gère que
    /// l'appartenance du `Receiver`.
    fn drain(&mut self) {
        // On sort le récepteur pour pouvoir emprunter `self.state` en mutable
        // pendant qu'on le lit ; on le remet si l'opération n'est pas finie.
        let Some(rx) = self.rx.take() else { return };
        if !self.state.drain(&rx) {
            self.rx = Some(rx);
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
        // Sélecteur d'adaptateur J2534 (backend réel seulement). On collecte le
        // choix et la demande de rafraîchissement ici pour n'appliquer les
        // mutations d'état qu'après les panneaux (pas d'emprunt mutable de
        // `self.state` pendant qu'on le lit dans les closures egui).
        let mut refresh_devices = false;
        // `Some(None)` = « premier détecté » ; `Some(Some(nom))` = adaptateur
        // précis ; `None` = pas de changement ce rendu.
        let mut select_device: Option<Option<String>> = None;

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

                // Sélecteur d'adaptateur : seulement pour le vrai boîtier J2534
                // (le simulateur n'a pas d'adaptateur à choisir). Le menu liste
                // « premier détecté » puis les adaptateurs énumérés ; le bouton
                // « Rafraîchir » relance l'énumération du registre.
                if self.state.backend == Backend::J2534 {
                    ui.label(t(Msg::AdapterLabel));
                    let selected_text = self
                        .state
                        .selected_device
                        .clone()
                        .unwrap_or_else(|| t(Msg::AdapterAuto));
                    // Figé pendant un job, comme les boutons d'action.
                    ui.add_enabled_ui(!busy, |ui| {
                        egui::ComboBox::from_id_salt("sk_adapter")
                            .selected_text(selected_text)
                            .show_ui(ui, |ui| {
                                // Option « premier détecté » = sélection None.
                                if ui
                                    .selectable_label(
                                        self.state.selected_device.is_none(),
                                        t(Msg::AdapterAuto),
                                    )
                                    .clicked()
                                {
                                    select_device = Some(None);
                                }
                                if self.state.available_devices.is_empty() {
                                    // Rien d'énuméré : on le dit (non cliquable).
                                    ui.label(t(Msg::AdapterNone));
                                }
                                for dev in &self.state.available_devices {
                                    let is_sel =
                                        self.state.selected_device.as_deref() == Some(dev.as_str());
                                    if ui.selectable_label(is_sel, dev.as_str()).clicked() {
                                        select_device = Some(Some(dev.clone()));
                                    }
                                }
                            });
                    });
                    let refresh_btn = egui::Button::new(t(Msg::AdapterRefresh));
                    if ui.add_enabled(!busy, refresh_btn).clicked() {
                        refresh_devices = true;
                    }
                    ui.separator();
                }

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

        // Choix d'adaptateur : applique la sélection (n'ouvre rien ; le worker la
        // lira à la prochaine ouverture du boîtier).
        if let Some(sel) = select_device {
            self.state.select_device(sel);
        }
        // Rafraîchissement : lance l'énumération en tâche de fond.
        if refresh_devices {
            self.refresh_devices(&ctx);
        }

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
