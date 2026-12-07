// SPDX-License-Identifier: AGPL-3.0-only
//! L'état de l'application et ses transitions, séparés du dessin.
//!
//! L'écran (ui.rs) ne fait que lire [`AppState`] et demander des [`Action`]s ;
//! les transitions ([`AppState::begin`], [`push`](AppState::push),
//! [`finish`](AppState::finish), [`toggle_lang`](AppState::toggle_lang)) sont
//! des fonctions ordinaires, testées sans fenêtre. Aucune dépendance à egui
//! ici.
//!
//! Forme reprise de bimmerkit bk-gui (AGPL-3.0, C:\Users\Max\Bimmerkit,
//! crates/bk-gui/src/state.rs) : un `AppState` sans egui que l'UI lit, et un
//! `enum Action` décrivant ce que l'UI demande.

use crate::i18n::{self, t, Lang};
use crate::messages::Msg;
use crate::worker::Job;

/// Ce que l'interface demande quand l'utilisateur appuie sur un bouton. Toutes
/// les opérations sont en **lecture seule** (aucune écriture, pas de 0x27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Scan,
    Identify,
    Dtc,
    Obd,
    BringUp,
}

impl Action {
    /// Le travail de fond correspondant.
    pub fn job(self) -> Job {
        match self {
            Action::Scan => Job::Scan,
            Action::Identify => Job::Identify,
            Action::Dtc => Job::Dtc,
            Action::Obd => Job::Obd,
            Action::BringUp => Job::BringUp,
        }
    }

    /// L'en-tête affiché en tête de journal au lancement.
    pub fn header(self) -> Msg {
        match self {
            Action::Scan => Msg::ScanHeader,
            Action::Identify => Msg::IdentifyHeader,
            Action::Dtc => Msg::DtcHeader,
            Action::Obd => Msg::ObdHeader,
            Action::BringUp => Msg::BringUpHeader,
        }
    }

    /// L'étiquette de son bouton.
    pub fn button(self) -> Msg {
        match self {
            Action::Scan => Msg::BtnScan,
            Action::Identify => Msg::BtnIdentify,
            Action::Dtc => Msg::BtnDtc,
            Action::Obd => Msg::BtnObd,
            Action::BringUp => Msg::BtnBringUp,
        }
    }
}

/// Toutes les actions proposées, dans l'ordre d'affichage du panneau gauche :
/// les lectures ciblées d'abord (balayage, identification, défauts, OBD), puis
/// la mise en route qui les enchaîne.
pub const ACTIONS: [Action; 5] = [
    Action::Scan,
    Action::Identify,
    Action::Dtc,
    Action::Obd,
    Action::BringUp,
];

/// L'état de la fenêtre, lu par l'UI, modifié par les transitions.
#[derive(Debug)]
pub struct AppState {
    /// Langue de l'interface (miroir de la langue globale d'i18n).
    pub lang: Lang,
    /// Une opération est en cours (boutons désactivés).
    pub running: bool,
    /// Les lignes de journal affichées dans le panneau central.
    pub log: Vec<String>,
}

impl AppState {
    pub fn new(lang: Lang) -> Self {
        Self {
            lang,
            running: false,
            log: Vec::new(),
        }
    }

    /// Bascule la langue et la propage à l'atomique global (lu au rendu, y
    /// compris par le GuiSink sur le thread de travail).
    pub fn toggle_lang(&mut self) {
        self.lang = if self.lang.is_fr() {
            Lang::En
        } else {
            Lang::Fr
        };
        i18n::set(self.lang);
    }

    /// Démarre une opération : vide le journal, y pose l'en-tête, passe en
    /// « en cours ». L'UI lance ensuite le travail de fond.
    pub fn begin(&mut self, action: Action) {
        self.running = true;
        self.log.clear();
        self.log.push(t(action.header()));
    }

    /// Ajoute une ligne reçue du thread de travail.
    pub fn push(&mut self, line: String) {
        self.log.push(line);
    }

    /// Marque l'opération terminée (boutons réactivés).
    pub fn finish(&mut self) {
        self.running = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_flips_language() {
        let mut s = AppState::new(Lang::En);
        assert_eq!(s.lang, Lang::En);
        s.toggle_lang();
        assert_eq!(s.lang, Lang::Fr);
        s.toggle_lang();
        assert_eq!(s.lang, Lang::En);
    }

    #[test]
    fn begin_clears_log_and_marks_running_then_finish() {
        let mut s = AppState::new(Lang::En);
        s.push("vieille ligne".into());
        assert_eq!(s.log.len(), 1);

        s.begin(Action::Scan);
        assert!(s.running);
        assert_eq!(s.log.len(), 1, "seul l'en-tête reste après begin");

        s.push("une ligne".into());
        assert_eq!(s.log.len(), 2);

        s.finish();
        assert!(!s.running);
    }

    #[test]
    fn actions_map_to_jobs() {
        assert_eq!(Action::Scan.job(), Job::Scan);
        assert_eq!(Action::Identify.job(), Job::Identify);
        assert_eq!(Action::Dtc.job(), Job::Dtc);
        assert_eq!(Action::Obd.job(), Job::Obd);
        assert_eq!(Action::BringUp.job(), Job::BringUp);
        // Chaque action a un en-tête et un bouton (pas de panique de rendu).
        for a in ACTIONS {
            let _ = a.header();
            let _ = a.button();
        }
    }
}
