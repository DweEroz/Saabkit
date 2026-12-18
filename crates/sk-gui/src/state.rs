// SPDX-License-Identifier: MPL-2.0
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
use crate::link::WorkerMsg;
use crate::messages::Msg;
use crate::worker::Job;
use std::sync::mpsc::{Receiver, TryRecvError};

/// Backend de transport choisi **au lancement** (jamais changé en cours
/// d'exécution, comme le CLI). Le défaut est le simulateur ; `J2534` ouvre un
/// vrai boîtier de diagnostic (voir worker.rs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Backend {
    /// Câble et voiture simulés (`MockLink::saab_93`). Défaut.
    #[default]
    Mock,
    /// Vrai boîtier PassThru J2534 (`DllPassThru` + `J2534Link`, Windows).
    J2534,
}

impl Backend {
    /// Le libellé lecture seule affiché dans la barre du haut. Pour le J2534,
    /// c'est le libellé « nu » (sans état de connexion) ; la barre affiche en
    /// réalité [`AppState::backend_label`], qui tient compte de la connexion.
    pub fn label(self) -> Msg {
        match self {
            Backend::Mock => Msg::BackendMock,
            Backend::J2534 => Msg::BackendJ2534,
        }
    }
}

/// État de connexion du boîtier, reflété dans la barre du haut. Le simulateur
/// n'a pas de notion de connexion (c'est le backend de test) : son libellé est
/// fixe. Le J2534, lui, ne doit jamais prétendre être connecté tant qu'aucune
/// ouverture n'a réussi — le worker met cet état à jour (ouverture réussie ou
/// échec), comme le CLI qui n'annonce « boîtier J2534 » qu'après un open_link
/// réussi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinkState {
    /// Aucune ouverture n'a encore réussi (état initial, avant tout job).
    #[default]
    NotConnected,
    /// Une ouverture du boîtier a réussi.
    Connected,
    /// La dernière tentative d'ouverture a échoué (aucun appareil, DLL KO…).
    Unavailable,
}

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
    /// Backend de transport actif, fixé au lancement (lecture seule côté UI).
    pub backend: Backend,
    /// État de connexion du boîtier, mis à jour par le worker via le canal
    /// ([`crate::link::WorkerMsg`]). Reste [`LinkState::NotConnected`] pour le
    /// simulateur (sans objet), de sorte que le libellé ne puisse jamais
    /// affirmer une connexion inexistante.
    pub link_state: LinkState,
    /// Une opération est en cours (boutons désactivés).
    pub running: bool,
    /// Les lignes de journal affichées dans le panneau central.
    pub log: Vec<String>,
    /// Une confirmation d'effacement est en attente : la boîte de dialogue
    /// modale est affichée et **rien n'a encore été écrit**. L'écriture ne part
    /// qu'au clic sur « Confirmer l'effacement » (voir ui.rs) ; le simple clic
    /// sur le bouton « Effacer les défauts » ne fait que lever ce drapeau.
    pub confirm_clear: bool,
    /// Noms lisibles des adaptateurs J2534 détectés (registre), remplis par une
    /// énumération en tâche de fond (`worker::spawn_enumerate` → `set_devices`).
    /// Vide tant qu'aucune énumération n'a eu lieu, ou si le registre est vide,
    /// ou hors Windows. N'a de sens que pour le backend [`Backend::J2534`].
    pub available_devices: Vec<String>,
    /// Adaptateur J2534 choisi par l'utilisateur, ou `None` pour « le premier
    /// détecté » (`from_registry(None)`). Lu par le worker à l'ouverture du
    /// boîtier (voir worker.rs). Sans objet pour le simulateur.
    pub selected_device: Option<String>,
}

impl AppState {
    pub fn new(lang: Lang, backend: Backend) -> Self {
        Self {
            lang,
            backend,
            link_state: LinkState::NotConnected,
            running: false,
            log: Vec::new(),
            confirm_clear: false,
            available_devices: Vec::new(),
            selected_device: None,
        }
    }

    /// Le libellé du backend affiché dans la barre du haut, **reflétant l'état
    /// de connexion réel**. Le simulateur a un libellé fixe (pas de connexion) ;
    /// le J2534 affiche « non connecté » tant qu'aucune ouverture n'a réussi,
    /// puis « connecté » / « indisponible » selon le dernier résultat rapporté
    /// par le worker. Ne jamais déduire une connexion du seul choix `--j2534`.
    pub fn backend_label(&self) -> Msg {
        match self.backend {
            // Le simulateur garde son libellé nu (voir Backend::label).
            Backend::Mock => self.backend.label(),
            Backend::J2534 => match self.link_state {
                LinkState::NotConnected => Msg::BackendJ2534NotConnected,
                LinkState::Connected => Msg::BackendJ2534Connected,
                LinkState::Unavailable => Msg::BackendJ2534Unavailable,
            },
        }
    }

    /// Le worker signale une ouverture de boîtier réussie : on peut afficher
    /// « connecté ».
    pub fn link_opened(&mut self) {
        self.link_state = LinkState::Connected;
    }

    /// Le worker signale un échec d'ouverture : on affiche « indisponible », et
    /// surtout on n'affirme pas une connexion qui n'existe pas.
    pub fn link_failed(&mut self) {
        self.link_state = LinkState::Unavailable;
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

    /// Clic sur « Effacer les défauts » : **n'écrit rien**, demande seulement la
    /// confirmation (la modale s'affiche au prochain rendu). Sans effet si une
    /// opération tourne déjà (le bouton est alors désactivé de toute façon).
    pub fn request_clear_confirm(&mut self) {
        if !self.running {
            self.confirm_clear = true;
        }
    }

    /// Clic sur « Annuler » dans la modale : referme la confirmation, **rien
    /// n'est écrit**.
    pub fn cancel_clear(&mut self) {
        self.confirm_clear = false;
    }

    /// Démarre l'effacement confirmé : referme la modale, vide le journal, y
    /// pose l'avertissement d'écriture et passe en « en cours ». L'UI lance
    /// ensuite le travail de fond [`crate::worker::Job::ClearDtc`] (qui est le
    /// seul à appeler `sk_write::backup_and_clear`).
    ///
    /// Défense en profondeur : sans effet si une opération tourne déjà (même
    /// garde `!running` que [`request_clear_confirm`]). En flux normal, la modale
    /// egui bloque déjà le fond ; cette garde est une seconde ligne, pour qu'aucun
    /// second job (lecture ou effacement) ne puisse démarrer pendant qu'un job
    /// tourne, indépendamment de la modale.
    ///
    /// Renvoie `true` si l'écriture a réellement démarré, `false` si elle a été
    /// refusée (un job tournait déjà). L'appelant ([`crate::ui`]) ne doit lancer
    /// le travail de fond [`crate::worker::Job::ClearDtc`] que lorsque `true` est
    /// renvoyé : c'est ce qui rend la garde effective sur l'émission, pas seulement
    /// sur l'état.
    #[must_use]
    pub fn begin_clear(&mut self) -> bool {
        if self.running {
            return false;
        }
        self.confirm_clear = false;
        self.running = true;
        self.log.clear();
        self.log.push(t(Msg::ClearConfirmPrompt));
        true
    }

    /// Démarre une **énumération des adaptateurs** J2534 en tâche de fond : passe
    /// en « en cours » (boutons désactivés le temps de la lecture du registre),
    /// **sans toucher au journal** (ce n'est pas un diagnostic, juste un
    /// rafraîchissement de liste). L'UI lance ensuite `worker::spawn_enumerate`,
    /// qui répondra par un [`WorkerMsg::Devices`] puis un [`WorkerMsg::Done`].
    ///
    /// Renvoie `true` si l'énumération a démarré, `false` si une opération
    /// tournait déjà (même garde `!running` que [`begin_clear`](Self::begin_clear)).
    /// Marquer « en cours » est nécessaire pour que [`drain`](Self::drain) retienne
    /// le récepteur jusqu'au `Done` plutôt que de le lâcher avant l'arrivée des
    /// messages.
    #[must_use]
    pub fn begin_enumerate(&mut self) -> bool {
        if self.running {
            return false;
        }
        self.running = true;
        true
    }

    /// Range la liste des adaptateurs détectés (issue d'une énumération). Si la
    /// sélection courante n'y figure plus (adaptateur débranché entre deux
    /// rafraîchissements), on l'oublie pour retomber sur « le premier détecté »
    /// plutôt que de pointer un appareil disparu.
    pub fn set_devices(&mut self, names: Vec<String>) {
        if self
            .selected_device
            .as_ref()
            .is_some_and(|sel| !names.contains(sel))
        {
            self.selected_device = None;
        }
        self.available_devices = names;
    }

    /// Change l'adaptateur J2534 choisi (`None` = « le premier détecté »).
    /// N'ouvre rien : le choix est lu par le worker à la prochaine ouverture du
    /// boîtier.
    pub fn select_device(&mut self, name: Option<String>) {
        self.selected_device = name;
    }

    /// Applique un message du thread de travail à l'état. Logique hors egui,
    /// extraite de l'ancien `GuiApp::drain` (ui.rs) : chaque ligne va au journal,
    /// les signaux de connexion du boîtier mettent à jour [`Self::link_state`]
    /// (ils ne vont PAS au journal), et [`WorkerMsg::Done`] termine l'opération.
    fn apply(&mut self, msg: WorkerMsg) {
        match msg {
            WorkerMsg::Line(line) => self.push(line),
            WorkerMsg::LinkOpened => self.link_opened(),
            WorkerMsg::LinkOpenFailed => self.link_failed(),
            // Résultat d'énumération : range la liste des adaptateurs (ne va
            // PAS au journal).
            WorkerMsg::Devices(names) => self.set_devices(names),
            WorkerMsg::Done => self.finish(),
        }
    }

    /// Draine (sans bloquer) tous les messages disponibles du canal du worker et
    /// les applique à l'état. Machine à états du canal extraite de l'ancien
    /// `GuiApp::drain` (ui.rs), ici hors egui et donc testable :
    ///
    /// - chaque message disponible est appliqué via [`Self::apply`] ;
    /// - canal vide ([`TryRecvError::Empty`]) : on s'arrête, on re-sondera au
    ///   prochain rendu ;
    /// - canal clos sans `Done` ([`TryRecvError::Disconnected`], thread disparu) :
    ///   on termine quand même l'opération ([`Self::finish`]) plutôt que de
    ///   rester figé sur « en cours ».
    ///
    /// Rend `true` si l'UI peut lâcher le récepteur (plus aucune opération en
    /// cours : canal épuisé par un `Done` ou clos), `false` s'il faut le garder
    /// et re-sonder au prochain rendu. Comportement identique à l'ancien
    /// `GuiApp::drain` ; seule l'appartenance du `Receiver` reste côté UI.
    pub fn drain(&mut self, rx: &Receiver<WorkerMsg>) -> bool {
        loop {
            match rx.try_recv() {
                Ok(msg) => self.apply(msg),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.finish();
                    break;
                }
            }
        }
        !self.running
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn toggle_flips_language() {
        let mut s = AppState::new(Lang::En, Backend::Mock);
        assert_eq!(s.lang, Lang::En);
        s.toggle_lang();
        assert_eq!(s.lang, Lang::Fr);
        s.toggle_lang();
        assert_eq!(s.lang, Lang::En);
    }

    #[test]
    fn begin_clears_log_and_marks_running_then_finish() {
        let mut s = AppState::new(Lang::En, Backend::Mock);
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
    fn clear_confirm_is_a_gate_not_a_write() {
        // Le clic sur « Effacer les défauts » lève seulement le drapeau de
        // confirmation : aucune opération ne démarre (running reste faux, le
        // journal n'est pas touché). L'écriture a son propre chemin (begin_clear
        // → Job::ClearDtc), jamais déclenché ici.
        let mut s = AppState::new(Lang::En, Backend::Mock);
        s.push("ligne".into());
        s.request_clear_confirm();
        assert!(s.confirm_clear, "le clic doit demander la confirmation");
        assert!(!s.running, "le clic ne lance aucun job");
        assert_eq!(s.log.len(), 1, "le clic n'écrit ni ne vide le journal");

        // « Annuler » referme la confirmation sans rien lancer.
        s.cancel_clear();
        assert!(!s.confirm_clear);
        assert!(!s.running);
    }

    #[test]
    fn begin_clear_closes_the_modal_and_marks_running() {
        // « Confirmer l'effacement » : la modale se referme, l'opération passe
        // en cours et le journal démarre sur l'avertissement d'écriture.
        let mut s = AppState::new(Lang::En, Backend::Mock);
        s.request_clear_confirm();
        assert!(
            s.begin_clear(),
            "hors opération, begin_clear démarre (true)"
        );
        assert!(!s.confirm_clear, "begin_clear referme la modale");
        assert!(s.running);
        assert_eq!(
            s.log.len(),
            1,
            "l'avertissement d'écriture ouvre le journal"
        );
        s.finish();
        assert!(!s.running);
    }

    #[test]
    fn clear_confirm_is_ignored_while_running() {
        // Pendant un job (bouton désactivé), une demande de confirmation est
        // sans effet : on n'empile pas une écriture sur une opération en cours.
        let mut s = AppState::new(Lang::En, Backend::Mock);
        s.begin(Action::Scan);
        assert!(s.running);
        s.request_clear_confirm();
        assert!(!s.confirm_clear);
    }

    #[test]
    fn backend_defaults_to_mock_and_has_a_label() {
        // Le défaut reste le simulateur (comportement inchangé au lancement).
        assert_eq!(Backend::default(), Backend::Mock);
        // Le backend mémorisé par l'état est celui passé au lancement.
        let s = AppState::new(Lang::En, Backend::J2534);
        assert_eq!(s.backend, Backend::J2534);
        // Chaque backend a un libellé (pas de panique de rendu) ; les deux
        // libellés diffèrent.
        assert_ne!(Backend::Mock.label(), Backend::J2534.label());
    }

    #[test]
    fn link_state_label_cannot_fake_a_connection() {
        // J2534 au lancement : non connecté. Le libellé ne doit pas affirmer
        // qu'un appareil est branché avant qu'une ouverture n'ait réussi.
        let mut s = AppState::new(Lang::En, Backend::J2534);
        assert_eq!(s.link_state, LinkState::NotConnected);
        assert_eq!(s.backend_label(), Msg::BackendJ2534NotConnected);

        // Après une ouverture réussie (signal du worker) : connecté.
        s.link_opened();
        assert_eq!(s.link_state, LinkState::Connected);
        assert_eq!(s.backend_label(), Msg::BackendJ2534Connected);

        // Après un échec d'ouverture : indisponible, jamais « connecté ».
        s.link_failed();
        assert_eq!(s.link_state, LinkState::Unavailable);
        assert_eq!(s.backend_label(), Msg::BackendJ2534Unavailable);

        // Le simulateur n'a pas de notion de connexion : libellé fixe, inchangé
        // par les transitions (qui n'ont de sens que pour le J2534).
        let mut mock = AppState::new(Lang::En, Backend::Mock);
        assert_eq!(mock.backend_label(), Msg::BackendMock);
        mock.link_failed();
        assert_eq!(
            mock.backend_label(),
            Msg::BackendMock,
            "le simulateur garde son libellé quel que soit l'état de lien"
        );
    }

    #[test]
    fn begin_clear_is_ignored_while_a_job_runs() {
        // Défense en profondeur : si une opération tourne déjà, begin_clear ne
        // lance aucun second job — il ne vide pas le journal ni ne ré-arme « en
        // cours ». En flux normal la modale bloque déjà le fond ; cette garde est
        // une seconde ligne, pour qu'une éventuelle régression de la modale ne
        // puisse pas superposer une écriture (ou toute relance) à un job en cours.
        let mut s = AppState::new(Lang::En, Backend::Mock);
        s.begin(Action::Scan);
        s.push("ligne d'un scan en cours".into());
        let log_before = s.log.clone();

        assert!(
            !s.begin_clear(),
            "begin_clear refuse (false) tant qu'un job tourne, pour que \
             launch_clear ne spawne aucune écriture"
        );
        assert!(s.running, "l'opération en cours n'est pas perturbée");
        assert_eq!(
            s.log, log_before,
            "begin_clear ne vide pas le journal d'un job déjà en cours"
        );

        // Et le chemin normal reste intact : hors opération, begin_clear démarre
        // et renvoie `true` (l'UI peut alors lancer l'écriture).
        s.finish();
        assert!(
            s.begin_clear(),
            "hors opération, begin_clear démarre bien l'écriture et renvoie true"
        );
        assert!(s.running, "begin_clear a bien armé l'opération");
    }

    #[test]
    fn drain_applies_lines_then_done_and_releases_receiver() {
        // La logique extraite de ui.rs : les lignes vont au journal, Done termine
        // l'opération, et drain rend `true` (canal épuisé, op finie → l'UI peut
        // lâcher le récepteur).
        let mut s = AppState::new(Lang::En, Backend::Mock);
        s.begin(Action::Scan); // running = true, journal = en-tête seul
        let (tx, rx) = mpsc::channel();
        tx.send(WorkerMsg::Line("une ligne".into())).unwrap();
        tx.send(WorkerMsg::Line("deux".into())).unwrap();
        tx.send(WorkerMsg::Done).unwrap();

        let release = s.drain(&rx);
        assert!(!s.running, "Done termine l'opération");
        assert!(
            release,
            "canal épuisé et op finie : l'UI peut lâcher le récepteur"
        );
        assert!(s.log.iter().any(|l| l == "une ligne"));
        assert!(s.log.iter().any(|l| l == "deux"));
    }

    #[test]
    fn drain_without_done_keeps_running_and_receiver() {
        // Sans Done, l'opération continue : drain rend `false` (l'UI garde le
        // récepteur et re-sondera au prochain rendu). `tx` reste vivant, donc le
        // canal rend Empty (et non Disconnected).
        let mut s = AppState::new(Lang::En, Backend::Mock);
        s.begin(Action::Scan);
        let (tx, rx) = mpsc::channel();
        tx.send(WorkerMsg::Line("partiel".into())).unwrap();

        let release = s.drain(&rx);
        assert!(s.running, "sans Done l'opération n'est pas terminée");
        assert!(
            !release,
            "canal non clos et op en cours : garder le récepteur"
        );
        assert!(s.log.iter().any(|l| l == "partiel"));
        drop(tx); // `tx` devait rester en vie jusqu'ici (sinon Disconnected)
    }

    #[test]
    fn drain_on_disconnected_channel_finishes_without_done() {
        // Thread disparu sans avoir émis Done (panique improbable d'un futur
        // backend non-mock) : drain termine quand même proprement plutôt que de
        // rester figé sur « en cours », et rend `true`.
        let mut s = AppState::new(Lang::En, Backend::Mock);
        s.begin(Action::Scan);
        let (tx, rx) = mpsc::channel::<WorkerMsg>();
        drop(tx); // canal clos, aucun Done reçu

        let release = s.drain(&rx);
        assert!(
            !s.running,
            "un canal clos sans Done termine quand même l'opération"
        );
        assert!(release, "op finie : l'UI peut lâcher le récepteur");
    }

    #[test]
    fn drain_routes_link_signals_to_state_not_log() {
        // Les signaux de connexion du boîtier mettent à jour link_state et ne
        // vont PAS au journal (seul l'en-tête du begin y figure).
        let mut s = AppState::new(Lang::En, Backend::J2534);
        s.begin(Action::Scan);
        assert_eq!(s.link_state, LinkState::NotConnected);

        let (tx, rx) = mpsc::channel();
        tx.send(WorkerMsg::LinkOpened).unwrap();
        let release = s.drain(&rx);
        assert_eq!(s.link_state, LinkState::Connected);
        assert_eq!(
            s.log.len(),
            1,
            "un signal de connexion n'ajoute pas de ligne"
        );
        assert!(s.running, "LinkOpened n'est pas un Done : l'op continue");
        assert!(!release);

        tx.send(WorkerMsg::LinkOpenFailed).unwrap();
        s.drain(&rx);
        assert_eq!(s.link_state, LinkState::Unavailable);
        assert_eq!(
            s.log.len(),
            1,
            "un échec de connexion n'ajoute pas de ligne"
        );
        drop(tx);
    }

    #[test]
    fn device_list_and_selection_transitions() {
        // État initial : aucune liste, aucune sélection (« premier détecté »).
        let mut s = AppState::new(Lang::En, Backend::J2534);
        assert!(s.available_devices.is_empty());
        assert_eq!(s.selected_device, None);

        // (a) Énumération : on range deux adaptateurs.
        s.set_devices(vec!["Adapter A".into(), "Adapter B".into()]);
        assert_eq!(s.available_devices, vec!["Adapter A", "Adapter B"]);
        // La liste seule ne choisit rien : on reste sur « premier détecté ».
        assert_eq!(s.selected_device, None);

        // (b) Sélection d'un adaptateur précis, puis retour à « auto ».
        s.select_device(Some("Adapter B".into()));
        assert_eq!(s.selected_device.as_deref(), Some("Adapter B"));
        s.select_device(None);
        assert_eq!(s.selected_device, None);

        // Une nouvelle énumération qui garde l'adaptateur sélectionné le conserve.
        s.select_device(Some("Adapter A".into()));
        s.set_devices(vec!["Adapter A".into(), "Adapter C".into()]);
        assert_eq!(
            s.selected_device.as_deref(),
            Some("Adapter A"),
            "une sélection toujours présente est conservée au rafraîchissement"
        );

        // Mais un adaptateur disparu de la liste est oublié (retour à « auto »)
        // plutôt que de pointer un appareil débranché.
        s.set_devices(vec!["Adapter C".into()]);
        assert_eq!(
            s.selected_device, None,
            "une sélection absente de la nouvelle liste est oubliée"
        );
    }

    #[test]
    fn begin_enumerate_marks_running_without_touching_log() {
        // L'énumération passe « en cours » (pour que drain retienne le récepteur
        // jusqu'au Done) mais ne vide ni n'écrit le journal : ce n'est pas un
        // diagnostic.
        let mut s = AppState::new(Lang::En, Backend::J2534);
        s.push("ligne existante".into());
        assert!(s.begin_enumerate(), "hors opération, l'énumération démarre");
        assert!(s.running);
        assert_eq!(s.log, vec!["ligne existante"], "le journal est intact");

        // Défense en profondeur : refusée si une opération tourne déjà.
        let mut busy = AppState::new(Lang::En, Backend::J2534);
        busy.begin(Action::Scan);
        assert!(
            !busy.begin_enumerate(),
            "une énumération ne se superpose pas à un job en cours"
        );
    }

    #[test]
    fn drain_routes_devices_to_state_not_log() {
        // Un message Devices met à jour la liste d'adaptateurs et n'ajoute aucune
        // ligne au journal (parité avec les signaux de connexion).
        let mut s = AppState::new(Lang::En, Backend::J2534);
        assert!(s.begin_enumerate());
        let (tx, rx) = mpsc::channel();
        tx.send(WorkerMsg::Devices(vec!["Tool X".into()])).unwrap();
        tx.send(WorkerMsg::Done).unwrap();

        let release = s.drain(&rx);
        assert_eq!(s.available_devices, vec!["Tool X"]);
        assert!(
            s.log.is_empty(),
            "un résultat d'énumération n'écrit pas de ligne"
        );
        assert!(!s.running, "Done termine l'énumération");
        assert!(release);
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
