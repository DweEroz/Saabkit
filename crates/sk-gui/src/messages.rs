// SPDX-License-Identifier: MPL-2.0
//! Tous les messages destinés à l'utilisateur de `saabkit-gui`, en français et
//! en anglais.
//!
//! Une ligne par message : `Nom { champs } => "français", "English";`. Règles
//! (vérifiées par les tests en bas, mêmes tests que `sk-cli`) :
//! - les deux gabarits sont obligatoires (un manquant ne compile pas) ;
//! - les deux gabarits emploient exactement les mêmes `{placeholders}`.
//!
//! Les jetons neutres (noms de modules, hexadécimal, drapeaux techniques de
//! `sk_gmlan`) sont assemblés hors catalogue (link.rs) et injectés comme
//! champs. Style des lignes de résultat repris du catalogue de `sk-cli`
//! (`crates/sk-cli/src/messages.rs`) pour que CLI et GUI disent la même chose.

use crate::i18n::catalog;

catalog! {
    // ------------------------------------------------------------- fenêtre
    Title => "saabkit", "saabkit";
    // « par défaut » est exact : la GUI est en lecture seule sauf l'unique
    // écriture gardée (« Effacer les défauts », effacement DTC de l'ECM). Même
    // formulation que le CLI (crates/sk-cli/src/messages.rs).
    Subtitle => "Diagnostic Saab 9-3 II — lecture seule par défaut", "Saab 9-3 II diagnostics — read-only by default";
    // Libellé du backend actif, affiché en lecture seule dans la barre du haut
    // (choisi au lancement, jamais basculé à l'exécution). Le libellé du J2534
    // reflète l'état de connexion réel (voir state.rs : `AppState::backend_label`).
    BackendMock => "Simulateur", "Simulator";
    BackendJ2534 => "Boîtier J2534", "J2534 device";
    // États de connexion du boîtier J2534, reflétés dans la barre du haut : tant
    // qu'aucune ouverture n'a réussi, on n'affirme pas qu'un appareil est
    // connecté (le CLI n'annonce « boîtier J2534 » qu'après un open_link réussi).
    // Le worker pousse le signal d'ouverture/échec ; state.rs tient l'état.
    BackendJ2534NotConnected => "J2534 — non connecté", "J2534 — not connected";
    BackendJ2534Connected => "J2534 — connecté", "J2534 — connected";
    BackendJ2534Unavailable => "J2534 — indisponible", "J2534 — unavailable";
    // Étiquette du bouton de bascule : montre la langue vers laquelle on bascule
    // (en français, on propose « English » ; en anglais, « Français »).
    LangToggle => "English", "Français";

    // ------------------------------------------------------------- boutons
    BtnScan => "Balayer", "Scan";
    BtnIdentify => "Identifier", "Identify";
    BtnDtc => "Défauts", "Faults";
    BtnObd => "OBD-II", "OBD-II";
    BtnBringUp => "Mise en route", "Bring-up";

    // ------------------------------------------------------------- état
    Running => "En cours…", "Running…";
    Done => "Terminé.", "Done.";

    // ------------------------------------------------------------- en-têtes de résultats
    ScanHeader => "Balayage de l'inventaire…", "Scanning inventory…";
    IdentifyHeader => "Identification des modules présents…", "Identifying present modules…";
    DtcHeader => "Lecture des défauts des modules présents…", "Reading faults of present modules…";
    ObdHeader => "Lecture OBD-II…", "Reading OBD-II…";
    BringUpHeader => "Mise en route — diagnostic complet en lecture seule…", "Bring-up — full read-only diagnostic…";

    // ------------------------------------------------------------- présence (scan)
    ScanPresent { m: String } => "{m} : présent", "{m}: present";
    ScanAbsent { m: String } => "{m} : absent", "{m}: absent";
    ScanError { m: String, e: String } => "{m} : erreur ({e})", "{m}: error ({e})";
    // Résumé de balayage et cas « aucun module », repris mot pour mot du
    // catalogue de sk-cli (crates/sk-cli/src/messages.rs : ScanSummary /
    // ScanNonePresent) pour que CLI et GUI disent la même chose. Émis en fin de
    // balayage ET de mise en route (parité avec `print_scan_summary` du CLI) :
    // le décompte « présents/total » de l'inventaire, précédé d'une ligne dédiée
    // quand aucun module n'a répondu.
    ScanSummary { present: usize, total: usize } => "{present}/{total} module(s) présent(s).", "{present}/{total} module(s) present.";
    ScanNonePresent => "Aucun module n'a répondu.", "No module answered.";

    // ------------------------------------------------------------- identification (VIN)
    IdentVin { m: String, vin: String } => "{m} : VIN {vin}", "{m}: VIN {vin}";
    IdentVinRaw { m: String, raw: String } => "{m} : VIN (octets) {raw}", "{m}: VIN (raw) {raw}";
    IdentNoVin { m: String } => "{m} : pas de VIN", "{m}: no VIN";
    IdentError { m: String, e: String } => "{m} : lecture du VIN impossible ({e})", "{m}: VIN read failed ({e})";

    // ------------------------------------------------------------- défauts
    DtcListHeader { m: String, n: usize } => "{m} : {n} défaut(s)", "{m}: {n} fault(s)";
    DtcItem { code: String, raw: String, state: String, flags: String } => "  - {code}  [{raw}]  {state}  {flags}", "  - {code}  [{raw}]  {state}  {flags}";
    DtcNone { m: String } => "{m} : aucun défaut", "{m}: no fault";
    DtcNrc { m: String, nrc: u8, name: String } => "{m} : lecture des défauts non gérée (NRC 0x{nrc:02X} {name})", "{m}: fault read not supported (NRC 0x{nrc:02X} {name})";
    DtcFailed { m: String, e: String } => "{m} : lecture des défauts impossible ({e})", "{m}: fault read failed ({e})";
    DtcStateActive => "actif", "active";
    DtcStateInactive => "inactif", "inactive";

    // ------------------------------------------------------------- OBD-II (lecture seule, SAE J1979)
    // En-tête de la section OBD-II enchaînée à la fin de la mise en route.
    ObdSectionHeader => "== OBD-II (ECM) ==", "== OBD-II (ECM) ==";
    // Lignes de relevé OBD-II, reprises mot pour mot du catalogue de sk-cli
    // (crates/sk-cli/src/messages.rs) pour que CLI et GUI disent la même chose.
    ObdRpm { rpm: String } => "Régime moteur : {rpm} tr/min", "Engine speed: {rpm} rpm";
    ObdSpeed { speed: String } => "Vitesse véhicule : {speed} km/h", "Vehicle speed: {speed} km/h";
    ObdCoolant { temp: String } => "Température liquide : {temp} °C", "Coolant temperature: {temp} °C";
    ObdDtcHeader { n: usize } => "{n} défaut(s) stocké(s) :", "{n} stored fault(s):";
    ObdDtcItem { code: String, raw: String } => "  - {code}  [{raw}]", "  - {code}  [{raw}]";
    ObdDtcNone => "Aucun défaut stocké.", "No stored fault.";
    ObdVin { vin: String } => "VIN : {vin}", "VIN: {vin}";
    // Lecture OBD en échec : ligne d'erreur NON fatale (le job finit par Done),
    // comme la mise en route du CLI qui n'avorte pas sur un ECM muet.
    ObdError { e: String } => "OBD-II indisponible ({e}).", "OBD-II unavailable ({e}).";
    // Même échec, mais en contexte mise en route : on garde la queue rassurante
    // du CLI (« le reste tient »), car le balayage des modules a déjà réussi.
    BringUpObdError { e: String } => "OBD-II indisponible ({e}) — le reste de la mise en route tient.", "OBD-II unavailable ({e}) — the rest of the bring-up still stands.";

    // ------------------------------------------------------------- écriture (clear-dtc ECM)
    // Section « Écriture » du panneau latéral et bouton qui ouvre la
    // confirmation (aucune écriture au clic : voir ui.rs). Seule opération
    // d'écriture de la GUI, ECM uniquement (CLAUDE.md, docs/SECURITY-ACCESS.md).
    WriteSection => "Écriture", "Write";
    BtnClear => "Effacer les défauts", "Clear faults";
    // Avertissement de la boîte de dialogue modale : l'écriture n'a lieu
    // qu'après « Confirmer l'effacement ». Reprend l'esprit du `ClearWarn` du
    // CLI (crates/sk-cli/src/messages.rs), adapté à l'ECM seul.
    ClearConfirmPrompt => "Effacer les défauts de l'ECM ? Ceci ÉCRIT dans le calculateur ; une sauvegarde vérifiée est faite d'abord.", "Clear the ECM faults? This WRITES to the ECU; a verified backup is made first.";
    ConfirmClear => "Confirmer l'effacement", "Confirm clear";
    CancelClear => "Annuler", "Cancel";
    // Lignes d'issue, reprises mot pour mot du catalogue de sk-cli
    // (crates/sk-cli/src/messages.rs) ; le module étant toujours l'ECM, le
    // placeholder `{m}` du CLI est remplacé par le libellé fixe « ECM ».
    ClearBackupReady { id: String } => "Sauvegarde vérifiée : {id}", "Verified backup: {id}";
    ClearEmitting => "Émission de l'effacement…", "Sending clear request…";
    ClearDone => "ECM : défauts effacés.", "ECM: faults cleared.";
    ClearNegative { nrc: u8, name: String } => "ECM : effacement refusé par le calculateur (NRC 0x{nrc:02X} {name}).", "ECM: clear refused by the ECU (NRC 0x{nrc:02X} {name}).";
    ClearFailed { e: String } => "ECM : effacement impossible ({e}).", "ECM: clear failed ({e}).";
    ClearRefused { e: String } => "ECM : garde refusée, rien n'a été émis ({e}).", "ECM: guard refused, nothing sent ({e}).";
    ClearWriteError { e: String } => "effacement impossible avant toute émission : {e}", "clear impossible before any emission: {e}";

    // ------------------------------------------------------------- ouverture du boîtier J2534
    // Échec d'ouverture du vrai boîtier (aucun appareil, DLL absente ou KO) :
    // le thread de travail pousse cette ligne puis termine sans lancer le job et
    // sans paniquer. Choisi au lancement via `--j2534`.
    LinkOpenError { e: String } => "Boîtier J2534 indisponible ({e}).", "J2534 device unavailable ({e}).";
    // `--j2534` demandé sur une cible non-Windows : le binding réel n'existe que
    // sous Windows (DLL PassThru). Même traitement non fatal que LinkOpenError.
    LinkWindowsRequired => "Le boîtier J2534 exige Windows.", "The J2534 device requires Windows.";

    // ------------------------------------------------------------- sélection de l'adaptateur J2534
    // Sélecteur d'adaptateur, visible seulement pour le backend J2534 réel (pas
    // en simulateur) : étiquette du menu, bouton de rafraîchissement, option
    // « premier détecté » (sélection None → `from_registry(None)`) et cas « aucun
    // adaptateur ». L'énumération lit le registre (`enumerate_installed`) ; hors
    // Windows la liste est toujours vide.
    AdapterLabel => "Adaptateur", "Adapter";
    AdapterRefresh => "Rafraîchir", "Refresh";
    AdapterAuto => "Premier détecté", "First detected";
    AdapterNone => "Aucun adaptateur détecté", "No adapter detected";
    // Échec de l'énumération du registre (Windows) : ligne non fatale, la liste
    // reste vide.
    DeviceEnumError { e: String } => "Énumération des adaptateurs impossible ({e}).", "Could not enumerate adapters ({e}).";

    // ------------------------------------------------------------- aide / version / erreurs d'arguments
    VersionLine { version: String } => "saabkit-gui {version}", "saabkit-gui {version}";
    Usage =>
        "saabkit-gui — interface graphique du diagnostic Saab 9-3 II (lecture seule par défaut)\n\nUtilisation :\n    saabkit-gui [OPTIONS]\n\nOptions :\n    --mock          backend simulé (défaut)\n    --j2534         vrai boîtier de diagnostic PassThru J2534 (Windows)\n    --lang fr|en    langue de l'interface (défaut : environnement, sinon en)\n    -h, --help      cette aide\n    -V, --version   version\n\nLa fenêtre offre cinq opérations de lecture seule : « Balayer »,\n« Identifier », « Défauts », « OBD-II » et « Mise en route ».\nUne seule opération écrit dans un calculateur : « Effacer les défauts »\n(effacement des défauts de l'ECM), sous confirmation et après une\nsauvegarde vérifiée.",
        "saabkit-gui — graphical interface for Saab 9-3 II diagnostics (read-only by default)\n\nUsage:\n    saabkit-gui [OPTIONS]\n\nOptions:\n    --mock          simulated backend (default)\n    --j2534         real J2534 PassThru diagnostic device (Windows)\n    --lang fr|en    interface language (default: environment, else en)\n    -h, --help      this help\n    -V, --version   version\n\nThe window offers five read-only operations: \"Scan\", \"Identify\",\n\"Faults\", \"OBD-II\" and \"Bring-up\".\nA single operation writes to an ECU: \"Clear faults\" (clearing the ECM\nfaults), after confirmation and a verified backup.";
    UnknownArg { a: String } => "argument inconnu « {a} » (voir --help)", "unknown argument \"{a}\" (see --help)";
    // Une option à valeur (`--lang`) sans valeur, ou suivie d'un jeton qui
    // ressemble à une option : on refuse plutôt que d'avaler le drapeau suivant.
    // Même erreur que `sk-cli` (crates/sk-cli/src/messages.rs : MissingValue).
    MissingValue { opt: String } => "l'option {opt} attend une valeur (voir --help)", "option {opt} needs a value (see --help)";
    RunError { e: String } => "impossible d'ouvrir la fenêtre : {e}", "could not open the window: {e}";
}

#[cfg(test)]
mod tests {
    use super::TEMPLATES;
    use std::collections::BTreeSet;

    /// Les `{placeholders}` d'un gabarit `format!`, sans la spécification de
    /// format (`{nrc:02X}` → `nrc`). Les accolades doublées `{{`/`}}` sont
    /// ignorées (littéraux).
    fn placeholders(tpl: &str) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        let bytes = tpl.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'{' if bytes.get(i + 1) == Some(&b'{') => i += 2,
                b'}' if bytes.get(i + 1) == Some(&b'}') => i += 2,
                b'{' => {
                    let start = i + 1;
                    let end = tpl[start..]
                        .find('}')
                        .map(|p| start + p)
                        .unwrap_or(bytes.len());
                    let name = tpl[start..end].split(':').next().unwrap_or("").trim();
                    if !name.is_empty() {
                        set.insert(name.to_string());
                    }
                    i = end + 1;
                }
                _ => i += 1,
            }
        }
        set
    }

    #[test]
    fn fr_and_en_use_the_same_placeholders() {
        for (key, fr, en) in TEMPLATES {
            assert_eq!(
                placeholders(fr),
                placeholders(en),
                "message {key}: placeholders differ between FR and EN"
            );
        }
    }

    #[test]
    fn no_template_is_empty() {
        for (key, fr, en) in TEMPLATES {
            assert!(!fr.is_empty(), "message {key}: empty FR template");
            assert!(!en.is_empty(), "message {key}: empty EN template");
        }
    }
}
