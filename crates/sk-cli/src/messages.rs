// SPDX-License-Identifier: MPL-2.0
//! Tous les messages destinés à l'utilisateur de `saabkit`, en français et en
//! anglais.
//!
//! Une ligne par message : `Nom { champs } => "français", "English";`. Règles
//! (vérifiées par les tests en bas) :
//! - les deux gabarits sont obligatoires (un manquant ne compile pas) ;
//! - les deux gabarits emploient exactement les mêmes `{placeholders}`.
//!
//! Le JSON (`--json`) n'est jamais traduit : il ne passe pas par ce catalogue.
//! Les jetons neutres (noms de modules, hexadécimal, drapeaux techniques de
//! `sk_gmlan`) sont assemblés hors catalogue et injectés comme champs.

use crate::i18n::catalog;

catalog! {
    // -------------------------------------------------------------- général
    ErrorPrefix { e: String } => "erreur : {e}", "error: {e}";
    UnknownOption { opt: String } => "option inconnue « {opt} » (voir --help)", "unknown option \"{opt}\" (see --help)";
    MissingValue { opt: String } => "l'option {opt} attend une valeur", "option {opt} needs a value";
    UnknownCommand { cmd: String } => "commande inconnue « {cmd} » (voir --help)", "unknown command \"{cmd}\" (see --help)";
    NoCommand => "aucune commande indiquée (voir --help)", "no command given (see --help)";
    TooManyArgs { cmd: String } => "trop d'arguments pour la commande « {cmd} » (voir --help)", "too many arguments for command \"{cmd}\" (see --help)";
    UnknownModule { name: String, known: String } => "module inconnu « {name} » ; connus : {known}", "unknown module \"{name}\"; known: {known}";
    BackendUnavailable { name: String } => "backend « {name} » inconnu ; backends : mock, j2534", "unknown backend \"{name}\"; backends: mock, j2534";
    BackendNeedsWindows => "le backend j2534 exige Windows (pilote DLL SAE J2534)", "the j2534 backend requires Windows (SAE J2534 DLL driver)";

    // -------------------------------------------------------------- version / aide
    VersionLine { version: String } => "saabkit {version}", "saabkit {version}";
    Usage =>
        "saabkit — diagnostic de la Saab 9-3 II (lecture seule par défaut)\n\nUtilisation :\n    saabkit [OPTIONS] <COMMANDE>\n\nCommandes de lecture :\n    scan                balaye l'inventaire, indique présent/absent par module\n    identify [MODULE]   lit le VIN des modules présents (ou du MODULE donné)\n    dtc                 lit et décode les défauts des modules présents\n    obd                 lit l'ECM en OBD-II (régime, vitesse, température, DTC, VIN)\n    bringup             mise en route : enchaîne scan + identify + dtc + obd en une passe\n    list-devices        liste les adaptateurs J2534 installés (registre Windows)\n\nCommande d'écriture :\n    clear-dtc [MODULE]  efface les défauts du MODULE (ECM par défaut). ÉCRIT dans\n                        le calculateur : sans --confirm, montre seulement ce qui\n                        serait effacé (aucune écriture). Avec --confirm : sauvegarde\n                        vérifiée, puis effacement sous garde. CIM hors périmètre.\n\nOptions globales :\n    --confirm           autorise réellement l'écriture de clear-dtc (opt-in)\n    --json              sortie structurée JSON (non traduite)\n    --lang fr|en        langue des messages texte (défaut : environnement, sinon en)\n    --backend mock|j2534  backend transport (défaut : mock, le simulateur ;\n                        j2534 pilote un boîtier homologué SAE J2534 branché sur\n                        la prise OBD — Windows requis)\n    --device <NOM>      choisit l'adaptateur J2534 par nom (défaut : le premier\n                        pilote enregistré ; voir list-devices ; sans effet sur mock)\n    -h, --help          cette aide\n    -V, --version       version\n\nModules : ECM, TCM, CIM, UEC, REC",
        "saabkit — Saab 9-3 II diagnostics (read-only by default)\n\nUsage:\n    saabkit [OPTIONS] <COMMAND>\n\nRead commands:\n    scan                scan the inventory, report present/absent per module\n    identify [MODULE]   read the VIN of present modules (or of the given MODULE)\n    dtc                 read and decode the faults of present modules\n    obd                 read the ECM over OBD-II (rpm, speed, temperature, DTCs, VIN)\n    bringup             bring-up: run scan + identify + dtc + obd in a single pass\n    list-devices        list installed J2534 devices (Windows registry)\n\nWrite command:\n    clear-dtc [MODULE]  clear the faults of MODULE (ECM by default). WRITES to the\n                        ECU: without --confirm it only shows what would be erased\n                        (no write). With --confirm: verified backup, then clear\n                        under guard. CIM is out of scope.\n\nGlobal options:\n    --confirm           actually allow clear-dtc to write (opt-in)\n    --json              structured JSON output (not translated)\n    --lang fr|en        language of text messages (default: environment, else en)\n    --backend mock|j2534  transport backend (default: mock, the simulator;\n                        j2534 drives an SAE J2534 compliant interface plugged\n                        into the OBD port — Windows required)\n    --device <NAME>     select the J2534 device by name (default: the first\n                        registered driver; see list-devices; no effect on mock)\n    -h, --help          this help\n    -V, --version       version\n\nModules: ECM, TCM, CIM, UEC, REC";

    // -------------------------------------------------------------- scan
    ScanHeader { backend: String } => "Balayage de l'inventaire ({backend})…", "Scanning inventory ({backend})…";
    ScanPresent { m: String } => "{m} : présent", "{m}: present";
    ScanAbsent { m: String } => "{m} : absent", "{m}: absent";
    ScanError { m: String, e: String } => "{m} : erreur ({e})", "{m}: error ({e})";
    ScanSummary { present: usize, total: usize } => "{present}/{total} module(s) présent(s).", "{present}/{total} module(s) present.";
    ScanNonePresent => "Aucun module n'a répondu.", "No module answered.";

    // -------------------------------------------------------------- list-devices
    ListDevicesHeader => "Adaptateurs J2534 installés :", "Installed J2534 devices:";
    ListDevicesItem { name: String, library: String } => "  - {name}  [{library}]", "  - {name}  [{library}]";
    ListDevicesNone => "Aucun adaptateur J2534 détecté.", "No J2534 device detected.";

    // -------------------------------------------------------------- étiquette de backend (en-têtes)
    BackendDescMock => "backend simulé", "simulated backend";
    BackendDescJ2534 => "boîtier J2534", "J2534 device";

    // -------------------------------------------------------------- identify
    IdentifyHeader => "Identification…", "Identifying…";
    IdentVin { m: String, vin: String } => "{m} : VIN {vin}", "{m}: VIN {vin}";
    IdentVinRaw { m: String, raw: String } => "{m} : VIN (octets) {raw}", "{m}: VIN (raw) {raw}";
    IdentNoVin { m: String } => "{m} : pas de VIN", "{m}: no VIN";
    IdentError { m: String, e: String } => "{m} : lecture du VIN impossible ({e})", "{m}: VIN read failed ({e})";

    // -------------------------------------------------------------- dtc
    DtcHeader => "Lecture des défauts…", "Reading faults…";
    DtcListHeader { m: String, n: usize } => "{m} : {n} défaut(s)", "{m}: {n} fault(s)";
    DtcItem { code: String, raw: String, state: String, flags: String } => "  - {code}  [{raw}]  {state}  {flags}", "  - {code}  [{raw}]  {state}  {flags}";
    DtcNone { m: String } => "{m} : aucun défaut", "{m}: no fault";
    DtcNrc { m: String, nrc: u8, name: String } => "{m} : lecture des défauts non gérée (NRC 0x{nrc:02X} {name})", "{m}: fault read not supported (NRC 0x{nrc:02X} {name})";
    DtcFailed { m: String, e: String } => "{m} : lecture des défauts impossible ({e})", "{m}: fault read failed ({e})";
    DtcStateActive => "actif", "active";
    DtcStateInactive => "inactif", "inactive";

    // -------------------------------------------------------------- obd
    ObdHeader { backend: String } => "Lecture OBD-II ({backend})…", "Reading OBD-II ({backend})…";
    ObdRpm { rpm: String } => "Régime moteur : {rpm} tr/min", "Engine speed: {rpm} rpm";
    ObdSpeed { speed: String } => "Vitesse véhicule : {speed} km/h", "Vehicle speed: {speed} km/h";
    ObdCoolant { temp: String } => "Température liquide : {temp} °C", "Coolant temperature: {temp} °C";
    ObdDtcHeader { n: usize } => "{n} défaut(s) stocké(s) :", "{n} stored fault(s):";
    ObdDtcItem { code: String, raw: String } => "  - {code}  [{raw}]", "  - {code}  [{raw}]";
    ObdDtcNone => "Aucun défaut stocké.", "No stored fault.";
    ObdVin { vin: String } => "VIN : {vin}", "VIN: {vin}";

    // -------------------------------------------------------------- bringup (mise en route, lecture seule)
    BringUpHeader { backend: String } => "Mise en route — diagnostic complet en lecture seule ({backend})…", "Bring-up — full read-only diagnostic ({backend})…";
    BringUpModulesSection => "== Modules : balayage, identification, défauts ==", "== Modules: scan, identification, faults ==";
    BringUpObdSection => "== OBD-II (ECM) ==", "== OBD-II (ECM) ==";
    BringUpObdError { e: String } => "OBD-II indisponible ({e}) — le reste de la mise en route tient.", "OBD-II unavailable ({e}) — the rest of the bring-up still stands.";

    // -------------------------------------------------------------- clear-dtc (écriture)
    ClearWarn { m: String } => "clear-dtc : effacement des défauts de {m} — ÉCRIT dans le calculateur.", "clear-dtc: clearing faults of {m} — WRITES to the ECU.";
    ClearWouldEraseHeader { m: String, n: usize } => "{m} : {n} défaut(s) seraient effacés :", "{m}: {n} fault(s) would be erased:";
    ClearErasedFaultsHeader { m: String, n: usize } => "{m} : {n} défaut(s) à effacer :", "{m}: {n} fault(s) to erase:";
    ClearFaultItem { code: String, raw: String } => "  - {code}  [{raw}]", "  - {code}  [{raw}]";
    ClearFaultsNone { m: String } => "{m} : aucun défaut à effacer", "{m}: no fault to erase";
    ClearFaultsUnsupported { m: String, nrc: u8, name: String } => "{m} : lecture des défauts non gérée (NRC 0x{nrc:02X} {name})", "{m}: fault read not supported (NRC 0x{nrc:02X} {name})";
    ClearFaultsFailed { m: String, e: String } => "{m} : lecture des défauts impossible ({e})", "{m}: fault read failed ({e})";
    ClearDryRunHint => "Simulation : aucune écriture. Relancez avec --confirm pour effacer.", "Dry run: nothing written. Re-run with --confirm to erase.";
    ClearBackupReady { id: String } => "Sauvegarde vérifiée : {id}", "Verified backup: {id}";
    ClearEmitting => "Émission de l'effacement…", "Sending clear request…";
    ClearDone { m: String } => "{m} : défauts effacés.", "{m}: faults cleared.";
    ClearNegative { m: String, nrc: u8, name: String } => "{m} : effacement refusé par le calculateur (NRC 0x{nrc:02X} {name}).", "{m}: clear refused by the ECU (NRC 0x{nrc:02X} {name}).";
    ClearFailed { m: String, e: String } => "{m} : effacement impossible ({e}).", "{m}: clear failed ({e}).";
    ClearRefused { m: String, e: String } => "{m} : garde refusée, rien n'a été émis ({e}).", "{m}: guard refused, nothing sent ({e}).";
    ClearWriteError { e: String } => "effacement impossible avant toute émission : {e}", "clear impossible before any emission: {e}";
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
