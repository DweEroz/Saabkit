// SPDX-License-Identifier: AGPL-3.0-only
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
    BackendUnavailable { name: String } => "backend « {name} » pas encore disponible ; seul « mock » l'est pour l'instant", "backend \"{name}\" not available yet; only \"mock\" exists for now";

    // -------------------------------------------------------------- version / aide
    VersionLine { version: String } => "saabkit {version}", "saabkit {version}";
    Usage =>
        "saabkit — diagnostic lecture seule de la Saab 9-3 II (phase 2)\n\nUtilisation :\n    saabkit [OPTIONS] <COMMANDE>\n\nCommandes :\n    scan                balaye l'inventaire, indique présent/absent par module\n    identify [MODULE]   lit le VIN des modules présents (ou du MODULE donné)\n    dtc                 lit et décode les défauts des modules présents\n    obd                 lit l'ECM en OBD-II (régime, vitesse, température, DTC, VIN)\n\nOptions globales :\n    --json              sortie structurée JSON (non traduite)\n    --lang fr|en        langue des messages texte (défaut : environnement, sinon en)\n    --backend mock      backend transport (seul « mock » est disponible ; j2534 à venir)\n    -h, --help          cette aide\n    -V, --version       version\n\nModules : ECM, TCM, CIM, UEC, REC",
        "saabkit — read-only diagnostics for the Saab 9-3 II (phase 2)\n\nUsage:\n    saabkit [OPTIONS] <COMMAND>\n\nCommands:\n    scan                scan the inventory, report present/absent per module\n    identify [MODULE]   read the VIN of present modules (or of the given MODULE)\n    dtc                 read and decode the faults of present modules\n    obd                 read the ECM over OBD-II (rpm, speed, temperature, DTCs, VIN)\n\nGlobal options:\n    --json              structured JSON output (not translated)\n    --lang fr|en        language of text messages (default: environment, else en)\n    --backend mock      transport backend (only \"mock\" available; j2534 to come)\n    -h, --help          this help\n    -V, --version       version\n\nModules: ECM, TCM, CIM, UEC, REC";

    // -------------------------------------------------------------- scan
    ScanHeader => "Balayage de l'inventaire (backend simulé)…", "Scanning inventory (simulated backend)…";
    ScanPresent { m: String } => "{m} : présent", "{m}: present";
    ScanAbsent { m: String } => "{m} : absent", "{m}: absent";
    ScanError { m: String, e: String } => "{m} : erreur ({e})", "{m}: error ({e})";
    ScanSummary { present: usize, total: usize } => "{present}/{total} module(s) présent(s).", "{present}/{total} module(s) present.";
    ScanNonePresent => "Aucun module n'a répondu.", "No module answered.";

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
    ObdHeader => "Lecture OBD-II (backend simulé)…", "Reading OBD-II (simulated backend)…";
    ObdRpm { rpm: String } => "Régime moteur : {rpm} tr/min", "Engine speed: {rpm} rpm";
    ObdSpeed { speed: String } => "Vitesse véhicule : {speed} km/h", "Vehicle speed: {speed} km/h";
    ObdCoolant { temp: String } => "Température liquide : {temp} °C", "Coolant temperature: {temp} °C";
    ObdDtcHeader { n: usize } => "{n} défaut(s) stocké(s) :", "{n} stored fault(s):";
    ObdDtcItem { code: String, raw: String } => "  - {code}  [{raw}]", "  - {code}  [{raw}]";
    ObdDtcNone => "Aucun défaut stocké.", "No stored fault.";
    ObdVin { vin: String } => "VIN : {vin}", "VIN: {vin}";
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
