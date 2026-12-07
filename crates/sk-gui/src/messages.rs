// SPDX-License-Identifier: AGPL-3.0-only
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
    Subtitle => "Diagnostic Saab 9-3 II — lecture seule", "Saab 9-3 II diagnostics — read-only";
    BackendSimulated => "backend : simulé", "backend: simulated";
    // Étiquette du bouton de bascule : montre la langue vers laquelle on bascule
    // (en français, on propose « English » ; en anglais, « Français »).
    LangToggle => "English", "Français";

    // ------------------------------------------------------------- boutons
    BtnScan => "Balayer", "Scan";
    BtnBringUp => "Mise en route", "Bring-up";

    // ------------------------------------------------------------- état
    Running => "En cours…", "Running…";
    Done => "Terminé.", "Done.";

    // ------------------------------------------------------------- en-têtes de résultats
    ScanHeader => "Balayage de l'inventaire (backend simulé)…", "Scanning inventory (simulated backend)…";
    BringUpHeader => "Mise en route — diagnostic complet en lecture seule (backend simulé)…", "Bring-up — full read-only diagnostic (simulated backend)…";

    // ------------------------------------------------------------- présence (scan)
    ScanPresent { m: String } => "{m} : présent", "{m}: present";
    ScanAbsent { m: String } => "{m} : absent", "{m}: absent";
    ScanError { m: String, e: String } => "{m} : erreur ({e})", "{m}: error ({e})";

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

    // ------------------------------------------------------------- aide / version / erreurs d'arguments
    VersionLine { version: String } => "saabkit-gui {version}", "saabkit-gui {version}";
    Usage =>
        "saabkit-gui — interface graphique du diagnostic Saab 9-3 II (lecture seule)\n\nUtilisation :\n    saabkit-gui [OPTIONS]\n\nOptions :\n    --mock          backend simulé (défaut ; seul « mock » existe pour l'instant)\n    --lang fr|en    langue de l'interface (défaut : environnement, sinon en)\n    -h, --help      cette aide\n    -V, --version   version\n\nLa fenêtre offre pour l'instant deux opérations de lecture seule : « Balayer »\net « Mise en route ». Les autres écrans viendront plus tard.",
        "saabkit-gui — graphical interface for Saab 9-3 II diagnostics (read-only)\n\nUsage:\n    saabkit-gui [OPTIONS]\n\nOptions:\n    --mock          simulated backend (default; only \"mock\" exists for now)\n    --lang fr|en    interface language (default: environment, else en)\n    -h, --help      this help\n    -V, --version   version\n\nThe window currently offers two read-only operations: \"Scan\" and \"Bring-up\".\nThe other screens will come later.";
    UnknownArg { a: String } => "argument inconnu « {a} » (voir --help)", "unknown argument \"{a}\" (see --help)";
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
