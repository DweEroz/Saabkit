// SPDX-License-Identifier: AGPL-3.0-only
//! `saabkit-gui` : interface graphique (egui/eframe) des opérations de
//! **lecture seule** de saabkit, au-dessus des mêmes crates que le CLI. La
//! fondation offre deux opérations : « Balayer » (scan) et « Mise en route »
//! (bring-up), toutes deux en lecture seule, contre le backend **simulé**. Les
//! autres écrans (identify, dtc, obd, clear) viendront dans des tâches
//! ultérieures.
//!
//! Options : `--mock` (câble et voiture simulés ; accepté et défaut, seul le
//! mock existe), `--lang fr|en`, `-h/--help`, `-V/--version`.
//!
//! Forme reprise de bimmerkit bk-gui (AGPL-3.0, C:\Users\Max\Bimmerkit,
//! crates/bk-gui/src/main.rs) : analyse d'arguments faite main (zéro
//! dépendance), i18n, puis ouverture de la fenêtre eframe. Lecture seule : la
//! fondation n'appelle ni écriture ni accès sécurité 0x27.

// En release sur Windows, pas de console derrière la fenêtre.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod i18n;
mod link;
mod messages;
mod state;
mod ui;
mod worker;

use i18n::Lang;
use messages::Msg;
use std::ffi::OsString;
use std::process::ExitCode;

/// Options de la ligne de commande de la GUI.
#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    /// Backend simulé. Accepté et défaut ; seul le mock existe en v1. Conservé
    /// pour brancher d'autres backends plus tard (J2534).
    #[allow(dead_code)]
    mock: bool,
    help: bool,
    version: bool,
    /// Langue demandée (`--lang fr|en`), si fournie et reconnue.
    lang: Option<Lang>,
    /// Premier argument inconnu.
    unknown: Option<String>,
}

fn parse_args(args: &[OsString]) -> Options {
    let mut o = Options {
        // Seul le mock existe : il est le défaut même sans `--mock`.
        mock: true,
        ..Options::default()
    };
    let mut it = args
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned());
    while let Some(a) = it.next() {
        match a.as_str() {
            "--mock" => o.mock = true,
            "-h" | "--help" => o.help = true,
            "-V" | "--version" => o.version = true,
            "--lang" => {
                o.lang = it.next().and_then(|v| Lang::from_tag(&v));
            }
            s if s.starts_with("--lang=") => {
                o.lang = Lang::from_tag(&s["--lang=".len()..]);
            }
            _ => {
                if o.unknown.is_none() {
                    o.unknown = Some(a);
                }
            }
        }
    }
    o
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let opts = parse_args(&args);
    i18n::set(i18n::detect(opts.lang));

    if opts.help {
        println!("{}", Msg::Usage);
        return ExitCode::SUCCESS;
    }
    if opts.version {
        println!(
            "{}",
            i18n::t(Msg::VersionLine {
                version: env!("CARGO_PKG_VERSION").to_string(),
            })
        );
        return ExitCode::SUCCESS;
    }
    if let Some(a) = opts.unknown {
        eprintln!("{}", i18n::t(Msg::UnknownArg { a }));
        return ExitCode::from(2);
    }
    run_gui()
}

/// Construit la fenêtre et lance eframe. Jamais exécuté dans l'environnement
/// de développement (sans affichage) ; une erreur d'ouverture est rapportée et
/// vaut un code d'échec.
fn run_gui() -> ExitCode {
    let viewport = eframe::egui::ViewportBuilder::default()
        .with_title("saabkit")
        .with_inner_size([900.0, 640.0])
        .with_min_inner_size([640.0, 480.0]);
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    let state = state::AppState::new(i18n::current());
    match eframe::run_native(
        "saabkit",
        options,
        Box::new(|_cc| Ok(Box::new(ui::GuiApp::new(state)))),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", i18n::t(Msg::RunError { e: e.to_string() }));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn mock_is_accepted_and_default() {
        let o = parse_args(&a(&["gui"]));
        assert!(o.mock, "le mock est le défaut");
        assert!(o.unknown.is_none());
        let o = parse_args(&a(&["gui", "--mock"]));
        assert!(o.mock && o.unknown.is_none());
    }

    #[test]
    fn lang_option_parsed_both_forms() {
        assert_eq!(
            parse_args(&a(&["gui", "--lang", "fr"])).lang,
            Some(Lang::Fr)
        );
        assert_eq!(parse_args(&a(&["gui", "--lang=en"])).lang, Some(Lang::En));
        // Langue inconnue : ignorée (None), pas une erreur d'argument.
        let o = parse_args(&a(&["gui", "--lang", "de"]));
        assert_eq!(o.lang, None);
        assert!(o.unknown.is_none());
    }

    #[test]
    fn help_and_version_flags() {
        assert!(parse_args(&a(&["gui", "-h"])).help);
        assert!(parse_args(&a(&["gui", "--help"])).help);
        assert!(parse_args(&a(&["gui", "-V"])).version);
        assert!(parse_args(&a(&["gui", "--version"])).version);
    }

    #[test]
    fn unknown_argument_is_captured() {
        let o = parse_args(&a(&["gui", "--bogus", "--mock"]));
        assert_eq!(o.unknown.as_deref(), Some("--bogus"));
        // Seul le premier inconnu est retenu.
        let o = parse_args(&a(&["gui", "--x", "--y"]));
        assert_eq!(o.unknown.as_deref(), Some("--x"));
    }
}
