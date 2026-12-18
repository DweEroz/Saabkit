// SPDX-License-Identifier: MPL-2.0
//! `saabkit` : interface en ligne de commande des opérations de **lecture
//! seule** de la phase 2 (`scan`, `identify`, `dtc`, `obd`, et la mise en
//! route `bringup` qui les enchaîne), au-dessus de `sk-session`. Le backend
//! transport est sélectionnable par `--backend mock|j2534` (défaut `mock`, le
//! simulateur `sk_transport::MockLink` ; `j2534` pilote un vrai boîtier, choisi
//! par nom via `--device`, et `list-devices` énumère les adaptateurs du
//! registre). La seule commande d'écriture est `clear-dtc`, sous `--confirm` et
//! garde.
//!
//! Le binaire n'est qu'analyse d'arguments, i18n (catalogue FR/EN de
//! `messages.rs`) et affichage ; toute la logique de diagnostic vit dans les
//! bibliothèques, qui n'impriment rien (voir `sink.rs`). Forme reprise de
//! `bk-cli` de bimmerkit (AGPL-3.0, dépôt modèle `C:\Users\Max\Bimmerkit`,
//! `crates/bk-cli/src/main.rs`), avec une analyse d'arguments **faite main**
//! (zéro dépendance) : le jeu de commandes et d'options reste assez réduit pour
//! se passer de `clap`.
//!
//! # Lecture seule
//!
//! Aucune commande d'écriture n'est exposée : `sk-session` n'émet que des
//! services de lecture (`0x3E`, `0x1A`, `0xA9`). La garde de lecture seule
//! (équivalent `WriteGuard` de bimmerkit) reste la frontière ; toute écriture
//! vivra ailleurs, sous garde explicite (CLAUDE.md).
//!
//! # Backend
//!
//! Deux backends : `mock` (défaut, simulateur `sk_transport::MockLink`) et
//! `j2534` (`--backend j2534`), qui pilote un boîtier homologué SAE J2534
//! branché sur la prise OBD via `sk_transport::{DllPassThru, J2534Link}`. Le
//! backend J2534 exige Windows (les types DLL sont `#[cfg(windows)]`) ; sur une
//! autre plateforme, l'ouverture échoue avec un message clair. Le dialogue réel
//! avec un boîtier n'est pas testé ici (pas de matériel) : `TODO(verify-on-car)`.

mod i18n;
mod messages;
mod sink;

use i18n::Lang;
use messages::Msg;
use sink::{CliSink, CliWriteSink};
use sk_coding::backup::DEFAULT_DIR;
use sk_coding::guard::GuardPolicy;
use sk_obd::services::pid;
use sk_obd::{addr, CurrentData, DtcList, ObdClient, PidValue};
use sk_session::inventory::{self, ModuleInfo};
use sk_session::{identify, read_dtcs, scan, DtcReport, ModuleIdentity, ScanReport};
use sk_transport::{Bus, CanLink, IsoTpChannel, MockLink};
#[cfg(windows)]
use sk_transport::{DllPassThru, J2534Link};
use sk_write::{backup_and_clear, ClearStatus};
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;
use std::time::SystemTime;

type AnyResult<T> = Result<T, Box<dyn Error>>;

/// Backend transport choisi. `Mock` est le défaut (simulateur) ; `J2534` pilote
/// un boîtier homologué SAE J2534 via `sk_transport::{DllPassThru, J2534Link}`.
/// La sélection se fait au parsing sur toutes les plateformes ; la disponibilité
/// réelle du J2534 (DLL, Windows) est vérifiée à l'ouverture (voir [`open_link`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backend {
    Mock,
    J2534,
}

/// La commande demandée, une fois les options globales retirées.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cmd {
    Scan,
    /// `identify [MODULE]` : un module ciblé, ou tous les présents si `None`.
    Identify(Option<String>),
    Dtc,
    /// `obd` : lectures OBD-II de l'ECM (régime, vitesse, température, DTC, VIN).
    Obd,
    /// `bringup` : séquence de mise en route lecture seule d'un bloc (scan +
    /// identify + dtc des présents, puis relevé OBD-II de l'ECM).
    BringUp,
    /// `clear-dtc [MODULE]` : efface les défauts du module (ECM par défaut).
    /// **Écriture** : effective seulement avec `--confirm`.
    ClearDtc(Option<String>),
    /// `list-devices` : liste les adaptateurs J2534 déclarés dans le registre
    /// (lecture seule, aucun dialogue avec un calculateur).
    ListDevices,
    Help,
    Version,
}

/// Ligne de commande analysée.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Parsed {
    json: bool,
    /// Opt-in explicite d'écriture (`--confirm`), requis par `clear-dtc` pour
    /// effacer réellement ; sans lui, la commande ne fait que simuler.
    confirm: bool,
    backend: Backend,
    /// Nom d'adaptateur J2534 à préférer (`--device <NOM>`). `None` = premier
    /// pilote enregistré. N'affecte que le backend J2534 réel, pas le mock.
    device: Option<String>,
    cmd: Cmd,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // La langue est fixée avant tout message (y compris les erreurs d'analyse).
    i18n::set(i18n::detect(lang_arg_from(&args)));
    let parsed = match parse(&args) {
        Ok(p) => p,
        Err(m) => {
            eprintln!("{}", Msg::ErrorPrefix { e: m.to_string() });
            return ExitCode::FAILURE;
        }
    };
    match run(parsed) {
        // Le code de sortie vient de la commande : SUCCESS pour les lectures,
        // non-zéro pour une écriture refusée/échouée (voir `clear_exit_code`).
        // Le rapport a déjà été imprimé par la commande ; pas de ligne d'erreur.
        Ok(code) => code,
        // Erreurs AVANT émission (analyse, backend, hors périmètre, sauvegarde,
        // garde) : message sur stderr et échec.
        Err(e) => {
            eprintln!("{}", Msg::ErrorPrefix { e: e.to_string() });
            ExitCode::FAILURE
        }
    }
}

/// Lit la valeur de `--lang` dans les arguments bruts, avant toute analyse, de
/// sorte que même un message d'erreur d'analyse sorte dans la bonne langue.
/// Une valeur inconnue est ignorée ici (l'environnement, puis l'anglais,
/// décident).
fn lang_arg_from(args: &[String]) -> Option<Lang> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        // `--` termine les options : plus rien à interpréter au-delà.
        if a == "--" {
            break;
        }
        if a == "--lang" {
            return it.next().and_then(|v| Lang::from_tag(v));
        }
        if let Some(v) = a.strip_prefix("--lang=") {
            return Lang::from_tag(v);
        }
    }
    None
}

/// Vrai si `t` ressemble à une option (`-x`, `--opt`) et non à une valeur. Le
/// seul `-` (entrée standard par convention) n'en est pas une.
fn looks_like_option(t: &str) -> bool {
    t.starts_with('-') && t != "-"
}

/// Analyse les arguments en [`Parsed`]. Les options globales (`--json`,
/// `--lang`, `--backend`, `--device`, `-h/--help`, `-V/--version`) sont
/// reconnues n'importe où ; le premier argument positionnel est la commande, le
/// suivant son éventuel module.
fn parse(args: &[String]) -> Result<Parsed, Msg> {
    let mut json = false;
    let mut confirm = false;
    let mut backend_name: Option<String> = None;
    let mut device_name: Option<String> = None;
    let mut help = false;
    let mut version = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "--json" => json = true,
            "--confirm" => confirm = true,
            "-h" | "--help" => help = true,
            "-V" | "--version" => version = true,
            // Fin des options : tout ce qui suit est positionnel (POSIX).
            "--" => {
                positionals.extend(args[i + 1..].iter().cloned());
                break;
            }
            "--lang" => {
                // Valeur déjà exploitée par lang_arg_from ; on la consomme. Si
                // le jeton suivant est une option (p. ex. `--lang --json`), on
                // refuse plutôt que d'avaler silencieusement un drapeau connu.
                if i + 1 >= args.len() || looks_like_option(&args[i + 1]) {
                    return Err(Msg::MissingValue { opt: a.clone() });
                }
                i += 1;
            }
            "--backend" => {
                if i + 1 >= args.len() || looks_like_option(&args[i + 1]) {
                    return Err(Msg::MissingValue { opt: a.clone() });
                }
                backend_name = Some(args[i + 1].clone());
                i += 1;
            }
            "--device" => {
                // Même garde que --lang/--backend : on refuse une valeur
                // absente ou un jeton qui ressemble à une option.
                if i + 1 >= args.len() || looks_like_option(&args[i + 1]) {
                    return Err(Msg::MissingValue { opt: a.clone() });
                }
                device_name = Some(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--lang=") => {}
            s if s.starts_with("--backend=") => {
                backend_name = Some(s["--backend=".len()..].to_string());
            }
            s if s.starts_with("--device=") => {
                device_name = Some(s["--device=".len()..].to_string());
            }
            s if s.starts_with('-') && s != "-" => {
                return Err(Msg::UnknownOption { opt: s.to_string() });
            }
            _ => positionals.push(a.clone()),
        }
        i += 1;
    }

    // L'aide et la version court-circuitent tout le reste.
    if help {
        return Ok(Parsed {
            json,
            confirm,
            backend: Backend::Mock,
            device: None,
            cmd: Cmd::Help,
        });
    }
    if version {
        return Ok(Parsed {
            json,
            confirm,
            backend: Backend::Mock,
            device: None,
            cmd: Cmd::Version,
        });
    }

    let backend = resolve_backend(backend_name)?;

    let cmd = match positionals.first().map(String::as_str) {
        None => return Err(Msg::NoCommand),
        Some("help") => Cmd::Help,
        Some("scan") => {
            too_many(&positionals, 1, "scan")?;
            Cmd::Scan
        }
        Some("identify") => {
            too_many(&positionals, 2, "identify")?;
            Cmd::Identify(positionals.get(1).cloned())
        }
        Some("dtc") => {
            too_many(&positionals, 1, "dtc")?;
            Cmd::Dtc
        }
        Some("obd") => {
            too_many(&positionals, 1, "obd")?;
            Cmd::Obd
        }
        Some("bringup") => {
            too_many(&positionals, 1, "bringup")?;
            Cmd::BringUp
        }
        Some("clear-dtc") => {
            too_many(&positionals, 2, "clear-dtc")?;
            Cmd::ClearDtc(positionals.get(1).cloned())
        }
        Some("list-devices") => {
            too_many(&positionals, 1, "list-devices")?;
            Cmd::ListDevices
        }
        Some(other) => {
            return Err(Msg::UnknownCommand {
                cmd: other.to_string(),
            })
        }
    };

    Ok(Parsed {
        json,
        confirm,
        backend,
        device: device_name,
        cmd,
    })
}

/// Associe le nom de `--backend` à un [`Backend`]. `None`/`"mock"` → `Mock`
/// (défaut) ; `"j2534"` → `J2534` (accepté au parsing sur toutes les
/// plateformes ; l'indisponibilité éventuelle est gérée à l'ouverture, voir
/// [`open_link`]). Tout autre nom est refusé.
fn resolve_backend(name: Option<String>) -> Result<Backend, Msg> {
    match name.as_deref() {
        None | Some("mock") => Ok(Backend::Mock),
        Some("j2534") => Ok(Backend::J2534),
        Some(other) => Err(Msg::BackendUnavailable {
            name: other.to_string(),
        }),
    }
}

/// Erreur si `positionals` dépasse `max` éléments (commande + arguments).
fn too_many(positionals: &[String], max: usize, cmd: &str) -> Result<(), Msg> {
    if positionals.len() > max {
        Err(Msg::TooManyArgs {
            cmd: cmd.to_string(),
        })
    } else {
        Ok(())
    }
}

/// Ouvre le lien transport choisi, derrière un `Box<dyn CanLink>` pour que les
/// sites d'appel soient indifférents au backend concret (les opérations de
/// `sk-session` / `sk-write` sont génériques `<L: CanLink + ?Sized>`, donc
/// `&mut *link` leur suffit).
///
/// - `Mock` : simulateur de la 9-3 II (toujours disponible).
/// - `J2534` : boîtier homologué SAE J2534, sous `#[cfg(windows)]` uniquement
///   (les types DLL sont gated). `DllPassThru::from_registry(device)` choisit le
///   pilote dont le `name` correspond à `device` (option `--device`), ou le
///   premier boîtier installé si `device` est `None` ; le `?` propage proprement
///   « aucun boîtier » / nom introuvable / échec de chargement DLL. Hors
///   Windows, échec explicite ([`Msg::BackendNeedsWindows`]).
///
/// `device` n'a d'effet que sur le backend J2534 réel : le simulateur l'ignore.
fn open_link(backend: Backend, device: Option<&str>) -> AnyResult<Box<dyn CanLink>> {
    match backend {
        Backend::Mock => {
            // Le mock n'a pas d'adaptateur à choisir : --device est sans effet.
            let _ = device;
            Ok(Box::new(MockLink::saab_93()))
        }
        #[cfg(windows)]
        Backend::J2534 => Ok(Box::new(J2534Link::new(DllPassThru::from_registry(
            device,
        )?))),
        #[cfg(not(windows))]
        Backend::J2534 => Err(Box::new(Msg::BackendNeedsWindows)),
    }
}

/// Étiquette texte du backend pour les en-têtes des commandes (FR/EN via le
/// catalogue). Évite les en-têtes qui mentent : sur `--backend j2534`, l'outil
/// dit « boîtier J2534 », pas « backend simulé ».
fn backend_desc(backend: Backend) -> String {
    match backend {
        Backend::Mock => Msg::BackendDescMock,
        Backend::J2534 => Msg::BackendDescJ2534,
    }
    .to_string()
}

fn run(p: Parsed) -> AnyResult<ExitCode> {
    match p.cmd {
        Cmd::Help => {
            println!("{}", Msg::Usage);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Version => {
            println!(
                "{}",
                Msg::VersionLine {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }
            );
            Ok(ExitCode::SUCCESS)
        }
        // Les lectures réussissent dès qu'elles s'exécutent (l'information EST
        // le résultat) : SUCCESS, sauf erreur propagée.
        Cmd::Scan => run_scan(p.backend, p.device.as_deref(), p.json).map(|()| ExitCode::SUCCESS),
        Cmd::Identify(module) => {
            run_identify(p.backend, p.device.as_deref(), p.json, module).map(|()| ExitCode::SUCCESS)
        }
        Cmd::Dtc => run_dtc(p.backend, p.device.as_deref(), p.json).map(|()| ExitCode::SUCCESS),
        Cmd::Obd => run_obd(p.backend, p.device.as_deref(), p.json).map(|()| ExitCode::SUCCESS),
        Cmd::BringUp => {
            run_bringup(p.backend, p.device.as_deref(), p.json).map(|()| ExitCode::SUCCESS)
        }
        // Lecture du registre uniquement : aucun lien transport ouvert.
        Cmd::ListDevices => run_list_devices(p.json).map(|()| ExitCode::SUCCESS),
        // L'écriture porte son propre code de sortie (l'action a-t-elle eu lieu ?).
        Cmd::ClearDtc(module) => {
            run_clear_dtc(p.backend, p.device.as_deref(), p.json, module, p.confirm)
        }
    }
}

fn run_scan(backend: Backend, device: Option<&str>, json: bool) -> AnyResult<()> {
    let mut link = open_link(backend, device)?;
    let inv = inventory::saab_93();
    if json {
        let report = scan(&mut *link, &inv, &mut ());
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!(
        "{}",
        Msg::ScanHeader {
            backend: backend_desc(backend)
        }
    );
    let report = scan(&mut *link, &inv, &mut CliSink);
    print_scan_summary(&report, inv.len());
    Ok(())
}

fn print_scan_summary(report: &ScanReport, total: usize) {
    let present = report.present().count();
    if present == 0 {
        println!("{}", Msg::ScanNonePresent);
    }
    println!("{}", Msg::ScanSummary { present, total });
}

fn run_identify(
    backend: Backend,
    device: Option<&str>,
    json: bool,
    module: Option<String>,
) -> AnyResult<()> {
    let mut link = open_link(backend, device)?;
    let inv = inventory::saab_93();
    let targets = match module {
        Some(name) => vec![find_module(&inv, &name)?],
        // Sans argument : les modules présents d'un balayage (silencieux).
        None => scan(&mut *link, &inv, &mut ())
            .present()
            .cloned()
            .collect::<Vec<_>>(),
    };

    if json {
        let ids: Vec<ModuleIdentity> = targets
            .iter()
            .map(|m| identify(&mut *link, m, &mut ()))
            .collect();
        println!("{}", serde_json::to_string_pretty(&ids)?);
        return Ok(());
    }

    println!("{}", Msg::IdentifyHeader);
    if targets.is_empty() {
        println!("{}", Msg::ScanNonePresent);
    }
    for m in &targets {
        identify(&mut *link, m, &mut CliSink);
    }
    Ok(())
}

fn run_dtc(backend: Backend, device: Option<&str>, json: bool) -> AnyResult<()> {
    let mut link = open_link(backend, device)?;
    let inv = inventory::saab_93();
    let present: Vec<ModuleInfo> = scan(&mut *link, &inv, &mut ()).present().cloned().collect();

    if json {
        let reports: Vec<DtcReport> = present
            .iter()
            .map(|m| read_dtcs(&mut *link, m, &mut ()))
            .collect();
        println!("{}", serde_json::to_string_pretty(&reports)?);
        return Ok(());
    }

    println!("{}", Msg::DtcHeader);
    if present.is_empty() {
        println!("{}", Msg::ScanNonePresent);
    }
    for m in &present {
        read_dtcs(&mut *link, m, &mut CliSink);
    }
    Ok(())
}

/// Commande `obd` : lectures OBD-II (SAE J1979, lecture seule) de l'ECM via
/// `sk_obd::ObdClient` sur le backend simulé. Contrairement à scan/identify/dtc
/// (qui passent par `sk-session` et ouvrent leurs bus eux-mêmes), on parle ici
/// directement l'ISO-TP : il faut donc ouvrir le P-bus. Aucun mode à effet
/// (pas de 0x04), uniquement des lectures.
fn run_obd(backend: Backend, device: Option<&str>, json: bool) -> AnyResult<()> {
    let mut link = open_link(backend, device)?;
    let readout = read_obd(&mut *link)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&obd_json(&readout))?);
        return Ok(());
    }
    println!(
        "{}",
        Msg::ObdHeader {
            backend: backend_desc(backend)
        }
    );
    print_obd(&readout);
    Ok(())
}

/// Relevé OBD-II (SAE J1979, **lecture seule**) de l'ECM : régime, vitesse,
/// température liquide, défauts stockés et VIN. Factorisé pour que `obd` et la
/// mise en route `bringup` partagent exactement la même lecture et le même
/// affichage (aucun mode à effet : pas de 0x04).
struct ObdReadout {
    rpm: CurrentData,
    speed: CurrentData,
    coolant: CurrentData,
    stored: DtcList,
    vin: String,
}

/// Lit l'ECM en OBD-II sur le P-bus. Contrairement à scan/identify/dtc (qui
/// passent par `sk-session` et ouvrent leurs bus eux-mêmes), on parle ici
/// directement l'ISO-TP : il faut donc ouvrir le P-bus.
fn read_obd(link: &mut dyn CanLink) -> AnyResult<ObdReadout> {
    link.open(Bus::P)?;
    let chan = IsoTpChannel::new(link, addr::ecm(Bus::P));
    let mut client = ObdClient::new(chan);
    Ok(ObdReadout {
        rpm: client.read_current_data(pid::ENGINE_RPM)?,
        speed: client.read_current_data(pid::VEHICLE_SPEED)?,
        coolant: client.read_current_data(pid::ENGINE_COOLANT_TEMP)?,
        stored: client.read_stored_dtcs()?,
        vin: client.read_vin()?,
    })
}

/// Vue JSON d'un relevé OBD-II (forme partagée par `obd` et `bringup`).
fn obd_json(r: &ObdReadout) -> serde_json::Value {
    let dtcs: Vec<serde_json::Value> = r
        .stored
        .dtcs
        .iter()
        .map(|d| serde_json::json!({ "code": d.code(), "raw": d.raw_hex() }))
        .collect();
    serde_json::json!({
        "engine_rpm": rpm_of(&r.rpm),
        "vehicle_speed_kmh": speed_of(&r.speed),
        "coolant_temp_c": coolant_of(&r.coolant),
        "stored_dtc_count": r.stored.reported_count,
        "stored_dtcs": dtcs,
        "vin": r.vin,
    })
}

/// Affichage texte d'un relevé OBD-II (sans en-tête : l'appelant choisit sa
/// propre ligne d'en-tête — `Msg::ObdHeader` pour `obd`, une section pour
/// `bringup`).
fn print_obd(r: &ObdReadout) {
    println!(
        "{}",
        Msg::ObdRpm {
            rpm: rpm_of(&r.rpm).map_or_else(|| join_hex(&r.rpm.raw), |v| format!("{v:.0}")),
        }
    );
    println!(
        "{}",
        Msg::ObdSpeed {
            speed: speed_of(&r.speed).map_or_else(|| join_hex(&r.speed.raw), |v| v.to_string()),
        }
    );
    println!(
        "{}",
        Msg::ObdCoolant {
            temp: coolant_of(&r.coolant)
                .map_or_else(|| join_hex(&r.coolant.raw), |v| v.to_string()),
        }
    );
    if r.stored.dtcs.is_empty() {
        println!("{}", Msg::ObdDtcNone);
    } else {
        println!(
            "{}",
            Msg::ObdDtcHeader {
                n: r.stored.dtcs.len()
            }
        );
        for d in &r.stored.dtcs {
            println!(
                "{}",
                Msg::ObdDtcItem {
                    code: d.code(),
                    raw: d.raw_hex(),
                }
            );
        }
    }
    println!("{}", Msg::ObdVin { vin: r.vin.clone() });
}

/// Commande `bringup` : séquence de **mise en route** en **lecture seule** d'un
/// bloc. Enchaîne le diagnostic `sk-session` (balayage puis identification et
/// défauts des modules présents) via `sk_session::bring_up`, puis le relevé
/// OBD-II de l'ECM — en réutilisant exactement la lecture/l'affichage de `obd`.
///
/// **N'écrit jamais** : jamais de `backup_and_clear`, jamais d'accès sécurité
/// 0x27. L'effacement des défauts reste la commande séparée `clear-dtc`
/// (sous `--confirm` + garde) ; l'accès sécurité n'est pas dans la mise en
/// route (CLAUDE.md, docs/SECURITY-ACCESS.md).
fn run_bringup(backend: Backend, device: Option<&str>, json: bool) -> AnyResult<()> {
    let mut link = open_link(backend, device)?;
    let inv = inventory::saab_93();

    if json {
        // Sink muet : en JSON, on sérialise le résultat agrégé final. Une
        // lecture OBD en échec ne doit PAS avorter la mise en route (le
        // balayage modules a réussi) : on la rapporte comme un champ d'erreur
        // plutôt que de propager, pour que l'agrégat soit toujours émis.
        let modules = sk_session::bring_up(&mut *link, &inv, &mut ());
        let obd = match read_obd(&mut *link) {
            Ok(r) => obd_json(&r),
            Err(e) => serde_json::json!({ "error": e.to_string() }),
        };
        let report = serde_json::json!({
            "modules": modules,
            "obd": obd,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!(
        "{}",
        Msg::BringUpHeader {
            backend: backend_desc(backend)
        }
    );
    println!("{}", Msg::BringUpModulesSection);
    // Les événements (présence, VIN, défauts) sont imprimés par le CliSink,
    // comme pour scan/identify/dtc ; on ajoute le résumé de balayage en fin de
    // section, comme la commande `scan`.
    let modules = sk_session::bring_up(&mut *link, &inv, &mut CliSink);
    print_scan_summary(&modules.scan, inv.len());
    println!("{}", Msg::BringUpObdSection);
    // Une mise en route « balaie toute la surface » : un échec OBD est rapporté,
    // il n'avorte pas la commande (contrairement à la commande `obd` autonome).
    match read_obd(&mut *link) {
        Ok(obd) => print_obd(&obd),
        Err(e) => println!("{}", Msg::BringUpObdError { e: e.to_string() }),
    }
    Ok(())
}

/// Commande `list-devices` : liste les adaptateurs J2534 déclarés dans le
/// registre Windows (clé `PassThruSupport.04.04`), en **lecture seule** — aucun
/// dialogue avec un calculateur, aucun lien transport ouvert. Chaque entrée
/// affiche le nom et le chemin de la DLL. Le nom sert à `--device`.
///
/// L'énumération vit dans `sk-transport` ([`installed_devices`]) : sous Windows
/// elle lit le registre (liste vide si aucun pilote installé) ; ailleurs elle
/// rend une liste vide (pas de registre J2534). Une erreur d'énumération est
/// propagée proprement (message via `Msg::ErrorPrefix` dans `main`), jamais une
/// panique.
fn run_list_devices(json: bool) -> AnyResult<()> {
    let devices = installed_devices()?;

    if json {
        let items: Vec<serde_json::Value> = devices
            .iter()
            .map(|d| serde_json::json!({ "name": d.name, "function_library": d.function_library }))
            .collect();
        println!("{}", serde_json::to_string_pretty(&items)?);
        return Ok(());
    }

    if devices.is_empty() {
        println!("{}", Msg::ListDevicesNone);
        return Ok(());
    }
    println!("{}", Msg::ListDevicesHeader);
    for d in &devices {
        println!(
            "{}",
            Msg::ListDevicesItem {
                name: d.name.clone(),
                library: d.function_library.clone(),
            }
        );
    }
    Ok(())
}

/// Adaptateurs J2534 installés. Sous Windows, délègue à
/// `sk_transport::enumerate_installed` (lecture du registre). Hors Windows, la
/// fonction d'énumération n'existe pas (types DLL gated) : on rend une liste
/// vide, `list-devices` affiche alors « aucun adaptateur détecté ».
#[cfg(windows)]
fn installed_devices() -> AnyResult<Vec<sk_transport::J2534Device>> {
    Ok(sk_transport::enumerate_installed()?)
}

#[cfg(not(windows))]
fn installed_devices() -> AnyResult<Vec<sk_transport::J2534Device>> {
    Ok(Vec::new())
}

/// Commande `clear-dtc` : efface les défauts d'un module (ECM par défaut).
///
/// **Écriture confirmée.** Sans `--confirm`, c'est une **simulation** : on lit
/// (lecture seule) les défauts qui *seraient* effacés et on s'arrête, sans rien
/// écrire (code de sortie 0). Avec `--confirm` (l'opt-in explicite), on passe par
/// `sk_write::backup_and_clear` : sauvegarde vérifiée du module, construction de
/// la `WriteGuard`, puis effacement `0x04` sous garde. Le CIM est refusé par la
/// bibliothèque (hors périmètre d'écriture v1).
/// Code de sortie d'un effacement : le contrat d'une commande d'écriture est
/// « l'action demandée a-t-elle eu lieu ? ». Succès seulement si confirmé
/// positif ; refus/NRC → non-zéro (l'action n'a pas eu lieu) ; échec →
/// code distinct (état du calculateur incertain — le plus important à signaler
/// en script).
fn clear_exit_code(status: &ClearStatus) -> ExitCode {
    match status {
        ClearStatus::Cleared { .. } => ExitCode::SUCCESS,
        ClearStatus::Negative { .. } | ClearStatus::Refused { .. } => ExitCode::from(2),
        ClearStatus::Failed { .. } => ExitCode::from(3),
    }
}

fn run_clear_dtc(
    backend: Backend,
    device: Option<&str>,
    json: bool,
    module: Option<String>,
    confirm: bool,
) -> AnyResult<ExitCode> {
    let mut link = open_link(backend, device)?;
    let inv = inventory::saab_93();
    // Sans module, on cible l'ECM (calculateur principal, présent sur le mock) :
    // jamais « tous les modules », une écriture n'est pas un balayage.
    let target = match module {
        Some(name) => find_module(&inv, &name)?,
        None => find_module(&inv, "ECM")?,
    };
    let tag = sink::module_tag(&target);

    // Simulation (aucune écriture) : montrer ce qui serait effacé, puis s'arrêter.
    if !confirm {
        let report = read_dtcs(&mut *link, &target, &mut ());
        if json {
            let v = serde_json::json!({
                "module": target.name,
                "confirmed": false,
                "wrote": false,
                "would_erase": report.outcome,
            });
            println!("{}", serde_json::to_string_pretty(&v)?);
            return Ok(ExitCode::SUCCESS);
        }
        println!("{}", Msg::ClearWarn { m: tag.clone() });
        sink::print_faults(&tag, &report.outcome, true);
        println!("{}", Msg::ClearDryRunHint);
        return Ok(ExitCode::SUCCESS);
    }

    // Confirmé : sauvegarde vérifiée → garde → effacement sous garde.
    let root = Path::new(DEFAULT_DIR);
    let now = SystemTime::now();
    let version = env!("CARGO_PKG_VERSION");

    if json {
        let report = backup_and_clear(
            &mut *link,
            &target,
            root,
            GuardPolicy::default(),
            now,
            version,
            &mut (),
        )
        .map_err(|e| Msg::ClearWriteError { e: e.to_string() })?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(clear_exit_code(&report.status));
    }

    println!("{}", Msg::ClearWarn { m: tag.clone() });
    let mut write_sink = CliWriteSink { tag: tag.clone() };
    let report = backup_and_clear(
        &mut *link,
        &target,
        root,
        GuardPolicy::default(),
        now,
        version,
        &mut write_sink,
    )
    .map_err(|e| Msg::ClearWriteError { e: e.to_string() })?;
    print_clear_outcome(&tag, &report.status);
    Ok(clear_exit_code(&report.status))
}

/// Imprime l'issue finale d'un effacement depuis le rapport.
fn print_clear_outcome(tag: &str, status: &ClearStatus) {
    match status {
        ClearStatus::Cleared { .. } => {
            println!("{}", Msg::ClearDone { m: tag.to_string() });
        }
        ClearStatus::Negative { nrc, nrc_name, .. } => {
            println!(
                "{}",
                Msg::ClearNegative {
                    m: tag.to_string(),
                    nrc: *nrc,
                    name: (*nrc_name).to_string(),
                }
            );
        }
        ClearStatus::Failed { error, .. } => {
            println!(
                "{}",
                Msg::ClearFailed {
                    m: tag.to_string(),
                    e: error.clone(),
                }
            );
        }
        ClearStatus::Refused { reason } => {
            println!(
                "{}",
                Msg::ClearRefused {
                    m: tag.to_string(),
                    e: reason.clone(),
                }
            );
        }
    }
}

/// Régime (PID 0x0C) décodé, ou `None` si la crate n'a pas reconnu la valeur.
fn rpm_of(cd: &CurrentData) -> Option<f32> {
    match cd.value {
        PidValue::EngineRpm(v) => Some(v),
        _ => None,
    }
}

/// Vitesse (PID 0x0D) décodée en km/h, ou `None`.
fn speed_of(cd: &CurrentData) -> Option<u8> {
    match cd.value {
        PidValue::VehicleSpeedKmh(v) => Some(v),
        _ => None,
    }
}

/// Température du liquide (PID 0x05) décodée en °C, ou `None`.
fn coolant_of(cd: &CurrentData) -> Option<i16> {
    match cd.value {
        PidValue::CoolantTempC(v) => Some(v),
        _ => None,
    }
}

/// Octets bruts en hexadécimal espacé (`1A F8`) : repli d'affichage si un PID
/// n'a pas été décodé en valeur typée (jeton neutre, hors catalogue).
fn join_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Trouve un module de l'inventaire par son nom court (ECM, TCM, CIM, UEC,
/// REC), sans tenir compte de la casse.
fn find_module(inv: &[ModuleInfo], name: &str) -> Result<ModuleInfo, Msg> {
    inv.iter()
        .find(|m| m.name.eq_ignore_ascii_case(name))
        .cloned()
        .ok_or_else(|| Msg::UnknownModule {
            name: name.to_string(),
            known: inv.iter().map(|m| m.name).collect::<Vec<_>>().join(", "),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_scan() {
        let p = parse(&a(&["scan"])).unwrap();
        assert_eq!(p.cmd, Cmd::Scan);
        assert!(!p.json);
        assert_eq!(p.backend, Backend::Mock);
    }

    #[test]
    fn parses_obd() {
        let p = parse(&a(&["obd"])).unwrap();
        assert_eq!(p.cmd, Cmd::Obd);
        assert!(matches!(
            parse(&a(&["obd", "extra"])),
            Err(Msg::TooManyArgs { .. })
        ));
    }

    #[test]
    fn parses_bringup() {
        let p = parse(&a(&["bringup"])).unwrap();
        assert_eq!(p.cmd, Cmd::BringUp);
        assert!(matches!(
            parse(&a(&["bringup", "extra"])),
            Err(Msg::TooManyArgs { .. })
        ));
    }

    #[test]
    fn json_flag_anywhere() {
        assert!(parse(&a(&["--json", "scan"])).unwrap().json);
        assert!(parse(&a(&["scan", "--json"])).unwrap().json);
    }

    #[test]
    fn parses_clear_dtc_and_confirm() {
        // Par défaut : pas d'écriture (confirm absent).
        let p = parse(&a(&["clear-dtc"])).unwrap();
        assert_eq!(p.cmd, Cmd::ClearDtc(None));
        assert!(!p.confirm);
        // Module ciblé.
        assert_eq!(
            parse(&a(&["clear-dtc", "ECM"])).unwrap().cmd,
            Cmd::ClearDtc(Some("ECM".to_string()))
        );
        // --confirm reconnu n'importe où ; opt-in d'écriture.
        assert!(parse(&a(&["clear-dtc", "--confirm"])).unwrap().confirm);
        assert!(
            parse(&a(&["--confirm", "clear-dtc", "ECM"]))
                .unwrap()
                .confirm
        );
        // Trop d'arguments.
        assert!(matches!(
            parse(&a(&["clear-dtc", "ECM", "extra"])),
            Err(Msg::TooManyArgs { .. })
        ));
    }

    #[test]
    fn identify_with_and_without_module() {
        assert_eq!(
            parse(&a(&["identify", "ECM"])).unwrap().cmd,
            Cmd::Identify(Some("ECM".to_string()))
        );
        assert_eq!(parse(&a(&["identify"])).unwrap().cmd, Cmd::Identify(None));
    }

    #[test]
    fn lang_and_backend_values_are_consumed_not_positional() {
        // --lang fr et --backend mock ne doivent pas être pris pour la commande.
        let p = parse(&a(&["--lang", "fr", "--backend", "mock", "dtc"])).unwrap();
        assert_eq!(p.cmd, Cmd::Dtc);
    }

    #[test]
    fn double_dash_ends_options() {
        // Tout ce qui suit `--` est positionnel.
        assert_eq!(parse(&a(&["--", "scan"])).unwrap().cmd, Cmd::Scan);
        assert_eq!(
            parse(&a(&["identify", "--", "ECM"])).unwrap().cmd,
            Cmd::Identify(Some("ECM".to_string()))
        );
        // Un drapeau placé avant `--` reste un drapeau ; après, il est littéral.
        let p = parse(&a(&["--json", "--", "scan"])).unwrap();
        assert!(p.json);
        assert_eq!(p.cmd, Cmd::Scan);
        assert!(matches!(
            parse(&a(&["--", "--json"])),
            Err(Msg::UnknownCommand { .. })
        ));
    }

    #[test]
    fn option_valued_flag_does_not_swallow_next_option() {
        // `--lang --json` ne doit pas avaler `--json` : valeur manquante.
        assert!(matches!(
            parse(&a(&["--lang", "--json", "scan"])),
            Err(Msg::MissingValue { .. })
        ));
        assert!(matches!(
            parse(&a(&["--backend", "--json", "scan"])),
            Err(Msg::MissingValue { .. })
        ));
    }

    #[test]
    fn help_and_version_short_circuit() {
        assert_eq!(parse(&a(&["--help"])).unwrap().cmd, Cmd::Help);
        assert_eq!(parse(&a(&["-V"])).unwrap().cmd, Cmd::Version);
        assert_eq!(parse(&a(&["help"])).unwrap().cmd, Cmd::Help);
        // --version court-circuite même sans commande valide.
        assert_eq!(
            parse(&a(&["--version", "bogus"])).unwrap().cmd,
            Cmd::Version
        );
    }

    #[test]
    fn errors() {
        assert_eq!(parse(&a(&[])), Err(Msg::NoCommand));
        assert!(matches!(
            parse(&a(&["wat"])),
            Err(Msg::UnknownCommand { .. })
        ));
        assert!(matches!(
            parse(&a(&["--nope", "scan"])),
            Err(Msg::UnknownOption { .. })
        ));
        assert!(matches!(
            parse(&a(&["--backend"])),
            Err(Msg::MissingValue { .. })
        ));
        assert!(matches!(
            parse(&a(&["scan", "extra"])),
            Err(Msg::TooManyArgs { .. })
        ));
        assert!(matches!(
            parse(&a(&["identify", "ECM", "extra"])),
            Err(Msg::TooManyArgs { .. })
        ));
    }

    #[test]
    fn backend_selection() {
        // j2534 est accepté au parsing (la disponibilité réelle est vérifiée à
        // l'ouverture, pas ici) ; mock et l'absence donnent le défaut Mock.
        assert_eq!(
            parse(&a(&["--backend", "j2534", "scan"])).unwrap().backend,
            Backend::J2534
        );
        assert_eq!(
            parse(&a(&["--backend=j2534", "scan"])).unwrap().backend,
            Backend::J2534
        );
        assert_eq!(
            parse(&a(&["--backend", "mock", "scan"])).unwrap().backend,
            Backend::Mock
        );
        assert_eq!(parse(&a(&["scan"])).unwrap().backend, Backend::Mock);
        // Tout autre nom reste refusé.
        assert!(matches!(
            parse(&a(&["--backend=foo", "scan"])),
            Err(Msg::BackendUnavailable { .. })
        ));
    }

    #[test]
    fn device_option() {
        // Forme accolée et séparée, reconnue n'importe où.
        assert_eq!(
            parse(&a(&["--device", "Tech2", "scan"])).unwrap().device,
            Some("Tech2".to_string())
        );
        assert_eq!(
            parse(&a(&["scan", "--device=Tech2"])).unwrap().device,
            Some("Tech2".to_string())
        );
        // Absente par défaut.
        assert_eq!(parse(&a(&["scan"])).unwrap().device, None);
        // Valeur manquante, et jeton qui ressemble à une option (comme --lang).
        assert!(matches!(
            parse(&a(&["--device"])),
            Err(Msg::MissingValue { .. })
        ));
        assert!(matches!(
            parse(&a(&["--device", "--json", "scan"])),
            Err(Msg::MissingValue { .. })
        ));
        // Un jeton ressemblant à une sous-commande juste après --device est pris
        // comme sa VALEUR, pas comme la commande (verrouille le point 1).
        let p = parse(&a(&["--device", "scan", "dtc"])).unwrap();
        assert_eq!(p.device, Some("scan".to_string()));
        assert_eq!(p.cmd, Cmd::Dtc);
    }

    #[test]
    fn list_devices_command() {
        assert_eq!(parse(&a(&["list-devices"])).unwrap().cmd, Cmd::ListDevices);
        assert!(matches!(
            parse(&a(&["list-devices", "extra"])),
            Err(Msg::TooManyArgs { .. })
        ));
    }

    #[test]
    fn lang_arg_extraction() {
        assert_eq!(lang_arg_from(&a(&["--lang", "fr", "scan"])), Some(Lang::Fr));
        assert_eq!(lang_arg_from(&a(&["scan", "--lang=en"])), Some(Lang::En));
        assert_eq!(lang_arg_from(&a(&["--lang", "de"])), None);
        assert_eq!(lang_arg_from(&a(&["scan"])), None);
    }

    #[test]
    fn find_module_is_case_insensitive() {
        let inv = inventory::saab_93();
        assert!(find_module(&inv, "ecm").is_ok());
        assert!(find_module(&inv, "UEC").is_ok());
        assert!(matches!(
            find_module(&inv, "zzz"),
            Err(Msg::UnknownModule { .. })
        ));
    }
}
