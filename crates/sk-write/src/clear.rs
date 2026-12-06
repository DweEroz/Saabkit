// SPDX-License-Identifier: AGPL-3.0-only
//! Effacement des défauts (DTC) **sous garde** : la première écriture du
//! projet, et le lieu où la règle « lecture seule par défaut, écriture
//! seulement sous garde explicite + sauvegarde vérifiée » devient réelle
//! (CLAUDE.md ; docs/SECURITY-ACCESS.md : l'effacement des défauts n'exige
//! **pas** l'accès sécurité 0x27).
//!
//! # Garantie par le type : pas de garde → pas d'écriture
//!
//! [`clear_stored_dtcs`] exige une [`WriteGuard`] **par paramètre** (pas un
//! booléen optionnel). Une `WriteGuard` ne peut être obtenue que par les
//! constructeurs vérifiés de `sk-coding` (sauvegarde présente, intègre,
//! relue depuis le calculateur, récente) : il n'existe aucun moyen d'en
//! fabriquer une sans ces contrôles. Appeler l'effacement sans garde ne
//! compile donc pas.
//!
//! # Ordre strict de l'orchestration
//!
//! 1. **lire les DTC actuels** (trace de ce qui est effacé, dans le rapport) ;
//! 2. **annoncer l'écriture sur la garde** ([`WriteGuard::announce`], qui
//!    revérifie la garde sur le lot tel qu'il est sur le disque) — un refus
//!    ici arrête tout, **rien n'est émis** ;
//! 3. **émettre l'effacement** (`0x04`) via [`GmlanClient::request`] ;
//! 4. **vérifier la réponse** et **enregistrer l'issue** sur la garde
//!    ([`WriteGuard::finish_with`]).
//!
//! # Périmètre
//!
//! Seul l'effacement des DTC est émis ici. Aucune autre écriture (`0x3B`,
//! `0xAE`, `0x27`, `0x34`/`0x36`, VIN, codage). Le **CIM**, l'antidémarrage et
//! les clés ne sont **jamais ciblés en écriture** (risque de briquage,
//! docs/SECURITY-ACCESS.md) : [`backup_and_clear`] refuse le CIM.

use crate::reader::{identity_snapshot_job, GmlanEcuReader};
use crate::service::{parse_clear_response, request_clear_diagnostic_information};
use sk_coding::backup::{BackupError, Bundle, NewBundle};
use sk_coding::guard::{GuardPolicy, Refusal, WriteGuard};
use sk_gmlan::dtc::GmlanDtc;
use sk_gmlan::{GmlanClient, GmlanError};
use sk_session::inventory::{ModuleId, ModuleInfo};
use sk_session::{DtcView, FaultOutcome, DTC_STATUS_ALL};
use sk_transport::{CanLink, IsoTpChannel};
use std::fmt;
use std::path::Path;
use std::time::SystemTime;

/// Intention inscrite dans le manifeste du lot lors de l'annonce de l'écriture.
const CLEAR_INTENT: &str = "clear diagnostic information (GMLAN 0x04)";

// ----------------------------------------------------------------------------
// Événements (un Sink, pas de println! dans la lib)
// ----------------------------------------------------------------------------

/// Ce qui se produit pendant un effacement gardé. Le binaire met en forme
/// depuis son catalogue FR/EN ; la bibliothèque n'imprime rien.
#[derive(Debug)]
pub enum WriteEvent<'a> {
    /// Un lot de sauvegarde vérifié est prêt (son identifiant de dossier).
    BackupReady { bundle: &'a str },
    /// Les DTC lus avant l'effacement (ce qui va être effacé).
    FaultsBeforeClear(&'a FaultOutcome),
    /// L'écriture a été annoncée sur la garde (identifiant interne).
    WriteAnnounced { id: u32 },
    /// La requête d'effacement va être émise vers le calculateur.
    Emitting,
    /// Issue finale de l'effacement.
    Finished(&'a ClearStatus),
}

/// Reçoit les [`WriteEvent`] d'un effacement. `()` ignore tout.
pub trait WriteSink {
    fn emit(&mut self, ev: WriteEvent<'_>);
}

impl WriteSink for () {
    fn emit(&mut self, _ev: WriteEvent<'_>) {}
}

// ----------------------------------------------------------------------------
// Rapport
// ----------------------------------------------------------------------------

/// Issue de l'effacement, pour le rapport.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ClearStatus {
    /// Réponse positive (`0x44`) : les défauts ont été effacés.
    Cleared { write_id: u32 },
    /// Le calculateur a refusé par un NRC (p. ex. conditionsNotCorrect).
    Negative {
        write_id: u32,
        nrc: u8,
        nrc_name: &'static str,
    },
    /// Échec de transport/protocole (muet, réponse inattendue/tronquée) :
    /// l'effacement a peut-être été reçu, l'état du calculateur est incertain.
    Failed { write_id: u32, error: String },
    /// La garde a refusé l'annonce de l'écriture : **rien n'a été émis**.
    Refused { reason: String },
}

impl ClearStatus {
    /// Vrai si l'effacement a été confirmé positif par le calculateur.
    pub fn is_cleared(&self) -> bool {
        matches!(self, ClearStatus::Cleared { .. })
    }

    /// Vrai si une requête d'effacement a réellement été émise sur le bus.
    pub fn was_emitted(&self) -> bool {
        !matches!(self, ClearStatus::Refused { .. })
    }
}

impl fmt::Display for ClearStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClearStatus::Cleared { write_id } => write!(f, "cleared (write {write_id})"),
            ClearStatus::Negative {
                write_id,
                nrc,
                nrc_name,
            } => write!(f, "negative {nrc:#04x} {nrc_name} (write {write_id})"),
            ClearStatus::Failed { write_id, error } => {
                write!(f, "failed (write {write_id}): {error}")
            }
            ClearStatus::Refused { reason } => write!(f, "refused: {reason}"),
        }
    }
}

/// Vue sérialisable d'un DTC (forme décodée + octets bruts), réutilisée de
/// `sk-session` pour que le rapport JSON montre les codes lisibles et non
/// l'entier brut d'un newtype.
fn dtc_views(dtcs: &[GmlanDtc]) -> Vec<DtcView> {
    dtcs.iter().map(DtcView::from).collect()
}

/// Rapport d'un effacement des défauts d'un module.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ClearReport {
    /// Nom court du module ciblé (ECM, TCM, UEC, REC).
    pub module: &'static str,
    /// Octet identifiant le lot de sauvegarde du module (voir [`backup_id`]).
    pub ecu: u8,
    /// Identifiant du lot de sauvegarde ayant servi de garde, s'il y en a un.
    pub backup: Option<String>,
    /// Les DTC lus **avant** l'effacement : trace de ce qui est effacé.
    pub faults_before: FaultOutcome,
    /// Les DTC lus avant effacement, en forme décodée (vide si lecture `0xA9`
    /// non gérée ou en échec) — projection pratique de `faults_before`.
    pub faults_before_decoded: Vec<DtcView>,
    pub status: ClearStatus,
}

// ----------------------------------------------------------------------------
// Identifiant de lot par module
// ----------------------------------------------------------------------------

// ----------------------------------------------------------------------------
// Périmètre d'écriture (liste blanche exhaustive)
// ----------------------------------------------------------------------------

/// Modules autorisés en **écriture** (effacement DTC) en v1.
///
/// Liste **blanche exhaustive** : le `match` ne porte pas de bras `_`, donc
/// l'ajout d'une future variante `ModuleId` (module antidémarrage dédié, SRS,
/// EPS…) **cassera la compilation ici** et forcera une décision consciente,
/// plutôt que de rendre ce module écrivable par défaut. Le CIM (passerelle /
/// antidémarrage / clés) n'est jamais autorisé (risque de briquage,
/// docs/SECURITY-ACCESS.md).
fn write_allowed(id: ModuleId) -> bool {
    match id {
        ModuleId::Ecm | ModuleId::Tcm | ModuleId::Uec | ModuleId::Rec => true,
        ModuleId::Cim => false,
    }
}

/// Octet identifiant le lot de sauvegarde d'un module, dérivé de l'octet de
/// poids faible de son identifiant CAN de réponse physique (ECM 0x7E8 → 0xE8,
/// UEC 0x64F → 0x4F…).
///
/// **Ce n'est pas une adresse de diagnostic** : juste une étiquette stable et
/// distincte par module pour nommer/retrouver le lot (le type `ecu: u8` de
/// `sk-coding`, hérité de bimmerkit, attend un octet). Convention propre à
/// saabkit, non issue d'une source GM.
pub fn backup_id(module: &ModuleInfo) -> u8 {
    (module.response & 0xFF) as u8
}

// ----------------------------------------------------------------------------
// Erreurs de l'orchestration de bout en bout
// ----------------------------------------------------------------------------

/// Erreur empêchant d'**atteindre** l'effacement (avant toute émission).
/// Display en anglais technique ; les binaires formulent depuis leur catalogue.
#[derive(Debug)]
pub enum WriteError {
    /// Module hors périmètre d'écriture v1 (CIM, antidémarrage, clés).
    OutOfScope { module: &'static str },
    /// Ouverture du bus / transport impossible.
    Transport(String),
    /// La sauvegarde préalable n'a pas pu être créée ou vérifiée.
    Backup(BackupError),
    /// La garde a refusé (sauvegarde absente, non vérifiée, périmée…).
    Guard(Refusal),
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteError::OutOfScope { module } => {
                write!(f, "{module} is out of write scope (v1): no write allowed")
            }
            WriteError::Transport(e) => write!(f, "transport: {e}"),
            WriteError::Backup(e) => write!(f, "backup: {e}"),
            WriteError::Guard(r) => write!(f, "guard: {r}"),
        }
    }
}

impl std::error::Error for WriteError {}

// ----------------------------------------------------------------------------
// Orchestration gardée (garde déjà obtenue)
// ----------------------------------------------------------------------------

/// Efface les défauts du module décrit par la garde, **sous cette garde**.
///
/// Ordre strict (voir l'en-tête du module) : lire les DTC → annoncer l'écriture
/// sur la garde → émettre `0x04` → vérifier et enregistrer l'issue. Si
/// l'annonce est refusée, **rien n'est émis** et le rapport porte
/// [`ClearStatus::Refused`]. Ne panique jamais ; une réponse négative,
/// tronquée ou absente est captée dans le rapport.
///
/// `client` doit déjà adresser le bon module (canal physique ouvert) et viser
/// le même calculateur que la garde.
pub fn clear_stored_dtcs<L: CanLink + ?Sized>(
    client: &mut GmlanClient<'_, L>,
    guard: &mut WriteGuard,
    module: &ModuleInfo,
    now: SystemTime,
    sink: &mut impl WriteSink,
) -> ClearReport {
    let ecu = guard.bundle().manifest.ecu;
    let backup = Some(guard.bundle().id());

    // Défense en profondeur : on refuse le hors-périmètre **ici aussi**, dans
    // la primitive d'émission elle-même — pas seulement dans `backup_and_clear`.
    // Un appelant direct (futur sk-gui…) ne peut donc pas effacer un module
    // interdit (CIM) même en fournissant une garde valide. Refus immédiat,
    // avant toute lecture ou émission sur le bus.
    if !write_allowed(module.id) {
        let status = ClearStatus::Refused {
            reason: format!("{} is out of write scope (v1)", module.name),
        };
        sink.emit(WriteEvent::Finished(&status));
        return ClearReport {
            module: module.name,
            ecu,
            backup,
            faults_before: FaultOutcome::Failed {
                error: "not read: module out of write scope".to_string(),
            },
            faults_before_decoded: Vec::new(),
            status,
        };
    }

    // 1. Lire les DTC actuels (trace de ce qui sera effacé).
    let faults_before = read_faults(client);
    sink.emit(WriteEvent::FaultsBeforeClear(&faults_before));
    let faults_before_decoded = match &faults_before {
        FaultOutcome::Dtcs { dtcs, .. } => dtc_views(dtcs),
        _ => Vec::new(),
    };

    let report = |status| ClearReport {
        module: module.name,
        ecu,
        backup: backup.clone(),
        faults_before: faults_before.clone(),
        faults_before_decoded: faults_before_decoded.clone(),
        status,
    };

    // 2. Annoncer l'écriture : revérifie la garde sur le disque. Un refus
    //    arrête tout, avant toute émission sur le bus.
    let id = match guard.announce(CLEAR_INTENT, now) {
        Ok(id) => id,
        Err(r) => {
            let status = ClearStatus::Refused {
                reason: r.to_string(),
            };
            sink.emit(WriteEvent::Finished(&status));
            return report(status);
        }
    };
    sink.emit(WriteEvent::WriteAnnounced { id });

    // 3. Émettre l'effacement.
    sink.emit(WriteEvent::Emitting);
    let status = match client.request(&request_clear_diagnostic_information()) {
        Ok(resp) => match parse_clear_response(&resp) {
            Ok(()) => ClearStatus::Cleared { write_id: id },
            Err(GmlanError::Negative { nrc, .. }) => ClearStatus::Negative {
                write_id: id,
                nrc: nrc.code(),
                nrc_name: nrc.name(),
            },
            Err(e) => ClearStatus::Failed {
                write_id: id,
                error: e.to_string(),
            },
        },
        Err(e) => ClearStatus::Failed {
            write_id: id,
            error: e.to_string(),
        },
    };

    // 4. Enregistrer l'issue sur la garde. Une requête a été émise : l'issue
    //    n'est jamais `Abandoned` (qui rouvrirait la garde sans relecture),
    //    mais `Done` si positive, sinon `Failed` (état incertain).
    let write_status = if status.is_cleared() {
        sk_coding::backup::WriteStatus::Done
    } else {
        sk_coding::backup::WriteStatus::Failed
    };
    // L'échec d'enregistrement (lot endommagé entre-temps) ne doit pas masquer
    // l'issue réelle de l'effacement : on l'annexe au texte d'issue.
    let outcome = match guard.finish_with(id, write_status, &status.to_string()) {
        Ok(_) => status,
        Err(e) => match status {
            ClearStatus::Cleared { write_id } | ClearStatus::Negative { write_id, .. } => {
                ClearStatus::Failed {
                    write_id,
                    error: format!("{status}; outcome not recorded: {e}"),
                }
            }
            other => other,
        },
    };
    sink.emit(WriteEvent::Finished(&outcome));
    report(outcome)
}

/// Lit les DTC d'un module via `0xA9` et les projette dans un
/// [`FaultOutcome`] (réutilise le type de `sk-session`). Un NRC (service non
/// géré) est capté sans échec ; un module muet donne `Failed`.
fn read_faults<L: CanLink + ?Sized>(client: &mut GmlanClient<'_, L>) -> FaultOutcome {
    match client.read_dtcs(DTC_STATUS_ALL) {
        Ok(list) => FaultOutcome::Dtcs {
            subfunction: list.subfunction,
            dtcs: list.dtcs,
        },
        Err(GmlanError::Negative { nrc, .. }) => FaultOutcome::Negative {
            nrc: nrc.code(),
            nrc_name: nrc.name(),
        },
        Err(e) => FaultOutcome::Failed {
            error: e.to_string(),
        },
    }
}

// ----------------------------------------------------------------------------
// Orchestration de bout en bout (sauvegarde + garde + effacement)
// ----------------------------------------------------------------------------

/// Chaîne complète pour un binaire : **sauvegarde vérifiée → garde → effacement**.
///
/// 1. refuse les modules hors périmètre d'écriture (CIM, antidémarrage, clés) ;
/// 2. ouvre le bus et crée un lot de sauvegarde « identité » (VIN) du module,
///    relu depuis le disque puis **revérifié par relecture du calculateur** ;
/// 3. construit la [`WriteGuard`] à partir de ce lot ;
/// 4. appelle [`clear_stored_dtcs`].
///
/// L'opt-in explicite de l'appelant (p. ex. le drapeau `--confirm` du CLI) est
/// ce qui déclenche cette chaîne : sans lui, aucune sauvegarde n'est écrite et
/// aucune écriture n'est tentée.
#[allow(clippy::too_many_arguments)]
pub fn backup_and_clear<L: CanLink + ?Sized>(
    link: &mut L,
    module: &ModuleInfo,
    root: &Path,
    policy: GuardPolicy,
    now: SystemTime,
    tool_version: &str,
    sink: &mut impl WriteSink,
) -> Result<ClearReport, WriteError> {
    // 1. Périmètre : liste blanche exhaustive (jamais d'écriture vers le CIM
    //    — passerelle/antidémarrage — ni vers un module non explicitement
    //    autorisé). Refus avant toute ouverture de bus ou sauvegarde.
    if !write_allowed(module.id) {
        return Err(WriteError::OutOfScope {
            module: module.name,
        });
    }

    link.open(module.bus)
        .map_err(|e| WriteError::Transport(e.to_string()))?;
    let ecu = backup_id(module);

    // 2. Sauvegarde vérifiée (le pont relâche le lien à sa chute).
    let bundle = {
        let mut reader = GmlanEcuReader::new(link, module.bus, module.request, module.response);
        let nb = NewBundle {
            ecu,
            label: format!("before clear-dtc {}", module.name),
            tool_version: tool_version.to_string(),
            connection: Some(format!(
                "{} 0x{:03X}->0x{:03X} (mock)",
                bus_letter(module),
                module.request,
                module.response
            )),
            mask_vin: true,
            jobs: vec![identity_snapshot_job()],
        };
        let mut bundle = Bundle::create(root, &mut reader, nb, now).map_err(WriteError::Backup)?;
        bundle
            .verify(&mut reader, now)
            .map_err(WriteError::Backup)?;
        bundle
    };
    sink.emit(WriteEvent::BackupReady {
        bundle: &bundle.id(),
    });

    // 3. Garde depuis ce lot précis.
    let mut guard =
        WriteGuard::for_bundle(&bundle.dir, ecu, policy, now).map_err(WriteError::Guard)?;

    // 4. Effacement sous garde.
    let cfg = sk_gmlan::addr::physical(module.bus, module.request, module.response);
    let mut client = GmlanClient::new(IsoTpChannel::new(link, cfg));
    Ok(clear_stored_dtcs(
        &mut client,
        &mut guard,
        module,
        now,
        sink,
    ))
}

fn bus_letter(module: &ModuleInfo) -> char {
    match module.bus {
        sk_transport::Bus::P => 'P',
        sk_transport::Bus::I => 'I',
    }
}
