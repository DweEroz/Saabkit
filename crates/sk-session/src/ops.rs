// SPDX-License-Identifier: AGPL-3.0-only
//! Opérations de **lecture seule** de la phase 2 : balayage de l'inventaire
//! (`scan`), identification (`identify`, VIN), lecture des défauts
//! (`read_dtcs`). Forme reprise de `bk-session::ops` de bimmerkit (AGPL-3.0,
//! commit 41dcddc) : résultats structurés + événements via un `Sink`, aucune
//! sortie texte dans la bibliothèque.
//!
//! # Lecture seule, adressage physique
//!
//! Chaque opération ouvre un canal ISO-TP **physique** (`sk_gmlan::addr::physical`)
//! vers le module visé et n'envoie que des services de lecture :
//! - `scan` : `0x3E` TesterPresent ;
//! - `identify` : `0x1A 0x90` ReadDataByIdentifier (VIN) ;
//! - `read_dtcs` : `0xA9 0x80 0xFF` ReadDiagnosticInformation (sous-fonction
//!   `0x80` reportDTCByStatusMask, masque d'état `0xFF`).
//!
//! Le canal **fonctionnel** 0x101/0xFE n'est jamais employé pour ces échanges
//! requête/réponse : il est réservé à la diffusion sans réponse et son filtre
//! de réception (0xFE) ne correspond pas à une réponse USDT réelle (voir la
//! doc de `sk_gmlan::addr::functional`). Aucun service à effet de bord n'est
//! émis : pas de `0x10` InitiateDiagnosticOperation, pas de `0x20`, aucune
//! écriture (`0x3B`, `0xAE`, `0x27`, `0x34`, `0x36`…).
//!
//! # Robustesse
//!
//! Une opération ne panique ni n'échoue en bloc : un module muet (timeout) est
//! rapporté « absent », un module qui répond par un NRC (service non géré) est
//! rapporté comme tel. Les résultats par module sont toujours collectés.

use crate::inventory::ModuleInfo;
use sk_gmlan::dtc::GmlanDtc;
use sk_gmlan::{addr, GmlanClient, GmlanError};
use sk_transport::{CanLink, Error as TransportError, IsoTpChannel};
use std::time::Duration;

/// Délai d'attente d'une réponse lors d'un `scan` (par module).
///
/// Valeur de départ : 500 ms. Sur le backend simulé, `recv` répond ou expire
/// immédiatement ; sur un vrai bus, c'est le temps laissé à un module muet
/// avant de le déclarer absent. `TODO(verify-on-car)` pour la temporisation
/// réelle d'un TesterPresent GMLAN sur la 9-3 II.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Masque d'état passé à `0xA9` pour demander **tous** les DTC
/// (docs/PHASE-0-RECHERCHE.md : `read_dtcs(0xFF)`).
pub const DTC_STATUS_ALL: u8 = 0xFF;

// ----------------------------------------------------------------------------
// Événements
// ----------------------------------------------------------------------------

/// Quelque chose s'est produit pendant une opération. Les variantes empruntent
/// les données du moment ; le binaire les met en forme depuis son catalogue.
#[derive(Debug)]
pub enum Event<'a> {
    /// On va sonder ce module.
    Probing(&'a ModuleInfo),
    /// Résultat de la sonde d'un module.
    Probed {
        module: &'a ModuleInfo,
        presence: &'a Presence,
    },
    /// Identification lue (VIN et/ou erreur) pour un module.
    Identified(&'a ModuleIdentity),
    /// Défauts lus (liste décodée, NRC, ou erreur) pour un module.
    Dtcs(&'a DtcReport),
}

/// Reçoit les [`Event`] d'une opération. Pas de `println!` dans la lib : le
/// binaire CLI imprime, la GUI transmet à son thread de fenêtre.
pub trait EventSink {
    fn emit(&mut self, ev: Event<'_>);
}

/// Sink qui ignore tout (tests, appelants silencieux).
impl EventSink for () {
    fn emit(&mut self, _ev: Event<'_>) {}
}

// ----------------------------------------------------------------------------
// scan
// ----------------------------------------------------------------------------

/// Présence d'un module, telle que vue par un TesterPresent physique.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum Presence {
    /// Le module a répondu (réponse positive, ou NRC : il est là).
    Present,
    /// Aucune réponse dans le délai imparti (timeout).
    Absent,
    /// Erreur de transport/protocole empêchant de conclure (texte technique).
    Error(String),
}

/// Une ligne du rapport de balayage.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanEntry {
    pub module: ModuleInfo,
    pub presence: Presence,
}

/// Résultat d'un balayage de l'inventaire.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ScanReport {
    pub entries: Vec<ScanEntry>,
}

impl ScanReport {
    /// Les modules qui ont répondu (à passer à [`identify`] / [`read_dtcs`]).
    pub fn present(&self) -> impl Iterator<Item = &ModuleInfo> {
        self.entries
            .iter()
            .filter(|e| e.presence == Presence::Present)
            .map(|e| &e.module)
    }

    /// `true` si au moins un module a répondu.
    pub fn any_present(&self) -> bool {
        self.present().next().is_some()
    }
}

/// Sonde chaque module de `inventory` par un TesterPresent **physique** et
/// rapporte lesquels répondent. Émet [`Event::Probing`] puis [`Event::Probed`]
/// par module. Ne panique jamais ; un module muet est « absent ».
pub fn scan<L: CanLink + ?Sized>(
    link: &mut L,
    inventory: &[ModuleInfo],
    sink: &mut impl EventSink,
) -> ScanReport {
    let mut entries = Vec::with_capacity(inventory.len());
    for module in inventory {
        sink.emit(Event::Probing(module));
        let presence = probe(link, module);
        sink.emit(Event::Probed {
            module,
            presence: &presence,
        });
        entries.push(ScanEntry {
            module: module.clone(),
            presence,
        });
    }
    ScanReport { entries }
}

fn probe<L: CanLink + ?Sized>(link: &mut L, module: &ModuleInfo) -> Presence {
    if let Err(e) = link.open(module.bus) {
        return Presence::Error(e.to_string());
    }
    let cfg = addr::physical(module.bus, module.request, module.response);
    let mut client = GmlanClient::new(IsoTpChannel::new(link, cfg));
    client.p2 = PROBE_TIMEOUT;
    // Une sonde de présence n'attend pas un service long : on raccourcit la
    // tolérance au responsePending (`7F 3E 78`) pour ne pas figer le balayage
    // sur un module bavard. Recevoir un `0x78` prouve déjà la présence, et
    // quelques essais suffisent à le confirmer sans bloquer.
    client.p2_star = PROBE_TIMEOUT;
    client.max_pending = 3;
    match client.tester_present() {
        Ok(()) => Presence::Present,
        // Le module a répondu, même négativement : il existe.
        Err(GmlanError::Negative { .. }) => Presence::Present,
        // `max_pending` responsePending (`7F 3E 78`) consécutifs : le module a
        // bien émis des trames, il est donc présent (cf. commentaire ci-dessus
        // « recevoir un 0x78 prouve déjà la présence »). On ne martèle pas, on
        // conclut à la présence sans boucler davantage.
        Err(GmlanError::TooManyPending) => Presence::Present,
        // Aucune trame reçue : muet, donc absent.
        Err(GmlanError::Transport(TransportError::Timeout)) => Presence::Absent,
        Err(e) => Presence::Error(e.to_string()),
    }
}

// ----------------------------------------------------------------------------
// identify
// ----------------------------------------------------------------------------

/// Identification d'un module : le VIN (DID 0x90) et ses octets bruts.
///
/// Les autres DID d'identification (numéro de pièce, nom système, date de
/// programmation) sont `TODO(verify-on-car)` : ni leur présence ni leur
/// format GM/Saab ne sont confirmés (docs/EDC16.md), ils ne sont donc pas lus
/// ici. Seul le VIN est tenté.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ModuleIdentity {
    pub module: ModuleInfo,
    /// Octets bruts du VIN (DID 0x90), tels que renvoyés par le module.
    pub vin: Option<Vec<u8>>,
    /// Le VIN interprété en ASCII, si tous les octets sont imprimables.
    pub vin_ascii: Option<String>,
    /// Message technique si la lecture a échoué (muet, NRC, transport).
    pub error: Option<String>,
}

/// Lit l'identification (VIN) d'un module et émet [`Event::Identified`].
///
/// N'échoue pas en bloc : un module muet ou qui refuse le DID est rapporté via
/// `error`, pas par une panique. À appeler sur les modules présents d'un
/// [`ScanReport`] (cf. [`ScanReport::present`]).
pub fn identify<L: CanLink + ?Sized>(
    link: &mut L,
    module: &ModuleInfo,
    sink: &mut impl EventSink,
) -> ModuleIdentity {
    let identity = read_identity(link, module);
    sink.emit(Event::Identified(&identity));
    identity
}

fn read_identity<L: CanLink + ?Sized>(link: &mut L, module: &ModuleInfo) -> ModuleIdentity {
    let mut identity = ModuleIdentity {
        module: module.clone(),
        vin: None,
        vin_ascii: None,
        error: None,
    };
    if let Err(e) = link.open(module.bus) {
        identity.error = Some(e.to_string());
        return identity;
    }
    let cfg = addr::physical(module.bus, module.request, module.response);
    let mut client = GmlanClient::new(IsoTpChannel::new(link, cfg));
    match client.read_vin() {
        Ok(bytes) => {
            identity.vin_ascii = ascii(&bytes);
            identity.vin = Some(bytes);
        }
        Err(e) => identity.error = Some(e.to_string()),
    }
    identity
}

/// Le texte ASCII des octets s'ils sont tous imprimables (0x20..=0x7E), sinon
/// `None` : on n'affiche jamais des octets de contrôle comme du texte.
fn ascii(bytes: &[u8]) -> Option<String> {
    if !bytes.is_empty() && bytes.iter().all(|b| (0x20..=0x7E).contains(b)) {
        Some(bytes.iter().map(|&b| b as char).collect())
    } else {
        None
    }
}

// ----------------------------------------------------------------------------
// read_dtcs
// ----------------------------------------------------------------------------

/// Résultat de la lecture des défauts d'un module.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DtcReport {
    pub module: ModuleInfo,
    pub outcome: FaultOutcome,
}

/// Issue de la lecture `0xA9` des défauts d'un module.
#[derive(Debug, Clone, serde::Serialize)]
pub enum FaultOutcome {
    /// Liste décodée (sous-fonction renvoyée + DTC GMLAN).
    Dtcs {
        subfunction: u8,
        #[serde(serialize_with = "serialize_dtcs")]
        dtcs: Vec<GmlanDtc>,
    },
    /// Le module a répondu par un NRC (p. ex. service non géré) : non fatal.
    Negative { nrc: u8, nrc_name: &'static str },
    /// Échec de transport/protocole (muet, trame invalide…) : texte technique.
    Failed { error: String },
}

/// Lit les défauts (`0xA9 0x80 0xFF`) d'un module et émet [`Event::Dtcs`].
///
/// Un NRC (service non géré) n'est pas une erreur fatale : il est capté dans
/// [`FaultOutcome::Negative`]. Un module muet donne [`FaultOutcome::Failed`].
pub fn read_dtcs<L: CanLink + ?Sized>(
    link: &mut L,
    module: &ModuleInfo,
    sink: &mut impl EventSink,
) -> DtcReport {
    let report = read_dtc_report(link, module);
    sink.emit(Event::Dtcs(&report));
    report
}

fn read_dtc_report<L: CanLink + ?Sized>(link: &mut L, module: &ModuleInfo) -> DtcReport {
    if let Err(e) = link.open(module.bus) {
        return DtcReport {
            module: module.clone(),
            outcome: FaultOutcome::Failed {
                error: e.to_string(),
            },
        };
    }
    let cfg = addr::physical(module.bus, module.request, module.response);
    let mut client = GmlanClient::new(IsoTpChannel::new(link, cfg));
    let outcome = match client.read_dtcs(DTC_STATUS_ALL) {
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
    };
    DtcReport {
        module: module.clone(),
        outcome,
    }
}

// ----------------------------------------------------------------------------
// Sérialisation des DTC (sortie JSON des binaires)
// ----------------------------------------------------------------------------

/// Vue JSON/texte d'un DTC : forme lisible et octets bruts côte à côte, pour la
/// présentation par les binaires (`sk_gmlan::dtc::GmlanDtc` n'implémente pas
/// `Serialize`, et on ne modifie pas `sk-gmlan` ; de plus `#[derive(Serialize)]`
/// sur les newtypes `Dtc`/`DtcStatus` ne donnerait que l'entier brut, sans les
/// formes décodées). Exposée publiquement pour que CLI et GUI partagent cette
/// projection au lieu de la redupliquer.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DtcView {
    /// Forme SAE J2012 avec type de panne, p. ex. « P0101-00 ».
    pub code: String,
    /// Octets bruts, p. ex. « 0101 00 09 ».
    pub raw: String,
    pub failure_type: u8,
    pub status: u8,
    pub flags: Vec<&'static str>,
    pub active: bool,
}

impl From<&GmlanDtc> for DtcView {
    fn from(d: &GmlanDtc) -> Self {
        Self {
            code: d.code_text(),
            raw: d.raw_hex(),
            failure_type: d.failure_type,
            status: d.status.0,
            flags: d.status.flags(),
            active: d.status.is_active(),
        }
    }
}

fn serialize_dtcs<S>(dtcs: &[GmlanDtc], s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeSeq;
    let mut seq = s.serialize_seq(Some(dtcs.len()))?;
    for d in dtcs {
        seq.serialize_element(&DtcView::from(d))?;
    }
    seq.end()
}

// ----------------------------------------------------------------------------
// Tests (backend simulé uniquement)
// ----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{self, ModuleId};
    use sk_transport::mock::SimEcu;
    use sk_transport::{Bus, MockLink};

    /// VIN fictif de test (préfixe `BK`, consigne CLAUDE.md), tel que le pose
    /// `MockLink::saab_93()`.
    const TEST_VIN: &[u8; 17] = b"BK3SIM0000TEST001";

    /// Collecte les événements émis, pour vérifier qu'il y en a un par module.
    #[derive(Default)]
    struct Collector {
        probing: usize,
        probed: usize,
        identified: usize,
        dtcs: usize,
    }

    impl EventSink for Collector {
        fn emit(&mut self, ev: Event<'_>) {
            match ev {
                Event::Probing(_) => self.probing += 1,
                Event::Probed { .. } => self.probed += 1,
                Event::Identified(_) => self.identified += 1,
                Event::Dtcs(_) => self.dtcs += 1,
            }
        }
    }

    fn find(report: &ScanReport, id: ModuleId) -> &ScanEntry {
        report
            .entries
            .iter()
            .find(|e| e.module.id == id)
            .expect("module in report")
    }

    #[test]
    fn scan_finds_simulated_modules_and_reports_absent() {
        let mut link = MockLink::saab_93();
        let inv = inventory::saab_93();
        let mut sink = Collector::default();
        let report = scan(&mut link, &inv, &mut sink);

        // Un Probing et un Probed par module de l'inventaire.
        assert_eq!(sink.probing, inv.len());
        assert_eq!(sink.probed, inv.len());

        // ECM (P-bus) et UEC (I-bus) sont simulés : présents.
        assert_eq!(find(&report, ModuleId::Ecm).presence, Presence::Present);
        assert_eq!(find(&report, ModuleId::Uec).presence, Presence::Present);

        // TCM, CIM, REC ne sont pas simulés : absents, sans panique.
        assert_eq!(find(&report, ModuleId::Tcm).presence, Presence::Absent);
        assert_eq!(find(&report, ModuleId::Cim).presence, Presence::Absent);
        assert_eq!(find(&report, ModuleId::Rec).presence, Presence::Absent);

        assert!(report.any_present());
        let present: Vec<ModuleId> = report.present().map(|m| m.id).collect();
        assert_eq!(present, vec![ModuleId::Ecm, ModuleId::Uec]);
    }

    #[test]
    fn scan_on_empty_link_reports_all_absent() {
        // Lien sans aucun calculateur : tout est absent, rien ne panique.
        let mut link = MockLink::new();
        let inv = inventory::saab_93();
        let report = scan(&mut link, &inv, &mut ());
        assert!(!report.any_present());
        assert!(report
            .entries
            .iter()
            .all(|e| e.presence == Presence::Absent));
    }

    #[test]
    fn identify_reads_ecm_vin_ascii() {
        let mut link = MockLink::saab_93();
        let inv = inventory::saab_93();
        let ecm = inv.iter().find(|m| m.id == ModuleId::Ecm).unwrap();

        let mut sink = Collector::default();
        let id = identify(&mut link, ecm, &mut sink);
        assert_eq!(sink.identified, 1);
        assert_eq!(id.vin.as_deref(), Some(TEST_VIN.as_slice()));
        assert_eq!(id.vin_ascii.as_deref(), Some("BK3SIM0000TEST001"));
        assert!(id.error.is_none());
    }

    #[test]
    fn identify_exposes_raw_bytes_without_ascii() {
        // L'UEC simulé répond 5A 90 BB 01 02 : octets bruts non imprimables,
        // donc pas d'interprétation ASCII, mais les octets sont exposés.
        let mut link = MockLink::saab_93();
        let inv = inventory::saab_93();
        let uec = inv.iter().find(|m| m.id == ModuleId::Uec).unwrap();

        let id = identify(&mut link, uec, &mut ());
        assert_eq!(id.vin.as_deref(), Some([0xBB, 0x01, 0x02].as_slice()));
        assert!(id.vin_ascii.is_none());
        assert!(id.error.is_none());
    }

    #[test]
    fn identify_absent_module_is_reported_not_panicked() {
        let mut link = MockLink::saab_93();
        let inv = inventory::saab_93();
        let tcm = inv.iter().find(|m| m.id == ModuleId::Tcm).unwrap();

        let id = identify(&mut link, tcm, &mut ());
        assert!(id.vin.is_none());
        assert!(id.error.is_some()); // timeout capté
    }

    #[test]
    fn read_dtcs_decodes_list_from_ad_hoc_ecu() {
        // L'ECM de saab_93() ne gère pas 0xA9 ; on bâtit un ECU ad hoc (API
        // publique de sk-transport) qui renvoie deux DTC, comme le ferait un
        // vrai module via 0xA9 0x80 0xFF.
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| match req.first().copied() {
            Some(0x3E) => vec![vec![0x7E]],
            // E9 80 + 2 DTC : P0101-00 (état 0x09), C0123-04 (état 0x24).
            Some(0xA9) => vec![vec![
                0xE9, 0x80, //
                0x01, 0x01, 0x00, 0x09, //
                0x41, 0x23, 0x04, 0x24,
            ]],
            Some(sid) => vec![vec![0x7F, sid, 0x11]],
            None => Vec::new(),
        });
        let mut link = MockLink::new().with_ecu(ecu);
        let module = &inventory::saab_93()[0]; // ECM 0x7E0/0x7E8 (P)

        let mut sink = Collector::default();
        let report = read_dtcs(&mut link, module, &mut sink);
        assert_eq!(sink.dtcs, 1);
        match report.outcome {
            FaultOutcome::Dtcs { subfunction, dtcs } => {
                assert_eq!(subfunction, 0x80);
                assert_eq!(dtcs.len(), 2);
                assert_eq!(dtcs[0].code_text(), "P0101-00");
                assert!(dtcs[0].status.is_active());
                assert_eq!(dtcs[1].code_text(), "C0123-04");
            }
            other => panic!("expected decoded DTCs, got {other:?}"),
        }
    }

    #[test]
    fn read_dtcs_captures_nrc_as_non_fatal() {
        // L'ECM de saab_93() renvoie serviceNotSupported (0x11) à 0xA9 : capté
        // comme Negative, pas comme une erreur fatale.
        let mut link = MockLink::saab_93();
        let module = &inventory::saab_93()[0];
        let report = read_dtcs(&mut link, module, &mut ());
        match report.outcome {
            FaultOutcome::Negative { nrc, nrc_name } => {
                assert_eq!(nrc, 0x11);
                assert_eq!(nrc_name, "serviceNotSupported");
            }
            other => panic!("expected negative response, got {other:?}"),
        }
    }

    #[test]
    fn read_dtcs_absent_module_fails_without_panic() {
        let mut link = MockLink::new(); // aucun ECU
        let module = &inventory::saab_93()[0];
        let report = read_dtcs(&mut link, module, &mut ());
        assert!(matches!(report.outcome, FaultOutcome::Failed { .. }));
    }

    #[test]
    fn probe_classifies_nrc_to_tester_present_as_present() {
        // Un module qui refuse TesterPresent par un NRC (`7F 3E 11`
        // serviceNotSupported) a bel et bien répondu : il est présent, pas en
        // erreur (branche Presence::Present sur GmlanError::Negative).
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| match req.first().copied() {
            Some(0x3E) => vec![vec![0x7F, 0x3E, 0x11]],
            Some(sid) => vec![vec![0x7F, sid, 0x11]],
            None => Vec::new(),
        });
        let mut link = MockLink::new().with_ecu(ecu);
        let module = &inventory::saab_93()[0]; // ECM 0x7E0/0x7E8 (P)
        assert_eq!(probe(&mut link, module), Presence::Present);
    }

    #[test]
    fn probe_classifies_response_pending_only_as_present() {
        // Verrouille le correctif : un module qui ne répond que par des
        // responsePending (`7F 3E 78`) jusqu'à épuisement de `max_pending`
        // (fixé à 3 dans `probe`) provoque GmlanError::TooManyPending, désormais
        // classé Présent (il a émis des trames) et non Error. On met en file
        // plus de `7F 3E 78` que la tolérance pour forcer le dépassement.
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| match req.first().copied() {
            Some(0x3E) => vec![
                vec![0x7F, 0x3E, 0x78],
                vec![0x7F, 0x3E, 0x78],
                vec![0x7F, 0x3E, 0x78],
                vec![0x7F, 0x3E, 0x78],
                vec![0x7F, 0x3E, 0x78],
            ],
            Some(sid) => vec![vec![0x7F, sid, 0x11]],
            None => Vec::new(),
        });
        let mut link = MockLink::new().with_ecu(ecu);
        let module = &inventory::saab_93()[0]; // ECM 0x7E0/0x7E8 (P)
        assert_eq!(probe(&mut link, module), Presence::Present);
    }

    #[test]
    fn identify_present_module_refusing_vin_did_is_reported_not_panicked() {
        // Module présent (répond à TesterPresent) mais qui refuse le DID VIN par
        // un NRC (`7F 1A 11`) : vin reste None, `error` est renseigné, aucune
        // panique. Branche distincte du timeout d'un module muet déjà couverte.
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| match req.first().copied() {
            Some(0x3E) => vec![vec![0x7E]],
            Some(0x1A) => vec![vec![0x7F, 0x1A, 0x11]],
            Some(sid) => vec![vec![0x7F, sid, 0x11]],
            None => Vec::new(),
        });
        let mut link = MockLink::new().with_ecu(ecu);
        let module = &inventory::saab_93()[0]; // ECM 0x7E0/0x7E8 (P)

        let mut sink = Collector::default();
        let id = identify(&mut link, module, &mut sink);
        assert_eq!(sink.identified, 1);
        assert!(id.vin.is_none());
        assert!(id.vin_ascii.is_none());
        assert!(id.error.is_some()); // NRC capté, pas une panique
    }

    #[test]
    fn reports_serialize_to_json() {
        // Justifie la dépendance serde : la sortie JSON des binaires.
        let mut link = MockLink::saab_93();
        let inv = inventory::saab_93();
        let report = scan(&mut link, &inv, &mut ());
        let json = serde_json::to_string(&report).expect("scan report serialises");
        assert!(json.contains("\"ECM\""));
        assert!(json.contains("\"Present\""));
        assert!(json.contains("\"Absent\""));

        let ecm = inv.iter().find(|m| m.id == ModuleId::Ecm).unwrap();
        let id = identify(&mut link, ecm, &mut ());
        let json = serde_json::to_string(&id).expect("identity serialises");
        assert!(json.contains("BK3SIM0000TEST001"));
    }

    #[test]
    fn dtc_report_serializes_decoded_view() {
        // Verrouille la projection DtcView / serialize_dtcs : la branche
        // FaultOutcome::Dtcs doit produire la forme décodée (code lisible,
        // octets bruts, drapeaux, état), pas l'entier brut d'un newtype.
        let ecu = SimEcu::new(Bus::P, 0x7E0, 0x7E8, |req| match req.first().copied() {
            Some(0x3E) => vec![vec![0x7E]],
            Some(0xA9) => vec![vec![
                0xE9, 0x80, //
                0x01, 0x01, 0x00, 0x09, //
                0x41, 0x23, 0x04, 0x24,
            ]],
            Some(sid) => vec![vec![0x7F, sid, 0x11]],
            None => Vec::new(),
        });
        let mut link = MockLink::new().with_ecu(ecu);
        let module = &inventory::saab_93()[0];
        let report = read_dtcs(&mut link, module, &mut ());
        let json = serde_json::to_string(&report).expect("dtc report serialises");
        // Forme décodée présente, et non l'entier brut du code (257 = 0x0101).
        assert!(json.contains("\"P0101-00\""));
        assert!(json.contains("\"0101 00 09\""));
        assert!(json.contains("\"flags\""));
        assert!(json.contains("\"active\":true"));
        assert!(json.contains("\"C0123-04\""));
        assert!(!json.contains("257"));
    }
}
