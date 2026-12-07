// SPDX-License-Identifier: AGPL-3.0-only
//! Client d'accès sécurité [`SecurityAccess`] au-dessus d'un
//! [`sk_gmlan::GmlanClient`].
//!
//! L'émission passe **uniquement** par [`sk_gmlan::GmlanClient::request`]
//! (sk-gmlan reste lecture seule, non modifié). Le calcul de clé est délégué à
//! un [`sk_seckey::SeedKeyAlgorithm`] fourni par l'appelant : ce client ne
//! contient **aucune** constante d'algorithme.
//!
//! # Doctrine anti-verrouillage (voir aussi l'en-tête de crate)
//!
//! [`SecurityAccess::unlock`] émet **une seule** requestSeed et **au plus une**
//! sendKey. Sur un NRC de verrouillage (0x35 / 0x36 / 0x37) il **s'arrête** et
//! renvoie un [`UnlockOutcome`] distinct ; il ne réémet **jamais** de clé ni de
//! graine. Aucune boucle d'essais n'existe dans ce fichier. Marteler un module
//! l'enferme dehors (délai 0x37 ~10 min, blocage dur 0x36 jusqu'au cycle de
//! contact — docs/SECURITY-ACCESS.md, docs/SECKEY.md §4).

use crate::service::{self, SeedOutcome};
use crate::{Result, SecAccessError};
use sk_gmlan::{GmlanClient, Nrc};
use sk_seckey::SeedKeyAlgorithm;
use sk_transport::CanLink;
use std::fmt;
use std::time::Duration;

/// Issue **de protocole** d'une tentative de déverrouillage.
///
/// À distinguer de [`SecAccessError`] : ici tout est une réponse *attendue* du
/// module (y compris un refus), pas une panne de transport. Sérialisable pour
/// les rapports de session/CLI, comme `ClearStatus` de sk-write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum UnlockOutcome {
    /// Graine `0x0000` : le module était **déjà déverrouillé**. Aucune clé n'a
    /// été envoyée.
    AlreadyUnlocked,
    /// Clé acceptée (`67 <level+1>`) : module déverrouillé.
    Unlocked,
    /// NRC `0x35` invalidKey : clé refusée. Le compteur d'essais du module a
    /// été **incrémenté** — l'appelant **ne doit pas** renvoyer une clé sans
    /// avoir corrigé l'algorithme (sinon 0x36/0x37). Aucun réessai automatique.
    InvalidKey,
    /// NRC `0x36` exceededNumberOfAttempts : verrouillage dur, souvent jusqu'au
    /// cycle de contact. **Ne pas réémettre** : attendre une coupure du contact.
    Locked { nrc: u8 },
    /// NRC `0x37` requiredTimeDelayNotExpired : délai imposé non écoulé (souvent
    /// ~10 min, `TODO(verify-on-car)`). **Ne pas réémettre** : attendre le délai
    /// (cf. [`SecurityAccess::keep_alive`] pour maintenir la session sans
    /// marteler).
    TimeDelayActive,
}

impl UnlockOutcome {
    /// Vrai si le module est accessible à l'issue de la tentative (déverrouillé
    /// à l'instant, ou déjà déverrouillé).
    pub fn is_unlocked(self) -> bool {
        matches!(
            self,
            UnlockOutcome::Unlocked | UnlockOutcome::AlreadyUnlocked
        )
    }
}

impl fmt::Display for UnlockOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnlockOutcome::AlreadyUnlocked => write!(f, "already unlocked"),
            UnlockOutcome::Unlocked => write!(f, "unlocked"),
            UnlockOutcome::InvalidKey => write!(f, "invalid key (NRC 0x35), not retried"),
            UnlockOutcome::Locked { nrc } => {
                write!(f, "locked (NRC {nrc:#04x}), not retried")
            }
            UnlockOutcome::TimeDelayActive => {
                write!(f, "time delay active (NRC 0x37), not retried")
            }
        }
    }
}

/// Cartographie un NRC vers l'issue de verrouillage correspondante, ou `None`
/// si ce n'est pas un NRC de verrouillage (il sera alors signalé comme
/// [`SecAccessError::Negative`]).
///
/// Seuls 0x35 / 0x36 / 0x37 sont des issues : ce sont les NRC sur lesquels la
/// doctrine exige de **s'arrêter sans réessayer**.
fn lockout_outcome(nrc: Nrc) -> Option<UnlockOutcome> {
    match nrc {
        Nrc::InvalidKey => Some(UnlockOutcome::InvalidKey),
        Nrc::ExceedNumberOfAttempts => Some(UnlockOutcome::Locked { nrc: nrc.code() }),
        Nrc::RequiredTimeDelayNotExpired => Some(UnlockOutcome::TimeDelayActive),
        _ => None,
    }
}

// ----------------------------------------------------------------------------
// Événements (un Sink, pas de println! dans la lib)
// ----------------------------------------------------------------------------

/// Ce qui se produit pendant un échange d'accès sécurité. Le binaire met en
/// forme depuis son catalogue FR/EN ; la bibliothèque n'imprime rien.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecAccessEvent {
    /// Une requestSeed va être émise pour ce niveau.
    RequestingSeed { level: u8 },
    /// Graine reçue (non nulle).
    SeedReceived { level: u8, seed: u16 },
    /// Graine `0x0000` : module déjà déverrouillé, pas de clé envoyée.
    AlreadyUnlocked { level: u8 },
    /// La clé calculée va être émise (sendKey).
    SendingKey { level: u8, key: u16 },
    /// Clé acceptée : module déverrouillé.
    Unlocked { level: u8 },
    /// Le module a refusé (NRC) : aucune réémission.
    Refused {
        level: u8,
        nrc: u8,
        nrc_name: &'static str,
    },
}

/// Reçoit les [`SecAccessEvent`]. `()` ignore tout.
pub trait SecAccessSink {
    fn emit(&mut self, ev: SecAccessEvent);
}

impl SecAccessSink for () {
    fn emit(&mut self, _ev: SecAccessEvent) {}
}

// ----------------------------------------------------------------------------
// Client
// ----------------------------------------------------------------------------

/// Client d'accès sécurité GMLAN 0x27, au-dessus d'un [`GmlanClient`] déjà
/// configuré pour le module cible (canal physique ouvert).
pub struct SecurityAccess<'g, 'l, L: CanLink + ?Sized> {
    client: &'g mut GmlanClient<'l, L>,
}

impl<'g, 'l, L: CanLink + ?Sized> SecurityAccess<'g, 'l, L> {
    /// Construit le client au-dessus d'un [`GmlanClient`] emprunté.
    pub fn new(client: &'g mut GmlanClient<'l, L>) -> Self {
        Self { client }
    }

    /// Déverrouille le module au `level` donné (sous-fonction **impaire** de
    /// requestSeed), en déléguant le calcul de clé à `algo`.
    ///
    /// Déroulé (une passe, **sans boucle**) : requestSeed → si graine `0x0000`,
    /// [`UnlockOutcome::AlreadyUnlocked`] (aucune clé émise) ; sinon
    /// `key = algo.compute_key(seed, level)` → sendKey → vérification. Sur un
    /// NRC de verrouillage (0x35/0x36/0x37), renvoie l'[`UnlockOutcome`]
    /// correspondant **sans réessayer**. Les autres NRC et les pannes de
    /// transport remontent en [`SecAccessError`].
    pub fn unlock(&mut self, level: u8, algo: &impl SeedKeyAlgorithm) -> Result<UnlockOutcome> {
        self.unlock_with(level, algo, &mut ())
    }

    /// Comme [`SecurityAccess::unlock`], en émettant des [`SecAccessEvent`] sur
    /// `sink`.
    pub fn unlock_with(
        &mut self,
        level: u8,
        algo: &impl SeedKeyAlgorithm,
        sink: &mut impl SecAccessSink,
    ) -> Result<UnlockOutcome> {
        // 0. Garde de parité : requestSeed exige une sous-fonction IMPAIRE
        //    (gocan : 0x01/0xFB/0xFD). Un `level` pair émettrait `27 <pair>`,
        //    une trame de forme sendKey sans clé — requête 0x27 mal formée. On
        //    refuse AVANT toute émission : aucune trame n'est envoyée, donc aucun
        //    essai du module n'est consommé.
        if level % 2 == 0 {
            return Err(SecAccessError::EvenLevel { level });
        }

        // 1. requestSeed (une seule fois).
        sink.emit(SecAccessEvent::RequestingSeed { level });
        let resp = self.client.request(&service::request_seed(level))?;
        let seed = match service::parse_seed(&resp, level) {
            Ok(SeedOutcome::AlreadyUnlocked) => {
                sink.emit(SecAccessEvent::AlreadyUnlocked { level });
                return Ok(UnlockOutcome::AlreadyUnlocked);
            }
            Ok(SeedOutcome::Seed(seed)) => seed,
            // Un NRC de verrouillage peut tomber dès la requestSeed (délai 0x37,
            // blocage 0x36) : on s'arrête, on ne réémet pas.
            Err(SecAccessError::Negative { nrc }) => {
                return self.refused(level, nrc, sink);
            }
            Err(e) => return Err(e),
        };
        sink.emit(SecAccessEvent::SeedReceived { level, seed });

        // 2. Calcul hors ligne de la clé (délégué, aucune constante ici).
        let key = algo.compute_key(seed, level);

        // 3. sendKey (au plus une fois : AUCUN réessai, quelle que soit la
        //    réponse — c'est le cœur de la doctrine anti-verrouillage).
        sink.emit(SecAccessEvent::SendingKey { level, key });
        let resp = self.client.request(&service::send_key(level, key))?;
        match service::parse_key(&resp, level) {
            Ok(()) => {
                sink.emit(SecAccessEvent::Unlocked { level });
                Ok(UnlockOutcome::Unlocked)
            }
            Err(SecAccessError::Negative { nrc }) => self.refused(level, nrc, sink),
            Err(e) => Err(e),
        }
    }

    /// Traduit un NRC en issue de verrouillage (0x35/0x36/0x37) ou le remonte en
    /// [`SecAccessError::Negative`] pour les autres. Émet l'événement `Refused`
    /// dans le cas verrouillage.
    fn refused(&self, level: u8, nrc: Nrc, sink: &mut impl SecAccessSink) -> Result<UnlockOutcome> {
        match lockout_outcome(nrc) {
            Some(outcome) => {
                sink.emit(SecAccessEvent::Refused {
                    level,
                    nrc: nrc.code(),
                    nrc_name: nrc.name(),
                });
                Ok(outcome)
            }
            None => Err(SecAccessError::Negative { nrc }),
        }
    }

    /// Maintient la session de diagnostic en émettant `pings` TesterPresent
    /// (`0x3E`), avec `interval` entre deux envois.
    ///
    /// **N'émet aucun 0x27** (ni requestSeed ni sendKey) et ne tente **aucune**
    /// clé : il sert à honorer un délai imposé par le module (NRC 0x37) sans
    /// perdre la session, **sans marteler**. Il ne raccourcit ni ne contourne le
    /// délai — l'appelant choisit `pings × interval` selon le délai réel du
    /// module (~10 min typique, `TODO(verify-on-car)`). L'usage d'un
    /// TesterPresent pendant une temporisation est repris de gocan (MIT,
    /// docs/SECKEY.md §4) ; qu'il soit nécessaire et sa cadence restent
    /// `TODO(verify-on-car)`.
    pub fn keep_alive(&mut self, pings: usize, interval: Duration) -> Result<()> {
        for i in 0..pings {
            if i > 0 && !interval.is_zero() {
                std::thread::sleep(interval);
            }
            self.client.tester_present()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sk_gmlan::addr;
    use sk_seckey::GmShiftXorSub;
    use sk_transport::mock::SimEcu;
    use sk_transport::{Bus, IsoTpChannel, MockLink};

    // Constantes d'algorithme FACTICES, clairement étiquetées (les mêmes
    // 0x1234/0x5678 que le vecteur de test public de gocan t7kwp) : AUCUNE
    // donnée propriétaire. L'ECU simulé ET le client utilisent le même algo
    // factice pour le test de succès.
    const FAKE_XOR: u16 = 0x1234;
    const FAKE_SUB: u16 = 0x5678;

    fn fake_algo() -> GmShiftXorSub {
        GmShiftXorSub::new(0, FAKE_XOR, FAKE_SUB)
    }

    /// ECM simulé faisant un seed/key FACTICE : à requestSeed `27 <odd>` il
    /// renvoie `67 <odd> <seed>` ; à sendKey `27 <even> <hi> <lo>` il accepte
    /// (`67 <even>`) si la clé reçue est celle que calcule `fake_algo()` pour la
    /// graine, sinon `7F 27 35` (invalidKey). Répond aussi au TesterPresent.
    fn seedkey_ecm(seed: u16) -> SimEcu {
        let algo = fake_algo();
        SimEcu::new(
            Bus::P,
            addr::ECM_REQUEST,
            addr::ECM_RESPONSE,
            move |req| match (req.first().copied(), req.get(1).copied()) {
                (Some(0x3E), _) => vec![vec![0x7E]],
                // requestSeed : sous-fonction impaire.
                (Some(0x27), Some(level)) if level % 2 == 1 => {
                    let [hi, lo] = seed.to_be_bytes();
                    vec![vec![0x67, level, hi, lo]]
                }
                // sendKey : sous-fonction paire ; niveau d'origine = sub - 1.
                (Some(0x27), Some(sub)) if sub % 2 == 0 => {
                    let level = sub.wrapping_sub(1);
                    let key = u16::from_be_bytes([
                        req.get(2).copied().unwrap_or(0),
                        req.get(3).copied().unwrap_or(0),
                    ]);
                    if key == algo.compute_key(seed, level) {
                        vec![vec![0x67, sub]]
                    } else {
                        vec![vec![0x7F, 0x27, 0x35]]
                    }
                }
                (Some(sid), _) => vec![vec![0x7F, sid, 0x11]],
                (None, _) => Vec::new(),
            },
        )
    }

    /// ECM qui renvoie une graine valide (non nulle) à la requestSeed impaire,
    /// PUIS un NRC fixe à la sendKey paire — quelle que soit la clé reçue. Simule
    /// un verrouillage qui tombe APRÈS une graine valide (p. ex. `7F 27 37` /
    /// `7F 27 36` en réponse à la sendKey), pas dès la requestSeed. Répond aussi
    /// au TesterPresent.
    fn nrc_on_key_ecm(seed: u16, nrc: u8) -> SimEcu {
        SimEcu::new(
            Bus::P,
            addr::ECM_REQUEST,
            addr::ECM_RESPONSE,
            move |req| match (req.first().copied(), req.get(1).copied()) {
                (Some(0x3E), _) => vec![vec![0x7E]],
                // requestSeed : sous-fonction impaire → graine valide.
                (Some(0x27), Some(level)) if level % 2 == 1 => {
                    let [hi, lo] = seed.to_be_bytes();
                    vec![vec![0x67, level, hi, lo]]
                }
                // sendKey : sous-fonction paire → NRC de verrouillage, peu importe
                // la clé.
                (Some(0x27), Some(sub)) if sub % 2 == 0 => vec![vec![0x7F, 0x27, nrc]],
                (Some(sid), _) => vec![vec![0x7F, sid, 0x11]],
                (None, _) => Vec::new(),
            },
        )
    }

    /// ECM qui renvoie un NRC fixe à toute requestSeed (délai 0x37, blocage
    /// 0x36…), et répond au TesterPresent.
    fn nrc_on_seed_ecm(nrc: u8) -> SimEcu {
        SimEcu::new(
            Bus::P,
            addr::ECM_REQUEST,
            addr::ECM_RESPONSE,
            move |req| match req.first().copied() {
                Some(0x3E) => vec![vec![0x7E]],
                Some(0x27) => vec![vec![0x7F, 0x27, nrc]],
                Some(sid) => vec![vec![0x7F, sid, 0x11]],
                None => Vec::new(),
            },
        )
    }

    fn open(ecu: SimEcu) -> MockLink {
        let mut link = MockLink::new().with_ecu(ecu);
        link.open(Bus::P).unwrap();
        link
    }

    /// Nombre de trames requestSeed (`02 27 <odd>`) émises par le testeur.
    fn request_seed_frames(link: &MockLink) -> usize {
        link.log
            .iter()
            .filter(|f| {
                f.id == addr::ECM_REQUEST
                    && f.data.first() == Some(&0x02)
                    && f.data.get(1) == Some(&0x27)
            })
            .count()
    }

    /// Nombre de trames sendKey (`04 27 <even> <hi> <lo>`) émises par le testeur.
    fn send_key_frames(link: &MockLink) -> usize {
        link.log
            .iter()
            .filter(|f| {
                f.id == addr::ECM_REQUEST
                    && f.data.first() == Some(&0x04)
                    && f.data.get(1) == Some(&0x27)
            })
            .count()
    }

    #[test]
    fn unlock_success_sends_exactly_one_request_and_one_key() {
        let mut link = open(seedkey_ecm(0x4321));
        {
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut gm = GmlanClient::new(chan);
            let mut sa = SecurityAccess::new(&mut gm);
            // Le client calcule la clé avec le MÊME algo factice que l'ECU.
            let outcome = sa.unlock(0x01, &fake_algo()).unwrap();
            assert_eq!(outcome, UnlockOutcome::Unlocked);
            assert!(outcome.is_unlocked());
        }
        assert_eq!(request_seed_frames(&link), 1);
        assert_eq!(send_key_frames(&link), 1);
    }

    #[test]
    fn already_unlocked_sends_no_key() {
        // Graine 0x0000 → AlreadyUnlocked, aucune sendKey émise.
        let mut link = open(seedkey_ecm(0x0000));
        {
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut gm = GmlanClient::new(chan);
            let mut sa = SecurityAccess::new(&mut gm);
            let outcome = sa.unlock(0x01, &fake_algo()).unwrap();
            assert_eq!(outcome, UnlockOutcome::AlreadyUnlocked);
        }
        assert_eq!(request_seed_frames(&link), 1);
        assert_eq!(send_key_frames(&link), 0);
    }

    #[test]
    fn wrong_key_is_invalid_key_and_not_retried() {
        let mut link = open(seedkey_ecm(0x4321));
        {
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut gm = GmlanClient::new(chan);
            let mut sa = SecurityAccess::new(&mut gm);
            // Algo DIFFÉRENT (autres constantes) → clé fausse → 7F 27 35.
            let wrong = GmShiftXorSub::new(0, 0xAAAA, 0x0001);
            let outcome = sa.unlock(0x01, &wrong).unwrap();
            assert_eq!(outcome, UnlockOutcome::InvalidKey);
        }
        // Doctrine : une seule sendKey, aucun réessai.
        assert_eq!(request_seed_frames(&link), 1);
        assert_eq!(send_key_frames(&link), 1);
    }

    #[test]
    fn time_delay_active_stops_before_any_key() {
        // 7F 27 37 dès la requestSeed.
        let mut link = open(nrc_on_seed_ecm(0x37));
        {
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut gm = GmlanClient::new(chan);
            let mut sa = SecurityAccess::new(&mut gm);
            let outcome = sa.unlock(0x01, &fake_algo()).unwrap();
            assert_eq!(outcome, UnlockOutcome::TimeDelayActive);
        }
        // Une seule requestSeed, aucune sendKey, aucun réessai.
        assert_eq!(request_seed_frames(&link), 1);
        assert_eq!(send_key_frames(&link), 0);
    }

    #[test]
    fn exceeded_attempts_is_locked() {
        let mut link = open(nrc_on_seed_ecm(0x36));
        {
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut gm = GmlanClient::new(chan);
            let mut sa = SecurityAccess::new(&mut gm);
            let outcome = sa.unlock(0x01, &fake_algo()).unwrap();
            assert_eq!(outcome, UnlockOutcome::Locked { nrc: 0x36 });
        }
        assert_eq!(request_seed_frames(&link), 1);
        assert_eq!(send_key_frames(&link), 0);
    }

    #[test]
    fn lockout_nrc_after_valid_seed_on_send_key_is_not_retried() {
        // Graine valide à la requestSeed, PUIS 7F 27 37 en réponse à la sendKey :
        // le verrouillage tombe APRÈS l'envoi de la clé (chemin parse_key →
        // Negative → refused), pas dès la requestSeed. Prouve que l'issue est le
        // bon UnlockOutcome de verrouillage, SANS réémission, et qu'il y a eu
        // exactement une requestSeed et une sendKey.
        for (nrc, want) in [
            (0x37u8, UnlockOutcome::TimeDelayActive),
            (0x36u8, UnlockOutcome::Locked { nrc: 0x36 }),
        ] {
            let mut link = open(nrc_on_key_ecm(0x4321, nrc));
            {
                let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
                let mut gm = GmlanClient::new(chan);
                let mut sa = SecurityAccess::new(&mut gm);
                let outcome = sa.unlock(0x01, &fake_algo()).unwrap();
                assert_eq!(outcome, want);
                assert!(!outcome.is_unlocked());
            }
            // Doctrine : la sendKey a bien été émise (une fois), puis arrêt — aucun
            // réessai de graine ni de clé.
            assert_eq!(request_seed_frames(&link), 1);
            assert_eq!(send_key_frames(&link), 1);
        }
    }

    #[test]
    fn other_nrc_is_a_structured_error_no_panic() {
        // 0x33 securityAccessDenied : ni une issue de verrouillage, ni un
        // réessai — une erreur structurée.
        let mut link = open(nrc_on_seed_ecm(0x33));
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut gm = GmlanClient::new(chan);
        let mut sa = SecurityAccess::new(&mut gm);
        match sa.unlock(0x01, &fake_algo()).unwrap_err() {
            SecAccessError::Negative { nrc } => assert_eq!(nrc, Nrc::SecurityAccessDenied),
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn truncated_seed_response_errs_without_panic() {
        // ECM qui renvoie une graine tronquée (67 01, 2 octets).
        let ecu = SimEcu::new(
            Bus::P,
            addr::ECM_REQUEST,
            addr::ECM_RESPONSE,
            |req| match req.first().copied() {
                Some(0x27) => vec![vec![0x67, 0x01]],
                Some(sid) => vec![vec![0x7F, sid, 0x11]],
                None => Vec::new(),
            },
        );
        let mut link = open(ecu);
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut gm = GmlanClient::new(chan);
        let mut sa = SecurityAccess::new(&mut gm);
        match sa.unlock(0x01, &fake_algo()).unwrap_err() {
            SecAccessError::Malformed(crate::Malformed::SeedTooShort { len }) => {
                assert_eq!(len, 2)
            }
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn events_trace_a_successful_unlock() {
        // Un Sink de test qui collecte les événements.
        #[derive(Default)]
        struct Collect(Vec<SecAccessEvent>);
        impl SecAccessSink for Collect {
            fn emit(&mut self, ev: SecAccessEvent) {
                self.0.push(ev);
            }
        }
        let mut link = open(seedkey_ecm(0x4321));
        let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
        let mut gm = GmlanClient::new(chan);
        let mut sa = SecurityAccess::new(&mut gm);
        let mut sink = Collect::default();
        let outcome = sa.unlock_with(0x01, &fake_algo(), &mut sink).unwrap();
        assert_eq!(outcome, UnlockOutcome::Unlocked);
        // Attendu : RequestingSeed, SeedReceived, SendingKey, Unlocked.
        assert!(matches!(
            sink.0[0],
            SecAccessEvent::RequestingSeed { level: 1 }
        ));
        assert!(matches!(
            sink.0[1],
            SecAccessEvent::SeedReceived {
                level: 1,
                seed: 0x4321
            }
        ));
        assert!(matches!(
            sink.0[2],
            SecAccessEvent::SendingKey { level: 1, .. }
        ));
        assert!(matches!(sink.0[3], SecAccessEvent::Unlocked { level: 1 }));
    }

    #[test]
    fn even_level_is_rejected_before_any_frame() {
        // Un level pair (0x02) est une erreur d'appelant : refus immédiat, AUCUNE
        // trame 0x27 émise sur le bus (ni requestSeed ni sendKey).
        let mut link = open(seedkey_ecm(0x4321));
        {
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut gm = GmlanClient::new(chan);
            let mut sa = SecurityAccess::new(&mut gm);
            match sa.unlock(0x02, &fake_algo()).unwrap_err() {
                SecAccessError::EvenLevel { level } => assert_eq!(level, 0x02),
                e => panic!("{e:?}"),
            }
        }
        assert_eq!(request_seed_frames(&link), 0);
        assert_eq!(send_key_frames(&link), 0);
    }

    #[test]
    fn keep_alive_sends_only_tester_present() {
        let mut link = open(seedkey_ecm(0x4321));
        {
            let chan = IsoTpChannel::new(&mut link, addr::ecm(Bus::P));
            let mut gm = GmlanClient::new(chan);
            let mut sa = SecurityAccess::new(&mut gm);
            // interval nul : déterministe et instantané (pas de sleep réel).
            sa.keep_alive(3, Duration::ZERO).unwrap();
        }
        // Trois TesterPresent (01 3E en SF), et AUCUN 0x27.
        let tp = link
            .log
            .iter()
            .filter(|f| f.id == addr::ECM_REQUEST && f.data.get(1) == Some(&0x3E))
            .count();
        assert_eq!(tp, 3);
        assert_eq!(request_seed_frames(&link), 0);
        assert_eq!(send_key_frames(&link), 0);
    }

    #[test]
    fn unlock_outcome_serializes() {
        // UnlockOutcome est sérialisable pour les rapports (tag "outcome").
        let json = serde_json::to_string(&UnlockOutcome::Locked { nrc: 0x36 }).unwrap();
        assert!(json.contains("\"outcome\":\"locked\""));
        assert!(json.contains("\"nrc\":54")); // 0x36
    }
}
