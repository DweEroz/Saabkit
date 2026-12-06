// SPDX-License-Identifier: AGPL-3.0-only
//! `sk-seckey` — calcul et **récupération hors ligne** d'algorithmes seed/key
//! de l'accès sécurité GMLAN (service 0x27).
//!
//! Crate **pure et hors ligne**, délibérément **isolée** : elle ne dépend ni de
//! `sk-transport` ni de `sk-gmlan` et **n'émet rien sur un bus**. Elle ne fait
//! que *calculer* des clés à partir d'une graine ([`SeedKeyAlgorithm`]) et
//! *retrouver* les constantes d'un algorithme à partir de paires (graine, clé)
//! capturées sur le PC ([`recover`]). Voir `docs/SECKEY.md` et
//! `docs/SECURITY-ACCESS.md`.
//!
//! # Pourquoi hors ligne
//!
//! L'espace de clés est de 16 bits (graine 2 octets → clé 2 octets, confirmé
//! Scapy `XShortField` et roffe/gocan, cf. docs/SECKEY.md §1). Marteler l'ECU
//! est inutile : les ECU GMLAN verrouillent le service 0x27 après ~3 échecs
//! (NRC 0x36/0x37, docs/SECURITY-ACCESS.md). Le travail utile est de
//! **retrouver la fonction** hors ligne, contre des paires connues, puis de
//! calculer la clé instantanément. Le PC n'a aucune des limites de la voiture.
//!
//! # Hors périmètre (volontairement absent)
//!
//! Aucun échange 0x27 réel (requestSeed/sendKey), aucune gestion en direct des
//! NRC 0x35/0x36/0x37 : cela vivra plus tard, ailleurs (`sk-gmlan` ou un
//! client), **sous garde explicite**. `sk-seckey` ne touche pas au bus.
//!
//! # Aucune donnée propriétaire
//!
//! Aucune constante seed/key réelle n'est codée ici. On n'implémente que la
//! *forme* d'un algorithme publiquement documenté (voir [`algorithm`]) ; les
//! constantes réelles se **reconstruisent** depuis des paires capturées via
//! [`recover`], elles ne se copient d'aucune source (CLAUDE.md, docs/SECKEY.md
//! §règle de provenance).
//!
//! # `Display`
//!
//! Comme les autres crates de bibliothèque de saabkit, celle-ci n'affiche rien
//! et ses `Display` sont un anglais technique court pour les logs ; le texte
//! utilisateur FR/EN vit dans les catalogues des binaires.

pub mod algorithm;
pub mod recover;

pub use algorithm::{GmShiftXorSub, SeedKeyAlgorithm};
pub use recover::{recover, Recovery, MAX_LISTED_CANDIDATES};
