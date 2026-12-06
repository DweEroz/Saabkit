// SPDX-License-Identifier: AGPL-3.0-only
//! Doctrine d'écriture de saabkit : **aucune écriture vers un calculateur
//! sans sauvegarde vérifiée au préalable** (docs/SECURITY-ACCESS.md, règle 1
//! ; CLAUDE.md). Trois briques, portées de `bk-coding` de bimmerkit :
//!
//! - [`sha256`] : SHA-256 autonome (FIPS 180-4), pour le fichier
//!   `SHA256SUMS` d'un lot de sauvegarde ;
//! - [`backup`] : un lot de sauvegarde par lecture (dossier, `manifest.json`,
//!   octets bruts + résultats typés par job, `SHA256SUMS`), écrit sous un nom
//!   provisoire, relu du disque, puis renommé ; la vérification relit le
//!   calculateur et compare octet pour octet ;
//! - [`guard`] : la garde [`guard::WriteGuard`] que toute future écriture doit
//!   franchir : elle n'existe que si la sauvegarde la plus récente du
//!   calculateur est présente, intègre, vérifiée par relecture et récente.
//!
//! **Adaptation par rapport à bimmerkit.** La lecture du calculateur est
//! abstraite derrière le trait injecté [`backup::EcuReader`] : sk-coding ne
//! dépend ni de `sk-transport` ni de `sk-gmlan`. Le vrai lecteur GMLAN/KWP se
//! branchera plus tard ; les tests utilisent un lecteur factice.
//!
//! Crate de bibliothèque : rien n'est affiché. Les erreurs sont structurées
//! et leur `Display` est un court texte technique en anglais (CLAUDE.md) ; le
//! texte utilisateur FR/EN vit dans les catalogues des binaires.

pub mod backup;
pub mod guard;
pub mod sha256;
pub mod time;
pub mod vin;
