// SPDX-License-Identifier: AGPL-3.0-only
//! GMLAN (GM GMW3110) — couche protocole de saabkit. À VENIR (jalon 1c).
//!
//! Forme prévue (reprise de `bk-uds` de bimmerkit) : fonctions pures
//! `request_*` / `parse_*` testées sur vecteurs d'octets, plus un
//! `GmlanClient<T>` au-dessus d'un canal ISO-TP de `sk-transport`.
//!
//! Décision de conception (docs/EDC16.md) : le calculateur diesel EDC16C39
//! a un cœur KWP2000 mais l'intégration GM l'habille très probablement en
//! GMLAN (0x7E0/0x7E8, comme le Trionic 8). On vise GMLAN ; le jeu de
//! services KWP (0x21 lecture, 0x18 défauts) reste le repli à confirmer
//! câble en main. `TODO(verify-on-car)`.
