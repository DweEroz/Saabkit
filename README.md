# saabkit

*Nom provisoire.* Outil libre de diagnostic, puis de codage, pour la
**Saab 9-3 II** (9440, 2003-2012), essence et diesel. Un binaire, zéro
prérequis propriétaire, lecture seule par défaut.

Calqué sur [bimmerkit](https://github.com/DweEroz) (même auteur) : Rust,
architecture en couches, sauvegarde vérifiée avant toute écriture.
Objectif de fond : pouvoir diagnostiquer, coder et **pérenniser** des Saab
malgré les barrières virtuelles d'une marque disparue.

- Voiture de test : 9-3 2007 1.9 TiD Z19DTH (Bosch EDC16C39).
- Matériel : interface J2534 (Chipsoft J2534 Pro), PC Windows.
- Bus : P-bus CAN 500 kbit/s (broches 6/14), I-bus single-wire 33,3 kbit/s
  (broche 1). Protocole : GMLAN (GMW3110).

## État

Toute la pile validable **hors voiture** est en place et testée sur backend
simulé : transport 2 bus + ISO-TP, GMLAN lecture seule, session
(scan/identify/défauts), OBD-II, accès sécurité 0x27 (client), seed/key, une
première écriture gardée (effacement de défauts sous `WriteGuard`), un seam
J2534 enfichable, et une **mise en route d'un bloc** (`saabkit bringup`). Rien
n'a encore été validé sur une voiture : voir la liste de contrôle « câble en
main » dans `docs/BRINGUP.md`.

## Documentation

- `docs/PHASE-0-RECHERCHE.md` — synthèse de recherche, plan, réutilisation.
- `docs/EDC16.md` — accès diagnostic du calculateur diesel (défriche).
- `docs/SECURITY-ACCESS.md` — doctrine d'accès sécurité (service 0x27).
- `docs/SECKEY.md` — mécanique seed/key et récupération d'algorithme (défriche).
- `docs/BRINGUP.md` — séquence de mise en route d'un bloc + liste de contrôle câble en main.

## Licence

MPL-2.0 (Mozilla Public License 2.0). Aucune donnée propriétaire GM/Saab
n'est ni distribuée ni versionnée dans ce dépôt.

Certains modules sont portés par l'auteur depuis son propre projet
[bimmerkit](https://github.com/DweEroz), lui distribué sous AGPL-3.0 ; seul
détenteur des droits sur les deux, l'auteur en licencie ici les copies sous
MPL-2.0. Les en-têtes de fichier (SPDX) font foi. Ce choix de licence permet
le regroupement avec le projet communautaire
[OpenSAAB](https://github.com/djfremen/OpenSAAB-T2) (également MPL-2.0).
