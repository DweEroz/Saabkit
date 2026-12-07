# saabkit

*Nom provisoire.* Outil libre de diagnostic, puis de codage, pour la
**Saab 9-3 II** (9440, 2003-2012), essence et diesel. Un binaire, zéro
prérequis propriétaire, lecture seule par défaut.

Calqué sur [bimmerkit](https://github.com/DweEroz) (même auteur) : Rust,
AGPL-3.0, architecture en couches, sauvegarde vérifiée avant toute écriture.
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

AGPL-3.0-only. Aucune donnée propriétaire GM/Saab n'est ni distribuée ni
versionnée dans ce dépôt.
