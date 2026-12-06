# Accès diagnostic du Bosch EDC16C39 (diesel Z19DTH) — défriche

*Recherche du 6 décembre 2026. Calculateur moteur de la voiture de test
(9-3 2007 1.9 TiD). Le module le moins couvert par l'open source : ce
document rassemble ce qui est établi et ce qui reste à prouver câble en
main.* Sources : **[PSA-RE]** = prototux/PSA-RE (Apache-2.0),
**[TCL]** = TrionicCANLib (sans licence, faits seulement), **[bdmtoy]** =
ChristianIvarsson/bdmtoy (sans licence), **[forum]** = forums cités.

## Matériel (confirmé)

- EDC16C39 = calculateur Bosch sur MCU **NXP/Freescale MPC562**, image flash
  **256 Kio** (0x40000). [PSA-RE, openremap-core]
- Existe en variantes **CAN** et **K-Line** (`EDC16C39__CAN_`,
  `EDC16C39__K-Line_`). Sur le 9440 il est sur le **P-bus CAN** (broches
  calculateur 84/83). [autodiag2/database, WIS]

## Protocole : cœur KWP2000, habillage GM probable

- **Le cœur de l'EDC16 est un ECU KWP2000** (ISO 14230). Jeu de services
  démontré sur l'application **PSA/Fiat** [PSA-RE] :
  `0x11 0x14 0x17 0x18 0x1A 0x21 0x30 0x31 0x32 0x3B 0x3E 0x81 0x82`.
- **L'adressage PSA (0x6A8/0x688) ne vaut PAS pour le 9440** — à écarter.
- **TrionicCANLib classe l'EDC16C39 dans la famille GM** (`SeedKeyGM`), pas
  PSA. [TCL] Comme le Trionic 8 parle GMLAN sur 0x7E0/0x7E8, l'intégration
  GM/Saab du diesel parle **très probablement GMLAN** aussi.
- **Décision de conception** : on vise **GMLAN sur 0x7E0/0x7E8**, adresse
  fonctionnelle 0x101 + adresse étendue 0xFE, comme le T8. Le jeu KWP
  (0x21 lecture par identifiant local, 0x18 défauts) est le **repli** si la
  voiture répond autrement. Les deux sont `TODO(verify-on-car)`.

## Services par usage (à confirmer sur le 9440)

| Usage | KWP (app PSA, confirmé) | GMLAN (hypothèse GM) |
|---|---|---|
| Identification | `1A 97` (réf. Bosch BCD) | `1A <DID>` |
| Défauts | `18` readDTCByStatus, `14` clear, `17` status | `A9` / `A2`, `04` clear |
| Valeurs live | `21 <LID>` | `AA` (DPID) / `22 <DID>` |
| Écriture config | `3B <LID>` | `3B` / `AE` DeviceControl |
| Routines | `31`/`32`/`33` | `31` + routines |
| Accès sécurité | `27` | `27` |
| Flash | `10`→`27`→`34`→`36`→`37` | session prog + `34`/`36` |

## Codes injecteurs (IMA)

- Injecteurs Bosch EDC16 : codes **IMA de 7 à 8 caractères** (conflits
  d'outils fréquents sur 7 vs 8). [forum : fiatforum, mhhauto]
- Écrits via **`0x3B` (writeDataByLocalIdentifier) et/ou routines `0x31`,
  sous accès sécurité**. [PSA-RE]
- DID/LID exacts côté GM/Saab : **non vérifié**. À capturer en Tech2Win.

## Accès sécurité 0x27

- **Famille GM, graine 2 octets, un seul niveau** pour l'EDC16C39 [TCL,
  faits seulement — ne pas copier la table, dépôt sans licence].
- Côté PSA : déverrouillages **distincts** pour *download* (flash) et
  *coding/config*. [PSA-RE] Même logique attendue côté GM.
- **Requise pour** : flasher, et écrire la config (donc a priori les codes
  injecteurs / apprentissages). **Pas** pour lire défauts/valeurs.
- Politique projet : `docs/SECURITY-ACCESS.md` (bruteforce autorisé,
  priorité à la récupération d'algorithme depuis une paire capturée).

## Flash / mémoire (phase 6)

- **Par OBD : jouable** (MPPS annonce EDC16 par K+CAN ; schéma
  `10`→`27`→`34`→`36`→`37`). [forum]
- **Par banc / BDM** : maîtrisé pour Saab — **correcteur de checksum
  EDC16C39 spécifique Saab** dans bdmtoy (`csum_16c39.c`,
  `c39_csum_SAAB95`). [bdmtoy, faits seulement]
- L'OBD est le plan A ; le banc/BDM le filet de secours.

## Projets exploitables (EDC16, toutes marques)

| Dépôt | Licence | Réutilisation |
|---|---|---|
| prototux/PSA-RE | Apache-2.0 | **faits + données** (sémantique KWP EDC16 ; adressage PSA) |
| ludwig-v/arduino-psa-diag | GPL-3.0 | combinable ; réf. protocole 0x27 download/coding |
| ludwig-v/psa-seedkey-algorithm | GPL-3.0 | combinable ; ère PSA, pas GM |
| v-arapidis/openremap-core | MIT | réutilisable ; identification/variantes |
| TrionicCANLib, bdmtoy | aucune | **faits seulement**, ne pas copier |

## À prouver câble en main

1. IDs CAN requête/réponse réels du calculateur diesel du 9440 (hypothèse
   0x7E0/0x7E8).
2. GMLAN vs KWP pour les services de lecture/écriture.
3. Mapping DID/LID GM exact (VIN, réf. Bosch 0281…, pression rail, codes
   injecteurs, régénération FAP).
4. Niveau 0x27 exact pour écrire les codes injecteurs vs flasher.
5. Flash OBD suffisant, ou banc obligatoire selon la version.
