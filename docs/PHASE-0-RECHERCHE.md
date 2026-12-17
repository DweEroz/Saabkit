# saabkit — Phase 0 : synthèse de recherche

*Nom provisoire. Équivalent de bimmerkit pour Saab 9-3 II (9440, 2003-2012).
Rédigé le 6 décembre 2026. Aucune ligne de code à ce stade.*

Conventions de source : **[WIS]** = Saab WIS en ligne (saabwisonline.com),
**[code]** = lu dans le source d'un projet libre, **[manuel]** = doc
constructeur du matériel, **« non vérifié »** = aucune source trouvée, à
confirmer câble en main.

---

## 0. En une page

- **La cible est accessible.** Deux bus CAN arrivent à la prise OBD :
  P-bus 500 kbit/s (broches 6/14) et I-bus single-wire 33,3 kbit/s
  (broche 1). Le Chipsoft J2534 Pro sait parler aux deux. Le CIM ne route
  **pas** le diagnostic : il faut l'interface single-wire sur la broche 1
  pour atteindre l'I-bus. **[WIS][code][manuel]**
- **Le protocole est GMLAN (GMW3110)**, pas KWP2000 ni UDS. C'est un cousin
  GM de l'UDS, avec ses propres services ($1A, $A9, $AA, $AE, $A5, $27…).
  Une liste publique existe (Scapy). **[code]**
- **On a un modèle de code réutilisable** : `gocan` (MIT, pour les Saab
  Trionic) fait déjà GMLAN + ISO-TP + J2534 SW-CAN sur la broche 1. On le
  **porte** (Go → Rust), on ne le copie pas.
- **Le problème 32/64 bits de la DLL disparaît** grâce au crate
  `chipsoft-j2534` qui pilote l'adaptateur par le port série. Jeune (4
  jours), à valider.
- **Angle mort : ton diesel.** L'EDC16C39 du Z19DTH est le module le moins
  couvert par l'open source (désactivé dans TrionicCANLib). Lecture OBD/
  GMLAN générique : OK. Codage spécifique EDC16 : terrain vierge, à
  défricher par capture Tech2Win.
- **L'accès sécurité 0x27 n'est pas un obstacle** pour lire/effacer les
  défauts et lire les valeurs, ni pour écrire la config de certains modules
  I-bus (UEC, REC). Il l'est pour programmer et pour l'antidémarrage. La
  politique est fixée (docs/SECURITY-ACCESS.md).

---

## 1. Faits établis (points « à vérifier » du brief, levés)

### Brochage OBD (DLC 445) — **confirmé [WIS]**

| Fil | Broche DLC | Couleur | Bus |
|---|---|---|---|
| HS1 | 6 | bleu | P-bus CAN-H, 500 kbit/s |
| HS2 | 14 | blanc | P-bus CAN-L, 500 kbit/s |
| LS1 | 1 | vert | I-bus single-wire, 33,3 kbit/s |
| +30 | 16 | — | alimentation (fusible 11) |
| masse | 4, 5 | — | — |

Source : schéma WIS du DLC, identique de MY2003 à MY2012
(`saabwisonline.com/.../data-link-connector`, image `f6i04.svg`). Les trois
fils de bus partent du connecteur K25 du CIM. **Pas de K-line (broche 7)
sur le 9440** : la fiche du calculateur EDC16 (595) ne liste que « 84(B)
P-bus + / 83(B) P-bus - ». Le brief supposait ce brochage ; il est confirmé.

### Vitesses de bus — **confirmé [WIS]**
P-bus = CAN 2 fils 500 kbit/s ; I-bus = GMLAN single-wire 33,3 kbit/s.
Conforme au brief.

### Protocole de diagnostic — **GMLAN, confirmé [code]**
- Trionic 8 (ECM essence) : GMLAN sur 0x7E0 (requête) / 0x7E8 (réponse) /
  0x5E8 (flux UUDT). L'hypothèse « KWP2000 sur 0x7E0/0x7E8 » est **réfutée** :
  le KWP-over-CAN (0x220/0x238/0x240/0x258/0x266) ne concerne que le
  **Trionic 7** du 9-3 I / 9-5, pas le 9440.
- Requête fonctionnelle : **0x101 avec adresse étendue 0xFE**. TesterPresent =
  `0x101 : FE 01 3E`. [code gocan, scapy]
- Services GMLAN publics (liste Scapy, GPL-2.0, à lire comme fait, pas à
  copier) : 0x04, 0x10, 0x12, 0x1A, 0x20, 0x22, 0x23, 0x27, 0x28, 0x2C,
  0x2D, 0x34, 0x36, 0x3B, 0x3E, 0xA2, 0xA5, 0xA9, 0xAA, 0xAE.
- La norme **GMW3110 elle-même est payante** (285 pages). On s'appuie sur
  les sources publiques (Scapy, gocan) et nos captures.

### Accès I-bus — **direct, confirmé [WIS][code]**
Le Tech2 « communicates directly with the various control modules on the P
and I-bus ». Le CIM relaie les messages **normaux** entre bus, mais aucun
routage des requêtes de **diagnostic** du P-bus vers l'I-bus n'est
documenté. **Conclusion : il faut une interface single-wire sur la broche 1
pour l'I-bus.** (Seule passerelle de diagnostic documentée : l'ICM pour un
O-bus optique, uniquement MY2003.)

### Modules par bus — **liste WIS (MY2007)**
- **P-bus** : ECM (T8 589 / Simtec 705 / ME9 V6 / Diesel 595), TCM (502),
  UEC (342), AHL (664), ESP/TCS (671/382), capteur de lacet (658), CIM
  (703a), direction assistée (745).
- **I-bus** : CIM, REC (701), chauffage auxiliaire, modules de porte, SPA,
  toit ouvrant, MIU (540), Airbag (331), BCM (707), SLM, siège conducteur,
  UEC, ACC (216), autoradio, OnStar, TMC, radio satellite, UHP.
- **UEC et CIM sont sur les deux bus.** Le Tech2 interroge d'abord la **MIU**,
  qui contient la liste des modules. Passerelle P↔I = CIM ; en MY2012 le BCM
  relie les deux boucles I-bus.

### IDs CAN de diagnostic — **partiels, confirmés par code**

| Module | Requête | Réponse | UUDT | Source |
|---|---|---|---|---|
| ECM T8 (essence) | 0x7E0 | 0x7E8 | 0x5E8 | TrionicCANLib |
| MCP (coproc. T8) | 0x011 | 0x311 | — | TrionicCANLib |
| CIM | 0x245 | 0x645 | 0x545 | TrionicCANLib |
| UEC | 0x24F | 0x64F | — | roffe/hcd |
| REC | 0x249 | 0x649 | — | roffe/hcd |
| TCM | 0x7E1 | 0x7E9 | 0x5E9 | **source faible, non vérifié** |
| ICM2 | 0x247 | 0x647 | 0x547 | **source faible, non vérifié** |

Les autres modules : **non vérifié**. À trouver sur la voiture en balayant
0x240–0x25F et 0x7E0–0x7E7 sur les deux bus (c'est un livrable de la phase 2).

---

## 2. Ce qui reste ouvert (à lever câble en main ou en phase 4)

1. **L'EDC16C39 du Z19DTH : protocole et IDs non vérifiés.** Il est sur le
   P-bus (broches 84/83). GMLAN sur 0x7E0/0x7E8 comme le T8 est **plausible
   mais sans source**. Aucun outil open-source ne le gère (entrée
   `EDC16C39` commentée dans TrionicCANLib ; goCANFlasher = T5/T7/T8 seul).
   C'est le gros morceau à défricher. Vérifier aussi la **date de
   fabrication** de la voiture : l'EDC16C39 est confirmé à partir de la
   semaine 44/2006 ; avant, le WIS dit seulement « EDC16 (595) ».
2. **IDs de diagnostic de la plupart des modules** (TCM confirmé seulement
   par source faible ; MIU, ABS, airbag, portes, etc. inconnus).
3. **Mode CANHacker du Chipsoft** : donne-t-il accès au single-wire (broche
   1) ou seulement 6/14 ? Format exact de la commande de débit pour 33,3k ?
   **Non vérifié** — le manuel n'en dit rien. (Pour le mode J2534, le
   single-wire broche 1 est confirmé.)
4. **Format du log du driver Chipsoft** (`options.json` : clés `LogLevel`,
   `OpenPort2Mode`, `RemapAUXToPIN` confirmées ; emplacement et format du
   fichier journal **non documentés**).
5. **Réveil haute tension SW-CAN** : le flag `SW_CAN_HV_TX` (0x400) existe,
   mais rien ne prouve que le firmware Chipsoft l'applique. À tester.
6. **Architecture de la DLL (32/64 bits)** : sans objet si on passe par le
   crate série `chipsoft-j2534` ; sinon à lire dans le registre une fois le
   pilote installé (rien n'est installé aujourd'hui sur le PC).

---

## 3. Réutilisation de bimmerkit : ce qui se reprend, ce qui change

L'**architecture en quatre couches** de bimmerkit se reprend telle quelle,
ainsi que ses **principes** : un binaire multiplateforme, lecture seule par
défaut, sauvegarde vérifiée avant écriture, captures locales anonymisées,
textes FR/EN hors des crates de bibliothèque, tests sur backend simulé. Le
**contenu** de la plupart des couches change, parce qu'on passe de BMW
(K-line/D-CAN/ENET, UDS/KWP, fichiers EDIABAS) à GM/Saab (J2534 deux bus,
GMLAN, définitions issues de Tech2).

| Couche bimmerkit | saabkit | Verdict |
|---|---|---|
| **Archi 4 couches, trait `Transport`** | idem | **repris tel quel** (concept) |
| `bk-transport::dcan` (BMW-FAST série) | `sk-transport::j2534` (2 canaux CAN) | **remplacé** |
| `bk-transport::enet` (HSFZ) | — | abandonné (pas de F-series) |
| ISO-TP : implicite (trame BMW-FAST) | **ISO-TP explicite** (ISO 15765-2) | **nouveau** |
| `bk-uds` (UDS ISO 14229) | `sk-gmlan` (GMW3110) | **réécrit**, même forme (fns pures `request_`/`parse_` + client) |
| `bk-kwp` (KWP2000) | — | sans objet |
| `bk-obd` (OBD-II SAE J1979) | `sk-obd` | **porté presque tel quel** (norme publique) |
| `bk-ediabas` (interpréteur .prg BMW) | — | **supprimé** ; l'« oracle » Saab = captures Tech2Win (phase 4) |
| `bk-coding` : `WriteGuard`, `backup`, `sha256` | `sk-coding` | **porté tel quel** (c'est exactement la doctrine du brief) |
| `bk-coding` : `fa`, `ncs` (codage BMW) | définitions GMLAN (DID, DPID) | **réécrit** |
| `bk-session::gate` (lecture seule) | `sk-session::gate` | **porté**, mais liste des services « lecture » adaptée à GMLAN |
| `bk-session::capture` / oracle / anonymisation VIN | idem | **repris tel quel** (concept) |
| `bk-symptoms` (fiches symptômes) | plus tard | reporté |
| `bk-cli`, `bk-gui` (egui), i18n, `doctor` | idem | **repris** (structure, catalogue FR/EN, GUI egui) |
| `bk-ftdi`, `driver install` (Zadig/FTDI) | — | **supprimé** (J2534 a son propre pilote) |
| — | `sk-seckey` (seed/key, bruteforce) | **nouveau** (voir SECURITY-ACCESS.md) |

**Disposition de crates proposée** (préfixe `sk-`, à valider — voir
questions) :
`sk-transport` (J2534 + ISO-TP + mock), `sk-gmlan`, `sk-obd`, `sk-data`,
`sk-coding`, `sk-session`, `sk-seckey`, `sk-cli`, `sk-gui`.

**Trois différences structurelles à acter dès la phase 1 :**
1. **Deux bus simultanés.** bimmerkit gérait une ligne à la fois ; ici P-bus
   et I-bus sont deux canaux CAN ouverts en parallèle sur le même
   adaptateur. Le trait transport doit porter la notion de canal/bus.
2. **ISO-TP à notre charge.** Tous les outils existants (gocan,
   TrionicCANLib, tech2win_d-pdu) font l'ISO-TP eux-mêmes sur du CAN brut,
   sans utiliser `ISO15765` du J2534. On fera pareil : contrôle total,
   portable sur le mode CANHacker/SLCAN si besoin.
3. **L'oracle n'est plus un fichier, c'est une capture.** bimmerkit lit les
   `.prg` de l'utilisateur comme oracle. saabkit n'a pas d'équivalent
   distribuable ; sa matière première de définitions, ce sont les sessions
   Tech2Win capturées (phase 4). La couche `sk-data` est donc alimentée par
   nos captures + données communautaires, pas par un interpréteur.

---

## 4. Projets existants : licences et réutilisation

| Projet | Licence (preuve) | Verdict MPL-2.0 |
|---|---|---|
| **roffe/gocan** (gmlan, J2534 SW-CAN) | MIT (`LICENSE.md`) | **code réutilisable** — référence n°1 |
| leighleighleigh/saab-93NG-IBUS | MIT | code (carte I-bus partielle) |
| dankfred/saab93-openauto-integration | MIT | code (IDs I-bus) |
| wattzor/saab-9-3-canbus-trailer-emulator | MIT | code (IDs I-bus) |
| saab-93NG-bluetooth-aux | GPL-3.0 | **faits seulement** (GPL, non incorporable en MPL) |
| cimtool, ecu_diagnostics | GPL-3.0 | **faits seulement** (GPL, non incorporable en MPL) |
| j2534_rust, automotive_diag, tech2-rs | MIT / MIT-Apache | compatibles |
| tech2wiki (texte) | CC0-1.0 | compatible (liste des fonctions Tech2) |
| **TrionicCANLib** (T8, CIM, seed/key) | **aucune** | **faits seulement** |
| goCANFlasher, Just4Trionic, hcd, tech2win_d-pdu | **aucune** | **faits seulement** |
| txlogger | PUSU-1.0 (non libre) | non réutilisable |
| SAAB_SUITE | propriétaire | non réutilisable |
| chipsoft-j2534 | MIT OR Apache-2.0 | compatible (pilote série) |

**Attention** : les binaires de cartes PCMCIA Tech2 hébergés dans tech2wiki
sont du **logiciel GM propriétaire** — CC0 ne les couvre pas, on ne les
touche pas. Même politique zéro-donnée-propriétaire que bimmerkit (pas de
firmware, pas d'extraits Tech2/TIS/WIS/GDS2 dans le dépôt).

**Pépites de conception (constats de code, non testés sur voiture) :**
- Moteur T8 : GMLAN 500k, 0x7E0→0x7E8, UUDT 0x5E8.
- Habitacle UEC 0x24F/0x64F, REC 0x249/0x649 : SW-CAN 33,3k, broche 1,
  **écriture `0x3B` sans 0x27 visible** (hcd).
- CIM : 0x245/0x645, accès sécurité propre.
- Config J2534 SW-CAN : `SW_CAN_PS` (0x8008) à 33 333, `J1962_PINS = 0x0100`
  (broche 1), flag `SW_CAN_HV_TX` à chaque trame (gocan).

---

## 5. Matériel et stack J2534

- **Chipsoft J2534 Pro** [manuel chipsoft.com.ua] : SW-CAN sur broche 1,
  « partial J2534-2 ». Débit SW-CAN 2 400–83 333 bit/s. Le SW-CAN **exige la
  tension véhicule** (sinon erreur 0xD4 : il faut la voiture ou une alim 12 V
  sur la broche 16). Contrainte : pas de SW-CAN simultané sur broche 1 **et**
  broches 3-11 — **sans effet pour nous** (on veut broche 1 + broches 6/14,
  autorisé).
- **Deux voies d'accès, à trancher à la phase 1 :**
  - **A. Crate série `chipsoft-j2534`** (MIT/Apache) : pilote l'adaptateur
    par le port série, **sans la DLL** → pas de problème 32/64 bits, portable
    Linux/macOS. Jeune (créé le 2026-12-02), écriture et ISO-TP « not yet
    tested on a vehicle ». **Piste préférée, à sécuriser par un backend de
    secours.**
  - **B. DLL J2534 standard** (`j2534_rust` MIT) : marche avec n'importe quel
    passthru, mais DLL 32 bits → build i686 ou pont inter-processus.
  - Le mock (backend simulé) est la troisième « voie » et la seule utilisée
    jusqu'à ce qu'on ait la voiture.
- **CANable (candleLight/gs_usb)** : **pas d'émetteur-récepteur single-wire**
  → inutile pour l'I-bus. Bon seulement comme second écouteur passif sur le
  P-bus 500k (crates `gsusbio`/`gs_usb`, MIT). Optionnel.
- État du PC : **rien d'installé** (pas de Chipsoft, registre PassThru vide,
  adaptateur jamais branché). Normal en phase 0.

---

## 6. Plan détaillé de la phase 1 — Transport

**But** : parler aux deux bus, encoder/décoder GMLAN sur ISO-TP, tout
journaliser, et pouvoir tout tester **sans voiture** grâce à un backend
simulé. Aucune écriture vers un vrai module dans cette phase.

### Jalon 1a — Socle et simulateur
- Espace de travail Cargo, préfixe de crates, en-têtes SPDX MPL-2.0,
  vérifs locales (fmt, clippy -D warnings, test), catalogue i18n FR/EN repris
  de bimmerkit.
- `sk-transport` : trait transport **à deux canaux** (bus HS 500k / bus SW
  33,3k), `Frame { id, ext_addr, data, bus }`, émission/réception brutes.
- Backend **`mock`** : CAN simulé + quelques ECU GMLAN simulées (ECM 0x7E0,
  un module I-bus 0x24F), avec `7F …78` d'attente. C'est la fondation des
  tests ; on le construit **avant** le vrai câble.

### Jalon 1b — ISO-TP (ISO 15765-2) en pur
- Trame unique (SF), première trame (FF), trames de consécution (CF), trame
  de contrôle de flux (FC) : BS (block size), STmin, remplissage.
- Minuteries N_Bs / N_Cr / N_As, gestion de FC `WAIT` (jusqu'à N, cf. gocan),
  réassemblage, bornes de temps absolues.
- Fonctions pures testées sur vecteurs d'octets (segmentation/réassemblage),
  puis sur le mock.

### Jalon 1c — Adressage et services GMLAN de base (`sk-gmlan`)
- Adressage physique (0x7E0/0x7E8…) et **fonctionnel** (0x101 + adresse
  étendue 0xFE) ; réponses **UUDT** (0x5xx) vs USDT.
- Services minimaux, en fonctions pures `request_`/`parse_` + `GmlanClient<T>` :
  `3E` TesterPresent, `1A` ReadDataByIdentifier, `A9` ReadDiagnosticInfo
  (défauts), `AA` ReadDataByPacketIdentifier (DPID), `10`/`20`
  session/retour normal. Décodage des `7F` (NRC nommés, `78` attente).
- Tout vérifié sur le mock ; rien d'envoyé à une voiture.

### Jalon 1d — Backend réel J2534 (voie A) + journal
- Backend `chipsoft-j2534` (série) derrière le même trait : ouverture des
  deux canaux (HS 500k broches 6/14 ; SW 33,3k broche 1, `J1962_PINS=0x0100`,
  flag HV), `PassThru`-équivalent, lecture/écriture.
- **Journal de toutes les trames** (format de capture repris de bimmerkit :
  horodatage, bus, id, données, délais, NRC, VIN masqué) + validateur de
  schéma.
- Backend de secours (voie B, DLL) esquissé mais non requis pour clôturer la
  phase.

### Sortie de phase 1
Un `sk-cli probe/raw` qui, **sur le simulateur**, ouvre les deux bus, envoie
un TesterPresent fonctionnel, lit un DID, décode une réponse et un NRC, et
écrit un journal validé. Le même binaire prêt à être branché sur le Chipsoft
dès que la voiture est disponible (jalon 1d testé câble en main en phase 2).

---

## 7. Questions avant d'attaquer la phase 1

1. **Nom et préfixe.** « saabkit » et crates `sk-` conviennent, ou tu
   préfères autre chose (le dépôt sera public un jour) ?
2. **Priorité diesel vs confort.** → **Tranché (6 déc. 2026) : EDC16
   d'abord, quitte à défricher.** La phase 1 (transport, ISO-TP, GMLAN) est
   nécessaire dans tous les cas ; l'orientation diesel décide (a) l'ECU
   simulée du mock = un EDC16C39 moteur sur 0x7E0, (b) la cible n°1 du
   balayage et des captures, (c) une recherche dédiée sur l'accès diag de
   l'EDC16C39 (lancée en parallèle). Tech2Win/TIS2000 recherchés par le
   propriétaire pour alimenter la phase 4 et l'accès sécurité.
3. **Tech2 / Tech2Win + TIS2000 : dispo ?** C'est la clé de voûte de la
   phase 4 (définitions des modules **et** capture des paires graine/clé pour
   l'accès sécurité). Tu as un Tech2 (ou Tech2Win + une interface) et un
   TIS2000/GlobalTIS sous la main ? Sans ça, le codage avancé et l'EDC16
   avancent à l'aveugle.
4. **Matériel en main.** Le Chipsoft J2534 Pro est déjà acheté/reçu ? (Rien
   n'est branché sur le PC.) La voiture de test est-elle accessible pour des
   séances, et connaît-on sa **date de fabrication** (pour trancher
   EDC16C39 vs EDC16 antérieur) ?
5. **Seed/key dans le dépôt public ?** Le code d'algorithmes graine/clé
   vit-il dans le dépôt MPL-2.0 public, ou dans un module séparé non publié ?
   (Ta carte blanche couvre le *faire* ; cette question ne porte que sur le
   *publier* — cf. SECURITY-ACCESS.md.)
6. **CANable.** On prévoit le second écouteur P-bus dès le départ, ou on le
   laisse en option « plus tard » ?
