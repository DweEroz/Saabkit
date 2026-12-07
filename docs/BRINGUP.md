<!-- SPDX-License-Identifier: AGPL-3.0-only -->
# Mise en route (« bring-up ») — tout tester d'un bloc le jour de la voiture

Ce document décrit la **séquence de mise en route** de saabkit : une seule
commande qui balaie toute la surface diagnostique **en lecture seule**, et la
**liste de contrôle « câble en main »** (tous les `TODO(verify-on-car)` du
dépôt regroupés par thème). L'objectif : le jour où l'interface est branchée
sur la 9-3 II, pouvoir tout exercer d'un trait, puis confirmer point par point
ce qui n'a pu être prouvé que sur le backend simulé.

> **Rappel de sûreté.** Par défaut saabkit ne fait que lire. Toute écriture est
> une commande distincte, explicite, sous garde (`WriteGuard`) et sauvegarde
> vérifiée. L'accès sécurité 0x27 n'est **pas** dans la mise en route (doctrine
> anti-verrouillage : une seule passe, aucun réessai — voir
> [SECURITY-ACCESS.md](SECURITY-ACCESS.md) et [SECKEY.md](SECKEY.md)).

## 1. La commande

```
saabkit bringup            # rapport texte (FR/EN selon --lang / l'environnement)
saabkit bringup --json     # agrégat structuré { modules, obd }
```

En une passe, `bringup` enchaîne, **sans jamais écrire** :

1. **scan** — un TesterPresent (`0x3E`) physique sur chaque module de
   l'inventaire 9-3 II ; rapporte présent / absent / erreur, puis un résumé
   `X/Y présents`.
2. **identify** — sur chaque module **présent**, lecture du VIN
   (`0x1A 0x90` ReadDataByIdentifier).
3. **dtc** — sur chaque présent, lecture et décodage des défauts
   (`0xA9 0x80 0xFF` ReadDiagnosticInformation).
4. **obd** — relevé OBD-II de l'ECM (SAE J1979, modes `0x01`/`0x03`/`0x09`) :
   régime, vitesse, température liquide, défauts stockés, VIN.

Un module muet est rapporté « absent » sans faire échouer la passe ; un module
qui répond par un NRC est rapporté tel quel. Un échec de la section OBD est
rapporté (ligne texte, ou champ `"error"` dans l'agrégat JSON) **sans** avorter
le reste : la mise en route « balaie toute la surface » même en terrain partiel.

Code de sortie : `0` dès que la passe s'exécute (l'information **est** le
résultat), comme les autres lectures.

## 2. Brancher le matériel (J2534)

Aujourd'hui seul le backend **simulé** (`--backend mock`, défaut) existe ;
`--backend j2534` est refusé proprement. La couche transport expose déjà le
**seam** `sk_transport::j2534` : un trait `PassThru` + `J2534Link` qui ouvre les
deux bus Saab (P-bus CAN 500k broches 6/14, I-bus SW-CAN 33,3k broche 1),
**déjà testé contre un `PassThru` simulé**. Le jour de la voiture, le seul code
à écrire est **l'implémentation du trait `PassThru`** pour l'appareil réel,
puis à la câbler dans `sk-cli::open_link` et `resolve_backend`.

Contrainte matérielle connue (voir [PHASE-0-RECHERCHE.md](PHASE-0-RECHERCHE.md)
§5) : la DLL J2534 du Chipsoft est **32 bits** ; un binaire 64 bits ne peut pas
la charger. Deux voies pour l'implémentation de `PassThru` : un pont vers un
helper 32 bits, ou un pilote série direct de l'adaptateur. Le choix est laissé
ouvert, derrière le seam.

## 3. Écritures (hors mise en route, sous garde)

- **Effacer les défauts** : `saabkit clear-dtc [MODULE]` (ECM par défaut). Sans
  `--confirm`, simulation (montre ce qui serait effacé, n'écrit rien). Avec
  `--confirm` : sauvegarde vérifiée du module → `WriteGuard` → effacement `0x04`
  sous garde. CIM, antidémarrage et clés restent **hors périmètre d'écriture**.
- **Accès sécurité 0x27** (`sk-secaccess`) : déverrouillage une passe
  (requestSeed + au plus une sendKey), jamais en boucle, arrêt distinct sur
  0x35/0x36/0x37. Nécessite un algorithme seed/key (récupéré de paires
  capturées via `sk-seckey`). N'est pas appelé par `bringup`.

## 4. Liste de contrôle « câble en main » (`TODO(verify-on-car)`)

Tout ce qui n'a pu être posé que par source publique ou hypothèse, à confirmer
sur la voiture. Chaque point renvoie au code qui le porte.

### 4.1 Adressage et inventaire
- [ ] **IDs CAN de l'ECM EDC16C39 diesel** : `0x7E0/0x7E8` est une hypothèse de
      conception (le T8 essence est confirmé TrionicCANLib, pas le diesel 9440).
      — `sk-session/src/inventory.rs`, `docs/EDC16.md`.
- [ ] **IDs de diagnostic I-bus** UEC (`0x24F/0x64F`) et REC (`0x249/0x649`) :
      source roffe/hcd, non vérifiés. — `sk-session/src/inventory.rs`.
- [ ] **Bus de diagnostic du CIM** et **IDs du TCM** (source faible). —
      `sk-session/src/inventory.rs`.
- [ ] **Adresse étendue I-bus / comportement multi-réponses** du canal
      fonctionnel et des flux 0x5xx. — `sk-gmlan/src/lib.rs`,
      `sk-transport/src/mock.rs`.

### 4.2 Services GMLAN
- [ ] **DID d'identification** au-delà du VIN (numéro de pièce `0x??`, nom
      système, date de programmation) : présence et format GM/Saab non
      confirmés — non lus aujourd'hui. — `sk-gmlan/src/services.rs`,
      `sk-session/src/ops.rs`.
- [ ] **Lecture des défauts `0xA9`** : sous-fonction `0x80` et disposition
      exacte de la réponse. — `sk-gmlan/src/services.rs`.
- [ ] **Sémantique de l'octet d'état DTC GMLAN** (bit testFailed / « actif ») :
      l'octet brut est conservé faute de sémantique prouvée. —
      `sk-gmlan/src/dtc.rs`.
- [ ] **Temporisations** P2 / P2\* et tolérance au `7F xx 78` responsePending
      (reprises de bimmerkit, à ajuster). — `sk-gmlan/src/client.rs`.
- [ ] **Lecture de données dynamiques (DPID)** et flux **UUDT** périodique de
      l'ECM : non traités. — `sk-gmlan/src/services.rs`, `lib.rs`.

### 4.3 OBD-II (Z19DTH diesel)
- [ ] **PID réellement supportés** par le Z19DTH, et **longueurs réelles** des
      PID. — `sk-obd/src/services.rs`, `lib.rs`, `docs/EDC16.md`.
- [ ] **Sémantique du compteur de défauts stockés** (mode `0x03`) selon l'ECU. —
      `sk-obd/src/services.rs`.
- [ ] **Disposition du mode `0x09`** (VIN / nom d'ECU), longueur réelle. —
      `sk-obd/src/services.rs`.

### 4.4 Accès sécurité 0x27 (`sk-secaccess`, `sk-seckey`)
- [ ] **Niveau(x) réellement exigés par le 9440** (gocan expose `0x01`,
      `0xFB`, `0xFD` ; lequel pour lecture/codage vs flash ?). —
      `sk-secaccess/src/service.rs`, `sk-seckey/src/algorithm.rs`.
- [ ] **Taille de graine sur l'EDC16C39** : supposée 2 octets (Trionic 8) ; le
      client **refuse** une graine plus longue plutôt que de la tronquer, tant
      que ce n'est pas prouvé. — `sk-secaccess/src/lib.rs`, `service.rs`.
- [ ] **Délai imposé 0x37** (~10 min typique) et **nécessité/cadence du
      TesterPresent** pour tenir la session sans marteler. —
      `sk-secaccess/src/client.rs`.

### 4.5 Matériel J2534 (Chipsoft)
- [ ] **Sémantique exacte du champ broches** `J1962_PINS` dans les flags de
      connexion du firmware. — `sk-transport/src/j2534.rs`.
- [ ] **Réveil haute tension SW-CAN** `SW_CAN_HV_TX` : appliqué par le firmware ?
      à quelle cadence ? (non positionné par défaut). — `sk-transport/src/j2534.rs`.
- [ ] **Délai d'émission** (`write_msgs`) réellement respecté ; **filtres fins**
      éventuels (aujourd'hui « tout passer »). — `sk-transport/src/j2534.rs`.

### 4.6 Écriture
- [ ] **Forme exacte de la requête/réponse `0x04`** (effacement des défauts) sur
      l'EDC16C39, et **SID d'effacement** exact du 9440. —
      `sk-write/src/service.rs`, `reader.rs`, `sk-transport/src/mock.rs`.
- [ ] **Forme des réponses négatives GMLAN** dans la validation de sauvegarde. —
      `sk-coding/src/backup.rs`.

## 5. Ordre conseillé sur la voiture

1. `saabkit bringup` **en simulé** d'abord (rodage de la chaîne d'affichage).
2. Implémenter `PassThru` pour l'appareil, puis `saabkit --backend j2534 bringup`
   en lecture seule : confirmer d'abord §4.1 (adressage) et §4.5 (matériel).
3. Croiser les DTC avec un outil de référence pour valider §4.2/§4.3.
4. Écriture seulement ensuite, une par une : `clear-dtc --confirm` sur l'ECM
   (sauvegarde vérifiée d'abord), jamais sur le CIM.
5. 0x27 en dernier, hors ligne pour l'algorithme, en respectant la doctrine
   anti-verrouillage (une tentative, puis analyse — jamais de boucle).
