# Seed/key (accès sécurité 0x27) — défrichage technique

Compagnon **technique** de `SECURITY-ACCESS.md` (qui porte la *politique* :
décision du propriétaire, garde-fous, isolement dans `sk-seckey`). Ici : la
mécanique du service 0x27 en GMLAN, la forme des algorithmes seed/key d'après
les **sources publiques**, et la stratégie de récupération **hors ligne**.

Niveaux de confiance : **[confirmé]** = lu dans une source publique citée ;
**[probable]** = cohérent entre sources, non prouvé sur notre voiture ;
**[à vérifier]** = hypothèse, `TODO(verify-on-car)`.

Règle de provenance et de licence (rappel `CLAUDE.md`) : aucune donnée
propriétaire (pas de firmware, de dump, de table, de constante recopiée). On
décrit la **structure** d'un algorithme publiquement documenté et on cite sa
provenance ; les **constantes réelles** se reconstruisent depuis des paires
graine/clé capturées, elles ne se copient pas. Les sources **GPL** (Scapy
GPL-2.0-only, `ecu_diagnostics` GPL-3.0-only) se lisent comme des **faits**,
elles ne s'incorporent pas dans nos binaires MPL-2.0 ; le code réellement repris
vient de sources **MIT/Apache** (gocan, libautomotive, automotive_diag) avec
provenance en commentaire.

## 1. Service 0x27 en GMLAN (GMW3110)

La spec GMW3110 est payante/propriétaire (non citable) ; on s'appuie sur deux
sources publiques indépendantes et concordantes.

- **Sous-fonctions** : schéma UDS classique **impair = requestSeed, pair =
  sendKey**. Scapy `automotive/gm/gmlan.py` (GPL-2.0-only, faits seulement)
  nomme `1 = SPSrequestSeed`, `2 = SPSsendKey` (couple « programmation »),
  `3 = DevCtrlrequestSeed`, `4 = DevCtrlsendKey` (couple « device control »),
  `0` et `255` réservés. **[confirmé]**
- **Tailles** : graine **2 octets**, clé **2 octets** (`XShortField` côté
  Scapy ; `d[3],d[4]` pour la graine et `high,low` pour la clé côté gocan).
  Confirmé par Scapy **et** gocan indépendamment. **[confirmé]**
- **Trames** (gocan `gmlan/gmlan.go`, MIT — source réutilisable) :
  - requestSeed : `02 27 <level>` → réponse `.. 67 <level> <seedHi> <seedLo>` ;
  - sendKey : `04 27 <level+1> <keyHi> <keyLo>` → succès si la réponse porte
    `0x67` et `<level+1>`. **[confirmé]**
- **Réponse positive** : service `0x67` (= 0x27 + 0x40). **[confirmé]**
- **Niveaux d'accès** : gocan expose `AccessLevel01 = 0x01`, `AccessLevelFB =
  0xFB`, `AccessLevelFD = 0xFD` → plusieurs niveaux existent côté GM. Lequel
  s'applique au diesel 9440 (lecture/coding vs flash) est ouvert. **[à vérifier]**
- Scapy fournit `GMLAN_GetSecurityAccess(sock, key_function, level, …)` : il
  prend l'algorithme seed→key en **callback** — il ne contient donc aucun
  algorithme propriétaire. Patron d'API à reprendre. **[confirmé]**

## 2. Forme des algorithmes seed/key

- **gocan (MIT) ne contient PAS l'algorithme Trionic 8.**
  `RequestSecurityAccess(ctx, level, delay, seedfunc)` **délègue** le calcul de
  la clé à un `seedfunc func([]byte, byte) (byte, byte)` fourni par l'appelant.
  Aucune transformation n'est codée dans le paquet GMLAN. **[confirmé]**
- **Structure générale de la famille Trionic** (d'après `gocan` package
  `t7kwp`, Trionic 7, MIT — **structure seulement, pas de constantes réelles**
  ; le vecteur de test public utilise des constantes factices `0x1234/0x5678`) :
  une petite fonction 16 bits enchaînant
  1. décalage (`seed << n`),
  2. masque `& 0xFFFF`,
  3. `^ XOR` (constante),
  4. `- SUB` (constante),
  5. masque `& 0xFFFF`.
  Soit : décalage + XOR + soustraction + masque 16 bits, **deux constantes par
  niveau**. C'est la *forme* visée pour saabkit ; les constantes réelles ne
  sont pas publiques proprement. **[confirmé pour la structure]**
- **Trionic 8** (ECM essence du 9440) : l'algorithme « propre » public vit dans
  **TrionicCANLib** (C#, **sans licence** → faits seulement, ne rien copier).
  Chemin exact du fichier non confirmé ici (recherche de code GitHub bloquée
  sans login) → `TODO(verify-url)` : à confirmer par clone local. **[probable]**
- **Modèle d'architecture propre** : **jglim/UnlockECU** (MIT) réimplémente des
  algorithmes par « famille de fournisseur », sans fichier propriétaire —
  preuve qu'une réimplémentation distribuable est faisable. Il ne couvre pas
  Saab/Trionic/EDC16 : modèle d'archi, pas source d'algorithme. **[confirmé]**

**Stratégie saabkit** : (a) coder la **structure** paramétrée (opérations +
emplacement des constantes) ; (b) **récupérer les constantes depuis des paires
graine/clé capturées** (phase 4, Tech2Win déverrouillant un module, ou paires
publiées) ; (c) contrat de trait « seedfunc en callback » façon gocan (MIT).

## 3. EDC16C39 (Bosch) — accès sécurité

- Cœur KWP2000 (`0x27` présent) ; intégration GM probablement habillée en
  GMLAN sur 0x7E0/0x7E8 comme le T8 (TrionicCANLib classe l'EDC16C39 en famille
  GM, pas PSA). Voir `EDC16.md`. **[probable]**
- Graine 2 octets, **un seul niveau** selon TrionicCANLib (faits seulement).
  **[probable]**
- Distinction *download*/flash vs *coding*/config : attendue (comportement
  Bosch/PSA), non prouvée côté GM diesel. **[à vérifier]**

## 4. NRC de verrouillage (réponse `7F 27 <NRC>`)

Sémantique ISO 14229 / GMW3110 (valeurs de temporisation non normalisées) :

- **0x35 `invalidKey`** : clé fausse, **incrémente** le compteur d'essais.
  **[confirmé]**
- **0x36 `exceededNumberOfAttempts`** : trop d'essais — verrouillage dur,
  souvent jusqu'au cycle de contact. **[probable]**
- **0x37 `requiredTimeDelayNotExpired`** : délai imposé non écoulé (souvent
  ~10 min) ; l'ECU refuse une nouvelle requestSeed. **[probable]**
- **0x78 `responsePending`** : attente, **ne compte pas** comme échec.
  **[confirmé]**
- Seuil courant : **~3 essais** avant blocage sur GMLAN. **[probable]**

Preuve de prise en charge publique : gocan accepte un paramètre **`delay`**
pendant lequel il émet TesterPresent avant d'envoyer la clé (respect d'une
temporisation), et court-circuite si la graine vaut `00 00` (module déjà
déverrouillé). **[confirmé]**

**Conséquence de conception** : toute boucle d'essais **en direct** lit le NRC
et **s'arrête/attend** sur 0x35/0x36/0x37 au lieu de réémettre — sinon on
s'enferme dehors. (Doctrine déjà posée dans `SECURITY-ACCESS.md`.)

## 5. Bruteforce : pourquoi hors ligne

- Espace de clés = **16 bits** (graine 2 o → clé 2 o). Marteler l'ECU est
  absurde : 3 essais puis 0x36/0x37. **[confirmé]**
- Le « bruteforce » utile n'est **pas** d'essayer des clés sur la voiture, mais
  de **retrouver l'algorithme/les constantes hors ligne** à partir de paires
  (graine, clé) capturées. La transformation étant une petite fonction (§2), on
  teste les candidats de constantes **sur le PC** contre les paires connues,
  puis `sk-seckey` calcule la clé **instantanément**, sans essai sur l'ECU.
  **[confirmé comme approche ; dépend de l'obtention de paires]**
- État de l'art public de cette recherche-par-paires : côté VAG surtout
  (`bri3d/sa2_seed_key`, `jpbede/sa2go`, MIT) — **méthode** transposable, pas
  l'algorithme GM. **[confirmé]**
- Le PC n'a aucune des limites 0x37/0x36 de la voiture : d'où l'obligation du
  hors ligne. **[confirmé]**

## 6. Réutilisable en Rust (licences vérifiées)

Aucune crate Rust ne fait GMLAN ni Trionic/Saab — `sk-gmlan` + `sk-seckey`
restent à écrire. Pour les **faits** (logique 0x27/NRC UDS) : `ecu_diagnostics`
(GPL-3.0, lire seulement). Pour le **code repris** (compatibles MPL-2.0 :
MIT/Apache, avec provenance) : `libautomotive` (MIT, API seed/key par closure),
`automotive_diag` (MIT/Apache, enums SID/NRC). Patron retenu pour `sk-seckey` :
**fonction pure `compute_key(seed, level) -> key`** + (plus tard, ailleurs, sous
garde) un client qui gère requestSeed/sendKey/NRC.

## 7. Périmètre de la crate `sk-seckey` (ce chantier)

`sk-seckey` est **pur et hors ligne**, isolé (il ne dépend ni de `sk-transport`
ni de `sk-gmlan`, il **n'émet rien sur le bus**) :

- un trait/registre d'algorithmes seed→key (`compute_key(seed, level) -> key`),
  fonctions **pures** testées sur vecteurs ;
- la **forme générale GM** paramétrée (décalage/XOR/soustraction/masque 16
  bits), constantes **fournies** (jamais codées en dur depuis une source
  propriétaire) ;
- un **moteur de récupération hors ligne** : à partir d'un jeu de paires
  (graine, clé), rechercher les constantes qui reproduisent **toutes** les
  paires ; signaler l'unicité ou l'ambiguïté de la solution.

Hors de ce chantier (plus tard, **sous garde explicite**, dans `sk-gmlan` ou un
client) : l'échange 0x27 réel sur le bus (requestSeed/sendKey) et la gestion en
direct des NRC 0x35/0x36/0x37. `sk-seckey` ne fait que **calculer** et
**retrouver** des clés, hors ligne.

## À vérifier câble en main / à sourcer davantage

1. Chemin exact de l'algorithme T8 dans TrionicCANLib (`TODO(verify-url)`).
2. Constantes réelles seed→key du T8 et de l'EDC16C39 — à reconstruire depuis
   des paires capturées, jamais copiées.
3. Niveau(x) 0x27 réellement exigés par le 9440 (0x01 vs 0xFB/0xFD ; flash vs
   coding).
4. Délai 0x37 et seuil d'essais 0x36 réels par module (le « ~10 min / ~3 essais »
   est typique, non prouvé).
5. Mapping NRC précis renvoyé par les ECU Saab, sur trace réelle.
6. IDs CAN du diesel et GMLAN-vs-KWP pour l'EDC16C39 (déjà listé `EDC16.md`),
   préalable à tout essai 0x27 sur ce module.

## Sources

- Scapy — `gmlan.py` (GPL-2.0-only, faits seulement) ; `gmlanutils`,
  `gmlan_scanner` (SAEnumerator, GMLAN_GetSecurityAccess).
- roffe/gocan — `gmlan/gmlan.go` (MIT) ; package `t7kwp` (structure Trionic 7,
  MIT) ; LICENSE.md (MIT).
- jglim/UnlockECU (MIT) ; bri3d/sa2_seed_key, jpbede/sa2go (MIT, méthode VAG).
- ecu_diagnostics (GPL-3.0-only, faits) ; automotive_diag (MIT/Apache) ;
  libautomotive (MIT).
- TrionicCANLib / Trionic Suite (C#, sans licence → faits seulement).
- pyudskit (flux seed/key) ; driftregion/iso14229 (exemple 0x27).
