# saabkit : consignes pour Claude Code

Projet : « un VCDS pour Saab 9-3 II », libre (MPL-2.0), Rust. Équivalent
de bimmerkit (même auteur, dépôt modèle en lecture seule dans
`C:\Users\Max\Bimmerkit`). Lis d'abord `README.md`,
`docs/PHASE-0-RECHERCHE.md`, `docs/EDC16.md`, `docs/SECURITY-ACCESS.md`.

## Travail en orchestration

Le propriétaire veut que Claude **orchestre** : découper le travail en
tâches bornées confiées à l'agent `saabkit-coder`, puis faire relire chaque
tâche par `saabkit-reviewer` (définis dans `.claude/agents/`). L'orchestrateur
pose les conventions et le contrat des traits ; les codeurs remplissent les
modules.

## Règles non négociables

- **Aucune donnée propriétaire GM/Saab** dans le dépôt : pas de firmware,
  pas de dumps, pas d'extraits Tech2/TIS/WIS/GDS2, pas de tables copiées.
  Captures locales seulement, VIN masqué (`.gitignore`).
- **Lecture seule par défaut.** Toute écriture vers un calculateur :
  option explicite + confirmation + sauvegarde vérifiée préalable
  (équivalent `WriteGuard` de bimmerkit). Un service qui n'est pas une
  lecture est retenu par la garde de lecture seule.
- **Accès sécurité 0x27 : autorisé** (décision du propriétaire,
  `docs/SECURITY-ACCESS.md`), algorithmes seed/key et bruteforce compris,
  avec garde-fous d'ingénierie (priorité à la récupération d'algorithme,
  bruteforce hors ligne, respect des NRC de verrouillage 0x37/0x36).
- **CIM, antidémarrage, clés : pas d'écriture** tant que le propriétaire ne
  les a pas remis dans le périmètre (risque de briquage). Lecture permise.
- **Chaque affirmation technique** (ID CAN, octet de service, délai,
  brochage) porte sa source en commentaire, ou `TODO(verify-on-car)` /
  « non vérifié ». Pas de supposition présentée comme un fait.
- **Tests sur backend simulé** avant tout code destiné à la voiture.
- Code tiers : licence compatible MPL-2.0 seulement — permissive (MIT,
  BSD, Apache-2.0) ou MPL-2.0 ; **pas de code GPL/AGPL incorporé** (il
  relicencierait le fichier ; on le lit comme un fait, on ne le copie pas).
  Avec provenance (dépôt, fichier, commit) en commentaire. Un dépôt sans
  licence se lit,
  ne se copie pas.

## Conventions (reprises de bimmerkit)

- En-tête `// SPDX-License-Identifier: MPL-2.0` dans chaque `.rs`.
- Les crates de bibliothèque n'affichent rien : erreurs structurées,
  `Display` en anglais technique ; le texte utilisateur FR/EN vit dans les
  catalogues des binaires.
- Fonctions pures `request_*` / `parse_*` testées sur vecteurs d'octets ;
  événements via un `Sink` plutôt que des `println!`.
- Dépendances minimales ; justifier toute nouvelle crate.
- Aucun nom de modèle d'IA dans les fichiers du dépôt. Commits en anglais,
  courts, un sujet par commit.

## Disposition des crates (préfixe `sk-`)

| Crate | Rôle |
|---|---|
| `sk-transport` | CAN brut 2 bus (P/I) + ISO-TP + backends mock/J2534 |
| `sk-gmlan` | GMLAN (GMW3110) : services, fns pures + client |
| `sk-coding` | sauvegarde, `WriteGuard`, sha256 (doctrine d'écriture) |
| `sk-seckey` | seed/key, bruteforce (à venir, isolé) |
| `sk-obd` | OBD-II standard (à venir) |
| `sk-session` | logique commune CLI/GUI (à venir) |
| `sk-cli`, `sk-gui` | binaires |

## Vérifications avant tout push

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Outillage : Rust GNU (rustup, cargo 1.99). La compilation d'un binaire
demande WinLibs mingw dans le PATH :
`export PATH="$HOME/.cargo/bin:/c/Users/Max/AppData/Local/Microsoft/WinGet/Packages/BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe/mingw64/bin:$PATH"`.
Les codeurs ne poussent rien : push seulement quand le propriétaire le demande.
