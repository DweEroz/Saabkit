# Accès sécurité (service 0x27) — décision et doctrine

*Ceci n'est pas un avis juridique. C'est la politique du projet.*

## Décision du propriétaire (6 décembre 2026)

saabkit **est autorisé à déverrouiller les modules** : algorithmes
graine/clé (seed/key), récupération de l'algorithme depuis des paires
capturées, et bruteforce.

**Raison.** Objectif permanent du projet : réussir à diagnostiquer, coder
et pérenniser des Saab malgré les barrières virtuelles d'une **marque qui
n'existe plus**. C'est un cas d'interopérabilité et de droit à la
réparation, sur les voitures du propriétaire (voiture de test : 9-3 2007
Z19DTH). Cette décision lève l'interdiction de bruteforce du brief initial
et diverge de bimmerkit, qui range le contournement de l'accès sécurité
dans ses non-objectifs.

## Garde-fous d'ingénierie (pas de principe)

Ce ne sont pas des restrictions morales, ce sont les façons de réussir sans
se verrouiller dehors :

1. **Priorité à la récupération d'algorithme.** La graine fait 2 octets, la
   clé 2 octets (`XShortField`, Scapy), et la transformation est une petite
   fonction. Avec quelques paires graine/clé — capturées en phase 4
   (Tech2Win déverrouillant un module) ou déjà publiées pour les ECU
   GM/Saab — on retrouve la fonction, puis saabkit calcule la clé
   instantanément, sans aucun essai sur la voiture.
2. **Bruteforce hors ligne d'abord.** Pour casser l'algorithme ou sa
   constante, on tape des millions de candidats **sur le PC**, contre une
   paire connue. Aucun verrou, aucun risque.
3. **En direct seulement si c'est sûr.** Le bruteforce direct sur un module
   n'est tenté que si l'espace de clés est petit et le comportement de
   verrouillage connu. Les ECU GMLAN verrouillent le service 0x27 après
   ~3 échecs :
   - `0x37 requiredTimeDelayNotExpired` (délai imposé, souvent 10 min),
   - `0x36 exceededNumberOfAttempts` (blocage jusqu'à coupure du contact).
   Toute boucle d'essais **respecte** ces NRC : elle s'arrête et attend, au
   lieu de marteler et de s'enfermer dehors.

## Hors périmètre v1 (risque de briquage, pas morale)

Pas d'**écriture** vers le CIM (passerelle), l'antidémarrage ou les clés
tant que le propriétaire ne les a pas explicitement remis dans le
périmètre : une erreur sur ces modules peut immobiliser la voiture. La
**lecture** de ces modules est permise. (Le CIM a son propre accès
sécurité, niveau 0x01, et une table de 65 536 clés dans TrionicCANLib.)

## Ce qui exige la 0x27 et ce qui ne l'exige pas

Constaté dans le code des projets existants (non vérifié sur notre voiture) :

| Opération | 0x27 requise ? |
|---|---|
| Lecture des défauts (`0x10 02` puis `0xA9`) | non |
| Effacement des défauts, lecture de valeurs | non |
| Écriture de configuration I-bus (UEC, REC) | **non** (hcd écrit `0x3B` sans 0x27) |
| Écriture VIN, limiteur, appairage ECM, programmation | oui |
| Antidémarrage, clés, certaines activations (verrouillage, lève-vitres) | oui |

## Où vit le code seed/key

Isolé dans une crate dédiée (`sk-seckey`), jamais mêlé au transport ni au
codage. Les algorithmes récupérés portent leur source (paire capturée,
module, date) en commentaire. **Question ouverte au propriétaire** : ce
matériel reste-t-il dans le dépôt public MPL-2.0, ou dans un module séparé non
publié ? (Les règles anti-contournement — DMCA §1201, directive UE
2001/29 art. 6 — prévoient des exceptions d'interopérabilité et de
réparation variables selon le pays ; point noté, non tranché.)
