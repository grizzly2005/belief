# Contrat de terminaison des lots d'ingénierie — 11 novembre 2026

Préinscription avant les nouvelles mesures. Bridge : `task_spv9vjp2p9`,
parent `task_fgscnj0yqy`. Les résultats privés des rounds 2 et 3 ne sont pas
des entrées de ce travail. Aucune nouvelle campagne publique n'est lancée.

## Attribution complémentaire `belief.localization.v2`

- Conserver la métrique v1, `AuditCase.line`, les corpus et résultats gelés.
- Annotations explicites : chemin relatif complet, empreinte du fichier,
  fonction exacte, source et opération avec lignes et colonnes AST (octets
  UTF-8, base zéro), API canonique, rôle d'argument et opération.
- Une observation exige les extrémités structurées et un chemin connecté.
  Définition de fonction seule, basename, proximité, CWE, score ou statut de
  triage ne suffisent pas. Source multiple, position inconnue, analyse
  tronquée ou attribution ambiguë restent explicitement non localisées.
- Intégration de la critique Claude `art_23jw60kd9m` : l'alerte doit également
  être ancrée sur la ligne du sink ; les noms de fonctions dupliqués restent
  ambigus. La colonne désigne l'appel, le rôle distingue les arguments. Aucun
  nouvel oracle de cible publique n'est construit à partir des sorties v1.
- Les positions et expressions sont recoupées avec l'AST du fichier épinglé.
  Toute annotation n'est comparée qu'à sa propre source figée.
- Mesurer l'attribution statique séparément de la présence d'une garde et de
  l'exploitabilité. Ce contrat ne crée aucune preuve dynamique.
- Vérifier : mauvaise source/fonction/colonne/argument, fichiers homonymes,
  deux appels sur la même ligne, altération du fichier, def seul, source
  multiple, chemin déconnecté et troncature. Les défauts restent au dénominateur.

## Sources et gardes

Conserver toutes les origines d'une expression composée et refuser de donner
la garantie d'une composante aux autres. Une limite d'analyse reste visible.
Les récepteurs ou prédicats non résolus ne gagnent aucune garantie implicite.
Les sources, alias globaux et retours non démontrés restent des limites de
couverture, pas des observations positives.

## Attestations et distribution

Ajouter une frontière optionnelle DSSE/Ed25519 distincte du ledger de preuve.
Le consommateur choisit ses clés hors de l'enveloppe et épingle le statement,
le sujet, le vérificateur et les politiques attendus. Une signature authentifie
une déclaration ; elle ne transforme jamais une allégation en preuve BELIEF.
Refuser altération, clé substituée, mauvais sujet/politique et ancien statement.
Vérifier l'interopérabilité avec OpenSSL hors du producteur Python.

Réutiliser les environnements Windows/Linux et le laboratoire existants.
Vérifier les mêmes commandes de qualité que la CI, le parcours CLI installé,
l'export et le rejeu du pilote déjà disponible, sans exécuter de cible chez
Codex. Une CI distante, une nouvelle évaluation indépendante ou une signature
de production ne sont déclarées obtenues que si elles ont réellement lieu.

## Vérifications et intégration

Revue indépendante via le bridge, tests Windows/Linux, vérification des
sources Python, lint, dépendances et diff. Aucun nouveau backup, archive de
sauvegarde ou environnement dupliqué. Une construction distribuable est un
livrable, pas une sauvegarde. Préparer une révision locale et un dossier de
revue avant toute décision de publication. Le rapport final distingue les
jalons techniques vérifiés et les critères scientifiques encore ouverts.

Sources primaires consultées pour la frontière de signature :
[DSSE 1.0.2](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md),
[in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md),
[API Ed25519](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/).
