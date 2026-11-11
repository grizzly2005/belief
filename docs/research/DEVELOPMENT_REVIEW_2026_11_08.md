# BELIEF - analyse de reprise du 8 novembre 2026

La reprise a débloqué l'exécution du pilote réel Mistune et corrigé un défaut
d'attribution des flux. Le bridge a réellement délégué à Claude un diagnostic,
puis une implémentation. Le projet conserve des limites de détection et
d'évaluation : ces livraisons ne suffisent pas à clore tous les jalons de
[FUNCTIONAL_READINESS.md](FUNCTIONAL_READINESS.md).

Base inspectée : `c4f6ef8f604e33f6abf34abc41c8c9435e237449`, branche
`grizzly/resume-validation-2026-09-14`. Les modifications de cette reprise sont
locales et non commitées. Les fichiers Docker, le driver Mistune et le script
incomplet existaient déjà ; ils ont été repris sur place.

## Étendue de l'analyse

L'inventaire machine couvre tous les fichiers suivis par Git et les nouvelles
sources présentes dans `belief`, `tests`, `tests_bridges`, `scripts`,
`benchmark_real_execution` et `docs/research`. Il indique pour chaque fichier
son rôle, sa taille et son SHA-256 ; les fichiers Python ont aussi une analyse
syntaxique et un comptage des fonctions/classes. Les sorties générées,
environnements, caches et répertoires temporaires de tests sont exclus de cet
inventaire du code source.

Les fichiers embarqués, les références adaptées et les exemples anciens sont
explicitement classés. Les 29 exemples Python 2 du manifeste officiel restent
interdits d'exécution et exclus de la compilation Python 3. Ils sont inventoriés
et leur manifeste est revérifié. Aucun fichier n'est assimilé à du code relu
sémantiquement du seul fait que son hash ou sa syntaxe a été vérifié.

Le dernier inventaire contient **4 098 fichiers**, dont **4 078 suivis par Git**.
Les **1 211 fichiers Python** se répartissent en **1 182 syntaxes Python 3
valides** et les **29 références Python 2 classées**. Le code de premier niveau
compte **316 fichiers Python, 107 549 lignes physiques** ; les 23 références
adaptées sont comptées à part. Les **2 472 fichiers JSON/YAML** sont analysés
syntaxiquement, sans instanciation des tags YAML. Les **19 fichiers gelés** des
protocoles/résultats de paires indépendantes n'ont pas changé depuis le premier
inventaire de cette reprise.

Artefacts sous `out/functional-readiness/review-2026-11-08/` :

- `code-inventory.json` : liste complète et matrice par module ;
- `inventory.py` : commande reproductible de génération et contrôle des fichiers gelés ;
- `data-syntax.json` : couverture syntaxique des fichiers de données/configuration ;
- `coverage.json`, `coverage.ini`, `offline-final.log`, `offline-final-check.json` :
  couverture Python et suite complète sur le diff final.

La lecture sémantique indépendante s'est concentrée sur le parcours de résultat :
analyse statique, producteurs de constats, dataflow, AuditCase, plans, oracle,
ledger, reportabilité et export. L'inventaire et la couverture rendent visibles
les modules non exercés ; cette reprise ne prétend pas être un audit manuel de
chaque ligne des outils et règles embarqués.

## Bridge et contribution de Claude

Le serveur actif s'identifie comme `codex`, délégation autorisée. Deux appels
réels à Claude ont abouti, avec lecture du bon dépôt et vérifications canoniques.
Le diagnostic est `COMPLETE` (`task_pdb64k3ecc`, artefact `art_t7hst4a280`,
intégrité SHA-256 vérifiée). La livraison du correctif (`task_7987mffdqe`,
artefact `art_63j1n6bad7`) est enregistrée `PARTIAL` : la démonstration attendue
des quatre régressions avant correction apparaît comme une vérification en
échec dans son résultat canonique. Les checks après correction passent ; le
manager conserve cet état et vérifie lui-même l'intégration finale.

L'aller-retour Codex → Claude → Codex est prouvé. Un déclenchement inverse
depuis une session native Claude indépendante n'a pas été lancé ici ; les
adaptateurs chargés ne constituent pas cette preuve. Aucun appel direct à un
worker CLI n'a remplacé le bridge.

Le diagnostic `bridge_doctor` observe la version serveur 0.3.1, sans dérive de
ses empreintes source/distribution depuis son démarrage et sans redémarrage
requis. Ce diagnostic ne certifie pas à lui seul l'authentification ou le
comportement des modèles ; les deux livrables réels constituent cette preuve
pour la délégation utilisée.

## Mécanismes qui bloquent les résultats

| Mécanisme | Constat vérifié | État après reprise |
|---|---|---|
| Attribution d'une alerte ancrée sur `def` | Plusieurs sinks pouvaient conduire à `paths[0]`, donc à une autre source/opération | Corrigé : opération exacte prioritaire, ambiguïté refusée, plusieurs sources du même sink préservées |
| Reconnaissance des gardes de chemin | Le dataflow reconnaît surtout le rejet `commonpath != base` dans la même fonction ; les autres producteurs ont des reconnaissances différentes | Ouvert : harmoniser les gardes avec contre-exemples avant de modifier les conclusions de protection |
| Localisation et contrat de mesure | Le benchmark accepte un nom de fichier identique et utilise `AuditCase.line`, parfois située sur le `def` ; `needs_review` suffit à être compté | Ouvert : nouveau contrat versionné, ancré sur le sink et le chemin complet, sans réécriture du résultat v1 |
| Absence de raccordement réel | Le script annonçait `execute` mais ne proposait que préparation, scan et rejeu d'un ledger jamais produit | Corrigé pour le pilote épinglé : quatre exécutions Docker, publication, rejeu et export |
| Lien sémantique oracle/sink | L'autorité lie des empreintes exactes mais l'adéquation du scénario au sink suppose l'examen de l'opérateur | Limite documentée : aucune généralisation à une cible hostile ou arbitraire |
| Promotion d'un signal en preuve | Sans bypass vérifié par le ledger, plafond 79 et absence de verdict rapportable | Garde-fou attendu, conservé |

Le défaut d'attribution est reproduit sur une fonction synthétique à deux
lectures de fichier et deux sources différentes. Sans localisation suffisante,
aucun flux n'est désormais emprunté. Une ligne de sink explicite valide conserve
son propre flux ; une ligne incompatible avec l'étendue déclarée est refusée.
Deux opérations sur la même ligne restent ambiguës. Les chemins depuis plusieurs
sources vers la même opération restent disponibles, en affichant d'abord le
chemin non protégé. `AuditCase.line` et la métrique historique ne changent pas.

La cause précise d'un ancien résultat Penelope et l'effet des gardes divergentes
entre producteurs n'ont pas été établis de bout en bout. Ils restent des
hypothèses, distinctes des reproductions ci-dessus. Aucun gain de rappel ou de
discrimination indépendant n'est déduit des nouvelles régressions.

## Validation réelle et frontière de confiance

Le [parcours Mistune](REAL_SOURCE_VALIDATION.md) réutilise les deux snapshots
existants, le paquet complet et le driver épinglé. Quatre conteneurs isolés ont
exécuté les deux baselines et les deux sondes. Toutes les observations ont un
exit code 0, stderr vide, aucune troncature et aucun OOM. L'image est celle du
contrat, `python@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f`.

| Variante | Observation réelle | Preuve rejouée | Reportabilité |
|---|---|---|---|
| Vulnérable | `bypassed` | `verified` | 65, `needs_manual_validation` |
| Corrigée | `enforced` | `verified` | 20, `weak_signal` |

Le rejeu exige l'empreinte d'autorité transmise depuis l'hôte d'exécution :
`6c71397fbf18a478cb2cf932f989b86d7cb88a24ff68820571ffb694546523dd`.
Il revérifie les fichiers cas/plan/politique, la génération exacte du ledger,
les résultats scellés et leur origine ledger avant export. Une copie des labels
de résultat sans ce snapshot reste `unresolved`. Les altérations de CAS, de
politique, de plan, de sujet ou de génération sont refusées par les régressions.
Les conteneurs du pilote ont été nettoyés ; aucun autre conteneur n'a été touché.

Le score 65 malgré un bypass vérifié est cohérent avec le contrat : la preuve
est nécessaire, mais le contexte d'entrée et d'exploitation reste incomplet.
Aucune route, sévérité, preuve ou donnée de contexte n'est ajoutée artificiellement.
Les exports SVR restent non signés. Ce pilote de développement sur une paire
connue ne remplace ni une nouvelle cohorte indépendante ni une validation métier.

## Vérifications et limites de couverture

Avant les changements, la suite locale sélectionnée a donné **1 979 réussites,
39 ignorés**, code 0, 238,47 s. Les exclusions concernent `llm`, `external` et
`slow`. La compilation contrôlée couvre 916 fichiers Python 3, avec les 29
exceptions Python 2 épinglées. Ruff sur le moteur, les tests, le script et le
pilote passe ; `pip check` ne trouve aucune dépendance cassée.

Les vérifications indépendantes du manager donnent **141 réussites, 2 ignorés**
sur l'attribution, les AuditCase, l'exécuteur Docker et le parcours. Sous WSL,
le même périmètre plus le sandbox donne **162 réussites**, sans test ignoré,
y compris les contrôles de liens symboliques. Le rejeu réel a été exécuté dans
deux nouveaux processus, Linux puis Windows. Les 14 artefacts externes indexés
sont présents et conformes à leurs empreintes ; aucun holdout n'a été évalué.

La suite finale avec couverture donne **2 013 réussites, 41 ignorés,
6 avertissements de dépréciation**, code 0 en **288,64 s**. Elle couvre
**32 633 / 42 948 instructions (75,98 %)** et **10 508 / 16 346 branches
(64,28 %)**. Le taux combiné de coverage.py est **72,76 %** ; il ne doit pas être
présenté comme le taux de lignes. Les chemins absents de la couverture ou les lignes non exécutées ne sont
pas déclarés sûrs. La mesure exclut les outils/règles tiers, références adaptées
et exemples, qui restent présents dans l'inventaire. Elle ne couvre pas les
services externes, les fournisseurs LLM ou les plateformes optionnelles absentes.

La matrice `coverage-modules.json` conserve chacun des 34 groupes de modules.
Quelques repères utiles : sémantique 91,5 % des instructions, reportabilité
86,1 %, MCP 83,9 %, validation 73,7 %, noyau 72,2 %. `bench`,
`benchmark_suite`, `export`, `meta` et `symbolic` sont à 0 % dans cette suite.
La recherche des usages montre que `benchmark_suite`, `export` et `meta` ont
encore des entrées CLI ; ils ne peuvent donc pas être écartés comme du code
inaccessible. Leur absence de couverture est une lacune distincte, conservée
dans la matrice plutôt que masquée par le total.

Un smoke distinct de `belief benchmark --target tests/fixtures/sample_app
--max-files 4` réussit : un fichier, trois lignes et deux constats structurels,
sans mesure de vulnérabilité ni accès réseau. Il ne change pas les chiffres de
couverture de la suite. Le [rapport PDF d'avancement](../../output/pdf/belief-avancement-2026-11-08.pdf)
présente les résultats et les 34 groupes ; ses quatre pages ont été rendues
et inspectées.

## Jalons restant à fermer

Le pilote réel ferme son raccordement et son rejeu, mais les jalons globaux
restent conditionnels : revue de la révision intégrable, CI sur le diff final,
nouvelle évaluation indépendante, installation propre et distribution du
parcours, signature et consommateur externe, vérification complète du budget et
de l'annulation du bridge, consolidation Git et audit final des exigences.

Le corpus indépendant v1 et ses sorties restent gelés. Ses résultats publiés
restent **6/24 variantes vulnérables signalées, 5/24 contrôles corrigés encore
signalés, 1/24 discrimination brute**. Les tests logiciels réussis et le pilote
réel ne remplacent pas ce bilan négatif.

La suite de développement doit d'abord fixer un contrat commun des gardes et
un contrat de localisation versionné, avec des négatifs qui empêchent de créditer
une garde sur une autre variable, un simple préfixe de chaîne ou un helper non
exécuté. Une future cohorte doit être gelée avant observation et rester séparée
des cas déjà utilisés pour développer ces changements. Les décisions de fusion,
suppression de branches et gestion des clés restent distinctes de cette
livraison de code locale.
