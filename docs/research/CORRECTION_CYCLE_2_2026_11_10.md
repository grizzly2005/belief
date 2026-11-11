# BELIEF — deuxième cycle après lecture du round 1

10 novembre 2026. L'utilisateur a demandé de récupérer le rapport et poursuivre.
Le rapport local `CLAUDE_EXECUTION_ROUND_1_2026_11_10.md` a été vérifié contre
l'email envoyé : SHA-256
`45886267cb72ad47cff98055b281d24d10237bfd8361fd529b0b2940ff67ccde`.
Les résultats de ce round sont donc désormais autorisés à être analysés.

## Résultat transmis et changement de stratégie

Le cycle 1 n'améliore pas les indicateurs historiques : rappel localisé 6/24,
faux positifs corrigés 5/24, discrimination 1/24 ; témoins 6/6, déterminisme
48/48, aucune erreur d'analyse. Le pilote Mistune reste `bypassed`/`enforced`
avec rejeu vérifié et scores 65/20. Ces données proviennent des exécutions de
Claude, pas d'une nouvelle exécution par Codex.

Deux des six alertes comptées dans le rappel sont contestées par le rapport
pour une attribution insuffisante au flux vulnérable : répertoire fourni par
l'appelant plutôt que nom de template ; alertes SQL à score 0 ancrées sur un
`def`. Le 6/24 ne doit donc pas être présenté comme six vulnérabilités réellement
validées. La métrique v1, ses seuils et ses anciens résultats restent inchangés.

Le plan de ce cycle est de comprendre les refus et récupérer la couverture
perdue par le budget, puis seulement d'élargir les conditions de garde sûres.
Le résultat attendu C2 du rapport — faire confiance à une racine tirée d'un autre
champ du même objet — est révisé après contre-analyse. Cette séparation de
champs ne constitue pas une preuve de confiance.

## Répartition et plan

1. **Claude : contre-analyse de conception en lecture seule.** Racines inconnues,
   champs/aliases, appels à effets de bord, composition booléenne, coût de
   l'indexation. Aucune exécution de cible. Tâche `task_j8dt5e8ych`, artefact
   `art_enz9mvadma`, revue livrée `COMPLETE`.
2. **Codex : corrections et tests synthétiques.** C1, C4, traitement booléen sûr,
   racines conditionnelles et cohérence des conseils. Tâche `task_zxcf5xtxe7`.
3. **Codex : suite hors ligne complète et contrôles d'intégrité.** Aucun scan
   d'un projet public ou personnel comme cible.
4. **Claude : nouvelle revalidation externe.** Nouvel instantané et nouveaux
   résultats sous round2 ; mêmes corpus et seuils. Rapport envoyé d'abord à
   l'utilisateur, sans consommation des nouveaux résultats par Codex avant
   son retour. Après deux cycles sans gain, réévaluation explicite de l'approche
   plutôt qu'une troisième série d'ajustements de gardes sans preuve.

## Mécanismes corrigés

### Diagnostics de garde, séparés des verdicts

Chaque chemin local de fichier peut porter `guard_rejections`, transmis dans
l'hypothèse, le flux structuré et les métadonnées du cas d'audit. Le format
`guard_rejection.v1` lie la garde à son fichier/fonction, sa position, la valeur
et sa révision, la racine et sa classe de confiance, puis la ligne du sink.
Il conserve une raison principale et les autres refus observés.

Les tests couvrent notamment : autre valeur, racine réaffectée, chemin non
normalisé, garde non dominante, garde après le sink, composition non concluante,
namespace masqué et confinement lexical partiel. Les suites syntaxiques sont
indexées sur l'AST déjà parsé : une garde dans une branche sœur ne devient pas
`post_sink` à partir de son seul numéro de ligne. Les diagnostics sont bornés
séparément (1024 observations/fichier, 256/fonction, 32 refus/chemin,
16384 comparaisons) et signalent une collecte incomplète.

Ces annotations ne sont pas des garanties et n'augmentent pas les scores. Les
cas sans chemin local démontré ne reçoivent pas une liaison de garde inventée.

### Index de module indépendant de l'analyse des fonctions

Un test reproduisait la disparition d'un chemin avec 120 constantes inertes,
alors que le même code de fonction restait analysable sans ces constantes.
La pré-passe appelait l'évaluateur de flux avec le budget principal.

`ModulePathIndex` lit maintenant les déclarations depuis l'AST existant, sans
évaluer le code, sans analyse de taint supplémentaire ni graphe de contrôle.
Il est partagé avec le détecteur natif. Son budget est indépendant : 4096
nœuds, 1024 liaisons et profondeur 32. Une troncature rend les racines
insuffisamment indexées inconnues et expose un `AnalysisGap` de l'étape
`path_root_index`. Les compteurs de l'analyse des fonctions restent identiques
avec ou sans constantes inertes. Aucune limite principale n'est relevée.

### Confiance de racine : l'inconnu ne devient plus fiable par défaut

Les contre-exemples confirment deux crédits erronés : attribut de paramètre
utilisé directement sans liaison suivie, et racine issue d'un appel inconnu.
Le détecteur natif accordait aussi implicitement confiance au paramètre racine,
alors que le flux local le refusait.

Le modèle partagé distingue `code_constant`, `remote_demonstrated`,
`parameter_unknown`, `configuration` et `unknown`. Les noms des champs ne sont
jamais une preuve. Les racines inconnues ou issues d'un paramètre restent à
examiner ; l'environnement ne devient pas une configuration fiable sans
précondition explicite. Les imports/définitions masquant les namespaces de
chemins ne peuvent plus attester une résolution standard par leur seul nom.

Le fait relationnel « ce chemin est contenu dans cette racine vérifiée » peut
être conservé comme `conditional_containment`. Il réutilise `FlowState`,
`ResourceIdentity` et `GuardEffect` existants, avec une précondition de confiance
non satisfaite. Il n'est jamais ajouté aux garanties et ne produit aucun statut
protégé. Le résultat C2 original est donc amendé, sans déplacer les seuils pour
faire réussir ce cas.

Les témoins positifs qui dépendaient d'une racine arbitraire fournie par
l'appelant utilisent désormais une configuration constante explicite. Les
anciennes formes sont conservées comme témoins négatifs ; ce sont des fixtures
synthétiques, aucun corpus externe ou résultat historique n'a été renoté.

### Conditions composées et préservation de la valeur

Les faits de `and` sont utilisables sur sa branche vraie ; ceux de `or` sur sa
branche fausse ; `not` inverse les branches. Un rejet par `isabs(rel) or
commonpath(...) != root` peut donc contraindre la continuation quand la racine
est effectivement établie. Les paramètres/champs inconnus conservent leur
précondition et restent non protégés.

Les compositions avec appel non modélisé comme pur, walrus, suspension ou yield
ne sont pas créditées. Les namespaces masqués sont refusés. La garde reste liée
à la révision de la valeur : cette reconnaissance ne transforme pas une
réaffectation ou une autre variable en valeur protégée. Elle ne résout pas tous
les effets de bord possibles de Python dynamique.

### Export et conseils

Le runner conserve son schéma v2 et ajoute un bloc top-level `observability`,
versionné `belief.pair_observability.v1` : troncatures par fichier, compteurs et
échantillon de refus limité à 128 entrées par analyse. Les occurrences sont des
annotations de cas, pas un nombre de gardes distinctes ou de vulnérabilités.
La collecte ne modifie pas la projection de détection ; un échec de collecte
reste visible sans réécrire le résultat de l'analyse. Le digest global lie
toutefois aussi ces informations additionnelles.

Les conseils humains sont recalculés après le gabarit de lecture et le statut
final. Ils ne réclament plus une politique d'upload lorsque les preuves
manquantes ont déjà été reformulées en confinement de lecture.

## Recherche primaire et transfert

- [Pysa, fonctionnement et modèles](https://pyre-check.org/docs/pysa-basics/),
  sections sur propagation et configuration relues : un objet entièrement
  teinté transmet cette teinte aux attributs ; l'absence de code de dépendance
  peut introduire des approximations ; les sources sont décrites par des
  modèles. Conséquence de conception : ne pas traiter un autre attribut comme
  fiable sans modèle. Aucun benchmark Pysa exécuté ici.
- [CodeQL, états de flux](https://codeql.github.com/docs/codeql-language-guides/using-flow-labels-for-precise-data-flow-analysis/),
  sections sanitation partielle et barrier guards relues : une propriété
  partielle appartient à une valeur et à une branche. Transfert à l'explication
  de conditions, pas transfert de chiffres de détection JavaScript vers Python.
- [Python AST](https://docs.python.org/3.12/library/ast.html#ast.BoolOp), grammaire
  et formes booléennes consultées : réutiliser l'arbre déjà parsé et distinguer
  `BoolOp`, `NamedExpr` et les points de suspension.
- [IRIS v3](https://arxiv.org/html/2405.17238v3), lectures du cycle précédent
  conservées : spécifications de taint et analyse contextuelle sont des apports
  distincts. La recherche est menée sur Java ; aucune efficacité transférée à
  BELIEF et aucune nouveauté scientifique revendiquée pour ces corrections.

L'accès Web de Claude a été refusé ; ses conclusions de ce lot reposent sur les
lectures locales et le raisonnement statique. Les lectures primaires ci-dessus
sont celles de Codex et restent identifiées comme telles.

## Vérifications et limites

Les régressions ont été fixées avant les corrections : deux défauts de budget et
de conseils reproduits ; neuf attentes de diagnostics initialement absentes ;
crédits indus d'appel inconnu, attribut non lié et namespace masqué reproduits ;
quatre formes booléennes sûres manquées reproduites. Ces nombres ne sont pas des
vulnérabilités découvertes.

Première suite complète : 2102 réussites, 41 ignorés, deux échecs. L'un venait
d'une ancienne confiance implicite dans le paramètre racine ; l'autre d'un test
d'observabilité comparant des durées réelles. Le premier conserve l'ancienne
forme comme cas négatif ; le second utilise une horloge déterministe pour
comparer exactement les sorties. Le sous-ensemble corrigé passe : 33 tests.

Suite complète finale : **2104 réussites, 41 ignorés, 6 avertissements de
dépréciation**, code 0 en 161,72 s. Commande :
`.venv/Scripts/python.exe -m pytest -q -o addopts= --tb=short --basetemp out/pytest-cycle2-full-final -p no:cacheprovider`.
Ruff passe sur les six modules de production et les dix modules de tests du
cycle. `git diff --check` passe. Le rapport round1 et son manifeste de gel
conservent leurs SHA-256 ; aucun diff suivi des corpus publics historiques.
Aucun nouveau résultat de cible publique n'est encore revendiqué ici.

Restent ouverts : attribution précise source/sink et métrique complémentaire C3,
couverture des familles de sources/sinks C6, modèles de configuration explicites,
aliases d'import non modélisés, contexte interprocédural et mutations dynamiques.
Les garanties issues d'autres modèles de sanitizers/helpers préexistants ne sont
pas toutes réévaluées par ce lot de gardes. La politique de comptage lexical C5
reste inchangée. Le holdout de 49 cas demeure scellé et le protocole prospectif
reste distinct du corpus de développement déjà observé.
