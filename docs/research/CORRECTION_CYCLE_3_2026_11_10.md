# BELIEF — cycle 3 : modèles d'opérations sur fichiers

10 novembre 2026. Ce lot poursuit le développement sur les limites de couverture
déjà connues et sur la lecture du moteur. Conformément à la nouvelle instruction
de l'utilisateur, aucun email, PDF, rapport du round 2 ni sortie de cette
campagne n'a été consulté. Il ne déduit donc aucune amélioration ou dégradation
sur les projets publics depuis le round 1.

## Plan et responsabilités

1. Codex examine la sélection des opérations et des arguments dans le moteur,
   puis les signatures officielles Python et les modèles d'outils comparables.
2. Claude critique indépendamment cette conception via le bridge. Il peut
   utiliser des exemples synthétiques en mémoire ; aucune cible externe ni
   résultat retenu du round 2 ne fait partie de cette critique.
3. Codex implémente un vocabulaire commun des opérations, des régressions
   synthétiques et la conservation de l'identité de chaque argument jusqu'au
   rapport. Les corpus, critères historiques et seuils restent figés.
4. Claude assure seul la prochaine revalidation sur les cibles publiques dans
   le laboratoire existant. Son rapport va d'abord à l'utilisateur. Le retour
   au coordinateur se limite à la livraison et à l'intégrité des fichiers.

La poursuite autonome autorisée par le dernier message concerne le travail
indépendant des rapports non transmis. Un correctif fondé sur une nouvelle
observation de cible attend toujours que l'utilisateur fournisse cette
observation. Aucun nouveau besoin de droits administrateur n'est établi.

## Recherche effectivement utilisée

| Source primaire consultée | Observation et décision transférable |
|---|---|
| [Python 3.12, shutil](https://docs.python.org/3.12/library/shutil.html) | Les copies manipulent une source et une destination. `copyfileobj` utilise des objets flux. Les deux chemins ont des rôles séparés ; les options et les flux ne deviennent pas des chemins. |
| [Python 3.12, pathlib](https://docs.python.org/3.12/library/pathlib.html) | Les classes concrètes ont des opérations d'E/S ; les classes pures ne font que calculer des chemins. `write_text(data)` écrit dans le récepteur, son argument est le contenu. |
| [Python 3.12, open](https://docs.python.org/3.12/library/functions.html#open) et [os](https://docs.python.org/3.12/library/os.html) | Les modes, les drapeaux et les chemins sont distincts. Un descripteur entier littéral n'est pas un nom de fichier. `dir_fd` ne protège pas un chemin absolu ; aucune garantie de confinement ne lui est attribuée. |
| [CodeQL, Stdlib.qll](https://github.com/github/codeql/blob/main/python/ql/lib/semmle/python/frameworks/Stdlib.qll) | Lecture du modèle local fourni dans le dépôt, notamment lignes 3612–3638 : distinction des arguments `src`/`dst` et absence de chemin dans `copyfileobj`. La page primaire correspondante a été vérifiée. Inspiration de la séparation des rôles, sans copier une implémentation ni prétendre disposer des graphes d'API de CodeQL. |
| [Pysa, documentation des modèles](https://pyre-check.org/docs/pysa-basics/) | Les spécifications explicites des sources et des opérations sensibles sont un élément distinct de la propagation. Les hypothèses sur les appels inconnus peuvent créer du bruit. Le registre est donc déclaré manuel et ses refus restent visibles. |
| [IRIS, version 3](https://arxiv.org/html/2405.17238v3) | L'article associe spécifications de taint et analyse statique/contextuelle sur Java. Le problème des spécifications incomplètes motive une expérimentation séparée de la couverture. BELIEF n'infère pas de spécification par LLM dans ce lot ; aucun taux d'IRIS n'est transposé à Python. |

Il s'agit d'une revue ciblée de mécanismes et d'un changement d'ingénierie.
L'inspiration de projets existants ne constitue pas une nouveauté scientifique.
Les sources non lues intégralement et les résultats externes non répliqués ne
sont pas transformés en validation de BELIEF.

L'annexe C.7 d'IRIS a aussi été vérifiée : elle distingue les spécifications
absentes des arêtes manquantes par effets de bord ou usage concret d'une
bibliothèque, ainsi que des défauts qui ne sont pas exprimables par un simple
flux dans l'argument d'un appel. Cela impose une limite au bénéfice attendu
du registre : il ne remplace pas le travail sur les relations entre fonctions,
les effets persistants et les conditions de contrôle.

## Critique de Claude et traitement

Tâche `task_mand38deej`, artefact `art_8whtae3vfp`. Le rapport source se trouve
dans `out/claude-cycle3-critique/REPORT.md`. Claude a exécuté quinze exemples
synthétiques en mémoire et conservé les empreintes du code lu. Ses constats
portent sur l'arbre de travail observé avant les changements concurrents de
Codex. Ses contre-exemples ne sont pas des résultats sur projets publics.

| Retour de Claude | Traitement dans ce lot |
|---|---|
| F1/T1 : premier argument sélectionné à tort, récepteur ignoré, mots-clés incomplets | Sélecteur partagé avec une expression AST précise par rôle. Les données de `write_text` et les modes ne sont pas des chemins. |
| F2/T2 : collision possible entre arguments issus de la même source | Rôle dans le nœud sensible, son identifiant, les contextes de garde, la déduplication et les identifiants des cas. Vérification dédiée du même chemin utilisé deux fois. |
| F3/T3 : arrêt après le premier argument risqué | Émission séparée des deux côtés d'une copie ; conservation de leurs métadonnées. |
| F4/T5 : n'importe quel `.open` traité comme accès fichier | Suppression de cette détection. Un objet arbitraire, `webbrowser.open` ou une méthode applicative ne reçoit pas ce modèle. |
| F5/T4 : alias et noms masqués | Index lexical AST borné. Alias d'import explicites reconnus ; réaffectations, imports conditionnels ou étoilés refusés. Un `Path` provenant de `zipfile` n'est pas un chemin concret `pathlib`. |
| F6 : modes/drapeaux inclus dans les arguments de chemin | Sélection par position ou nom de paramètre documenté, et non de tous les arguments. |
| F7/T6 : modes, drapeaux et `dir_fd` | Modes littéraux valides ; combinaisons bornées de drapeaux `os.O_*` connus ; le reste demeure `unknown`. Options contextuelles consignées sans garantie. |
| F8 : refus silencieux | Diagnostics `sink_model_unresolved`, échantillonnage borné et indicateur de complétude. Métadonnées du bridge et résumé de flux les exposent. |
| T7 : liens et méthodes spécifiques à Python 3.14 | Différé explicitement. Le nom d'un lien et sa cible ne sont pas assimilés à une copie ; aucun modèle approximatif n'est ajouté. |

La critique sur les wrappers de confinement était une hypothèse statique,
pas une démonstration exécutée. Leur validation générale, les alias positifs
des gardes et la provenance multi-source restent des travaux ouverts. Ce lot
ne réécrit pas les garanties existantes de `path_guards.py`.

## Changement livré

- `belief/python_api_models.py` contient 29 modèles manuels pour les accès
  fichier standard, suppressions, créations, copies, déplacements, renommages
  et méthodes de chemins concrets. Chaque sélection porte l'API canonique,
  le rôle, le mode de résolution, l'origine manuelle et la documentation.
- `belief/dataflow.py` utilise cette sélection pour le chemin évalué et le
  contexte de garde. Les chemins source et destination ne partagent ni
  n'échangent leurs sources ou leurs protections. Les opérations à plusieurs
  arguments restent ambiguës pour un finding externe dépourvu d'identité
  d'argument ; il n'emprunte pas arbitrairement le premier flux.
- Le bridge natif utilise le même sélecteur, conserve les métadonnées dans
  son export et rapporte les refus séparément des erreurs d'exécution.
- Les conversions en Belief/Finding et AuditCase conservent le rôle et des
  identifiants distincts. Une régression d'intégration a aussi mis en évidence
  l'emploi du nom de fichier comme nom de fonction dans l'ancien convertisseur ;
  les nouveaux constats d'API transmettent le véritable contexte lexical.

L'index est limité à 16 384 nœuds et la recherche de type de récepteur à
32 niveaux. Un index incomplet refuse ses résolutions et le signale. Les
refus sont échantillonnés à 128 appels par fichier ; le bridge rassemble au
plus 256 diagnostics et indique ses limites. Ce sont des budgets indépendants
du budget principal de l'analyse de flux.

Les noms canoniques sans import sont encore acceptés pour les extraits isolés,
avec `resolution=conventional_name`. C'est une hypothèse explicite de lecture,
pas une preuve de liaison effective. Les annotations, attributs d'objet,
receveurs inconnus et constructions `PurePath` n'établissent pas le type
concret. Les écritures de récepteur non modélisées, notamment boucle,
affectation conditionnelle nommée et capture `match`, empêchent de réutiliser
un ancien type de chemin.

## Vérifications

Les nouvelles régressions sont des exemples rédigés pour le moteur. Elles ne
sont pas un nouveau corpus indépendant. Les projets personnels n'ont pas été
utilisés comme cibles. Les sondes de Claude ont été relues puis réexécutées
uniquement sur leurs chaînes synthétiques, sans accès à des cibles.

Le premier passage complet a donné 2 échecs, 2 177 réussites et 41 tests sautés
en 296,28 s. Les deux échecs concernent le même exemple synthétique de
`tests/test_benchmark_susvibes.py`, et non les 49 cas réservés de SusVibes.
L'ancien exemple supposé corrigé utilisait une racine fournie par l'appelant,
une normalisation lexicale et une variable intermédiaire pour `commonpath`.
L'attachement désormais correct du flux a exposé cette hypothèse de test.

La forme ancienne reste un contre-exemple dans les nouvelles régressions.
Le test positif de l'adaptateur emploie maintenant une racine constante,
`realpath` et un test direct de confinement. Les gardes dont le résultat
passe par une variable intermédiaire restent explicitement non modélisées,
y compris avec une racine constante : un test distinct conserve cette limite.
Aucun seuil ni résultat public n'a été modifié. Les 55 tests ciblés après
cette correction passent. Le passage complet final donne **2 181 réussites,
41 tests sautés et 6 avertissements de dépréciation existants**, en 288,17 s,
avec un code de sortie 0. Il comprend 77 nouvelles régressions synthétiques.
Les tests sautés ne deviennent pas des validations réussies. Ce temps de suite
n'est pas un banc d'essai de performance comparable au round précédent.

Commande réellement exécutée :

```powershell
.\.venv\Scripts\python.exe -m pytest -q -o addopts= --tb=short --basetemp out/cycle3/pytest-full-final -p no:cacheprovider
```

Journaux conservés : `out/cycle3/pytest-full.log` pour le premier échec,
`out/cycle3/pytest-full-final.log` pour le passage final. La vérification Ruff
des cinq fichiers de production et quatre fichiers de tests du lot passe.
`git diff --check` passe. Aucun fichier suivi de `benchmark_open_source_pairs`
n'est modifié. Les modifications de README et des cycles précédents ont été
conservées ; elles ne sont pas attribuées à ce lot.

Le rejeu des quinze sondes montre notamment : détection du récepteur `Path.open`
en présence/absence de mode ; reconnaissance des alias d'import et de
`open(file=...)` ; séparation des deux sources d'une copie ; absence de fausse
assimilation pour `webbrowser.open`, une méthode `self.open`, un `open` local
ou `zipfile.Path`. Les cas conditionnels restent refusés. Ces observations
qualifient les mécanismes synthétiques et ne mesurent pas le rappel réel.

## Forces, faiblesses et prochaine évaluation

Un inventaire statique de tous les fichiers Python du moteur a été enregistré
dans `out/cycle3/engine-source-inventory.json`, artefact `art_w3fmszpcyd`,
SHA-256 `5baa02f940834b42bc273ab5d56c87534bef98cfe0de9e2dbcb1e53b31d60659`.
Il couvre 342 fichiers, hors outils fournis et corpus de règles, avec empreintes
et positions des définitions. Les cinq fichiers de production modifiés ont
été examinés pour ce changement ; dix autres ont été consultés en partie.
Les 327 autres sont explicitement marqués non examinés dans ce cycle.
L'inventaire n'exécute ni n'importe le moteur et ne constitue pas un audit
exhaustif des 342 fichiers, ni une mesure de couverture des tests.

Les forces de ce lot sont la sélection explicable des chemins, une sémantique
partagée entre deux producteurs, la séparation des rôles jusqu'au rapport et
la visibilité des cas non modélisés. Le cœur reste déterministe et hors ligne.

Les faiblesses restantes incluent la couverture des sources, l'inférence de
types et d'alias interprocédurale, la provenance de plusieurs sources réunies
dans une même expression, les garanties de wrappers existants, les archives,
les liens, les effets de bord dynamiques et la localisation complémentaire C3.
Un descripteur entier calculé ne bénéficie pas d'un typage scalaire complet.
Les imports multiples ou conditionnels peuvent réduire le rappel. Les alias
de constructeurs sont reconnus comme récepteurs, mais les gardes utilisant
ces alias ne reçoivent pas automatiquement une nouvelle garantie.

Le round 3 doit mesurer séparément détections, erreurs, refus de modèles,
troncatures, faux positifs, localisation des flux et déterminisme, tout en
conservant la métrique v1 et les corpus figés. Claude peut réévaluer sa stratégie
à partir de ses résultats privés, mais le coordinateur n'en tire aucun
correctif tant que l'utilisateur ne transmet pas l'observation nécessaire.
Le holdout SusVibes reste fermé. Les exigences globales R1–R11 restent ouvertes.

Aucune découverte nouvelle, efficacité générale ou qualité publiable n'est
établie par ce lot. Aucun commit, push, changement de version ou publication
n'a été effectué.
