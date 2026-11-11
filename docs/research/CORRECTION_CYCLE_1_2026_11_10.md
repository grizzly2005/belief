# BELIEF — corrections après le round 0

Date : 10 novembre 2026. Référence : rapport de Claude transmis par
l'utilisateur (`CLAUDE_EXECUTION_ROUND_0_2026_11_10.md`). HEAD de départ :
`c4f6ef8f604e33f6abf34abc41c8c9435e237449`, avec travail local préexistant conservé.

## Ce que ce lot établit

Il corrige des mécanismes reproduits sur des exemples synthétiques appartenant
aux tests de BELIEF. Il ne démontre pas encore une amélioration de détection sur
des projets publics. La dernière mesure externe transmise reste : rappel 6/24,
faux positifs sur corrigés 5/24, discrimination 1/24. Aucun inédit n'est revendiqué.

Le plan reste celui de `DISCOVERY_CAMPAIGN_2026_11_10.md` : Codex corrige après
transmission du rapport par l'utilisateur ; Claude exécute les nouvelles mesures
sur les cibles tierces ; son rapport est envoyé d'abord à l'utilisateur. Aucune
publication, aucun push et aucun signalement tiers n'est effectué.

## Plan de correction et répartition

1. **Critique préalable par Claude, en lecture seule.** Vérifier valeur, version,
   racine, polarité, normalisation et domination du sink. Ce retour de conception
   ne contient aucune nouvelle exécution sur une cible. Bridge :
   `task_8kv4vagzj9`, rapport `art_cd663ma14k`, SHA-256
   `f60944ea0c86f3b91908177fcacac6256770560b6b53636125e03a478d76edd8`.
2. **Implémentation par Codex.** Reproduire d'abord les contre-exemples, partager
   la reconnaissance AST, préserver la provenance existante, corriger le gabarit
   de lecture et versionner la sortie du runner. Ne pas modifier les seuils.
3. **Vérification locale par Codex.** Régressions synthétiques et suite hors
   ligne. Aucun lancement de campagne ou de scan d'une cible publique par Codex.
4. **Revalidation par Claude.** Reprendre les environnements déjà épinglés,
   figer un nouvel instantané du moteur, mesurer les 24 paires connues comme
   données de développement, les témoins et le rejeu Mistune. Conserver erreurs,
   codes de sortie et bruit hors cible. Livrer le rapport à l'utilisateur par
   email avant toute nouvelle analyse des résultats par Codex.

## Défauts reproduits et changements

### Confinement : valeur, racine et branche

Le contre-exemple `join(BASE, name)` suivi de
`commonpath([BASE, candidate]) != BASE: raise` recevait une garantie alors que
le candidat n'était pas normalisé. Une hypothèse issue de l'InvariantMiner
pouvait en outre déclarer ce cas `contradicted`, même après correction du flux.
Les deux chemins de promotion ont été testés puis fermés.

`belief/path_guards.py` fournit une reconnaissance AST bornée et pure. Il ne
remplace pas les états sémantiques existants et n'introduit aucun solveur. Les
adaptateurs gardent leurs propres états de taint et identités d'affectation.

- Reconnaissance de `commonpath`, `is_relative_to` et d'un préfixe délimité par
  le séparateur, dans les branches positives et négatives.
- La valeur doit avoir une normalisation reconnue ; une racine différente ou
  réaffectée ne reçoit pas de crédit. Une racine explicitement issue d'une
  source externe est refusée.
- La garantie entre dans la branche contenue avant ses instructions. Elle ne
  passe à la continuation que lorsque les autres branches terminent.
- Une garde sur une autre variable, après le sink, conditionnellement évitable,
  ignorée, ou suivie d'une reconstruction du chemin ne protège pas ce sink.
- Les aliases du même chemin conservent le fait ; une extension ou augmentation
  l'annule. Les fusions ambiguës restent conservatrices.
- Dans le détecteur natif, un rejet capturé par `except` et une garde dans une
  boucle pouvant être vide ne protègent plus la continuation.
- Les résumés de fonctions n'attribuent plus un effet abortif au seul motif
  qu'un `raise`, `return`, `break` ou `continue` apparaît dans un sous-arbre.
  La suite de rejet doit réellement terminer sur tous ses chemins reconnus.

Les faits conservent la chaîne publique `path.is_within_store == true`. Les
qualificatifs `containment_mode`, racine/version, polarité et type de contrôle
sont dans leurs métadonnées. Le mode `lexical` conserve explicitement
`path.symlink_resolution_not_proven` : il ne vide pas les preuves manquantes et
ne suffit ni à supprimer l'alerte native ni à obtenir `protected_by_guard`.

La critique de Claude affirmait aussi l'absence de `FlowState`. Ce point est
inexact : `FlowState`, `GuardEffect` et `SecurityTransition` existent dans
`belief/semantic/models.py`. La correction porte sur la cohérence des anciens
producteurs de flux et de gardes ; elle ne réimplémente pas ces modèles.

### Preuves manquantes : lecture, écriture, suppression

L'hypothèse du round 0 est confirmée : la lecture `open(path)` héritait d'une
demande générique de politique de stockage et d'allow-list de nom d'upload.
L'identité de l'opération est désormais portée par le sink. Une lecture
reconnue demande une preuve de confinement ; écriture, suppression et mode
dynamique ne sont pas transformés en lectures par supposition.

Le vocabulaire de garanties existant et les seuils de reportabilité restent
stables. Un test vérifie que le seul remplacement de ce gabarit n'augmente pas
le score. Une route, une autorité de preuve ou une validation dynamique ne sont
jamais inventées pour obtenir `reportable_candidate`.

### Mesures : provenance et comparaison

Les nouveaux résultats utilisent `belief.open_source_pairs_result.v2` et
`open_source_pairs_static_v2`. Ils consignent Python, plateforme et Z3
(distribution installée, disponibilité d'import et version du backend).
Cela ne signifie pas que Z3 a influencé un résultat.

Le nouveau `projection_digest`, version
`belief.open_source_pairs_projection.v1`, compare les sorties sans la révision,
l'environnement ou les durées. Il conserve manifeste, options, frontières,
seuils, métriques et résultats par cas. Des différences de score ou de résultat
restent donc visibles. Le digest global reste lié à la provenance.
`open_source_pairs_projection_digest` accepte aussi un ancien résultat v1 sans
le modifier. L'écriture d'artefact demeure exclusive : aucun résultat antérieur
n'est remplacé. La localisation et les seuils de la métrique v1 sont inchangés.

## Recherche primaire consultée et conséquence pratique

Ces lectures ciblées complètent les références préliminaires de Claude. Elles
ne constituent pas une reproduction des publications ni une comparaison
quantitative avec BELIEF.

| Source et lecture effective | Enseignement retenu | Application ou limite |
|---|---|---|
| [Python 3.12, pathlib](https://docs.python.org/3.12/library/pathlib.html#pathlib.PurePath.is_relative_to), documentation de `is_relative_to`, chemins purs et `resolve` | L'appartenance lexicale ne résout pas les liens ni les composants `..`. | Séparer résolution et comparaison ; conserver le risque de symlink après normalisation lexicale. |
| [Python 3.12, os.path](https://docs.python.org/3.12/library/os.path.html#os.path.commonpath), documentation consultée | `commonpath` respecte les composants, contrairement à `commonprefix`, mais ne remplace pas la résolution ; certaines entrées lèvent `ValueError`. | Ne pas déduire un confinement d'un simple appel ou d'un préfixe non délimité. |
| [CodeQL, flow states](https://codeql.github.com/docs/codeql-language-guides/using-flow-labels-for-precise-data-flow-analysis/), sections sur sanitation partielle et barrier guards | Une propriété partielle appartient à une valeur et à la branche où le prédicat est vrai. | Modèle de conception transféré ; la page illustre JavaScript/TypeScript, pas une mesure de Python. |
| [IRIS v3](https://arxiv.org/html/2405.17238v3), abstract et sections 4–5 consultés | Inférence de spécifications de taint et analyse contextuelle autour d'une analyse statique ; évaluation sur des projets Java. | Piste pour les futurs modèles de sources/sinks revus. Aucun transfert de ses taux à Python, aucun résultat propre reproduit ici. |
| [PrimeVul v2](https://arxiv.org/html/2403.18624v2), sections III et IV et limites consultées | Qualité des étiquettes, déduplication, séparation temporelle et discrimination de paires vulnérable/corrigé sont des enjeux distincts du rappel brut. | Conserver résultats négatifs et corpus gelés ; une cohorte de développement déjà vue ne prouve pas la généralisation. Corpus C/C++, chiffres non comparables. |
| [Big Sleep / Project Zero](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html), méthode et cas SQLite consultés | Analyse de variantes guidée par un ancien correctif, puis reproduction d'un défaut réel et correction par le projet. | Étude de cas utile pour un protocole de découverte ; ni baseline Python ni preuve d'efficacité de BELIEF. |

Le lien entre ces enseignements et les correctifs est une décision de conception
de ce lot. Aucune technique prise isolément n'est revendiquée comme nouveauté
scientifique.

## Vérifications et limites

- Avant correction : matrice initiale de 30 tests synthétiques, 28 échecs et
  2 réussites ; il s'agit d'attentes de comportement, pas de 28 vulnérabilités.
- Après les premières corrections : 216 tests ciblés passés.
- Première suite complète : 2065 passés, 41 ignorés, 6 échecs, 6 avertissements,
  219,66 s. Les six échecs partageaient un témoin positif fondé sur `abspath`.
- Les quatre fixtures de boucle agent, revue de patch, hooks et runner de test
  ont été renforcées avec `realpath`, sans modifier leurs signatures. L'ancien
  témoin lexical est conservé comme test négatif de revue de patch. Aucun
  corpus externe, résultat historique ou seuil n'est changé.
- La reproduction supplémentaire du faux contre-argument de l'InvariantMiner
  échouait avant son verrouillage ; 110 tests du sous-ensemble concerné passent
  après correction.
- Vérification complète finale : **2073 passés, 41 ignorés, 6 avertissements de
  dépréciation**, 165,22 s, code 0. Commande :
  `.venv/Scripts/python.exe -m pytest -q -o addopts= --tb=short --basetemp out/pytest-cycle1-full-final -p no:cacheprovider`.
- Ruff sur les sept modules de production et huit modules de tests modifiés :
  code 0. Le manifeste du round 0 conserve le SHA-256
  `b221faac11779dc8a39954a1b5054e69942afb0e9d758de1d88c466f64c30a9c` ; aucun
  diff suivi dans les corpus `benchmark_open_source_pairs`, `benchmark_susvibes`
  ou `benchmark_static_analysis`.

Les analyses restent syntaxiques et bornées. Les aliases d'import, helpers
interprocéduraux arbitraires, compositions booléennes complexes, courses entre
contrôle et ouverture, types dynamiques et politique de confiance du root
appelant ne sont pas tous résolus. Le détecteur natif conserve son contrat
historique de racine de configuration passée en paramètre ; cela ne constitue
pas une preuve que ce paramètre est fiable chez tous les appelants. Le flux
local est plus strict sur une racine portant une source. Une résolution reconnue
et un contrôle local ne deviennent jamais une preuve dynamique de vulnérabilité
ou d'absence de vulnérabilité.

Restent hors de ce lot : extension revue des familles de sources/sinks
(archives, URL/proxy, etc.), origine explicite de chaque candidat, nouvelle
métrique de localisation au sink, cohorte prospective disjointe et confirmation
d'un inédit. Ces sujets restent dans les cycles suivants, conditionnés au
rapport de revalidation transmis par l'utilisateur.
