# BELIEF — état scellé au 24 novembre 2026

BELIEF est mis en pause : le travail se concentre sur un autre projet. Ce
document dit où en est BELIEF et comment reprendre. Aucune nouvelle analyse n'a
été faite pour l'écrire.

- **Branche :** `belief/sealed-2026-11-24`, créée depuis
  `grizzly/resume-validation-2026-09-14` (base `43fd059`).
- **Étiquette :** `belief-sealed-2026-11-24`.
- **Publié (dépôt public) :** code, tests et ce document.
- **Local seulement :** les documents de `docs/research/` et les sondes sont
  commités sur la branche locale `belief/sealed-2026-11-24-research-local`, non
  poussée, parce que le dépôt est public et qu'aucun rapport ni PoC n'est
  publié. Hors git : `benchmark_execution_rounds/`, `output/`, `tmp/` et les
  rapports privés des rounds 2 et 3.

## 1. Où l'on en est

| Lot | État | Document |
|---|---|---|
| Mesure E1/E1b/E2/E3 (13–14 nov.) | fait | `research/POINT_GLOBAL_2026_11_14.md` |
| Spécification, 50 fixtures, décisions P1–P4 | fait | `research/GUARD_SPEC_D2_D3_2026_11_14.md`, `research/GUARD_POLICY_DECISIONS_2026_11_14.md` |
| D2 terminaisons et `guard_unrecognized` | fait | `research/D2_OBSERVABILITY_IMPLEMENTATION_2026_11_16.md` |
| D3 réconciliation | fait | `research/D3_RECONCILIATION_IMPLEMENTATION_2026_11_16.md` |
| Alignement P1–P4, lecture A de la reportabilité, première revue adversariale (13 défauts corrigés) | fait | `research/ALIGNMENT_P1_P4_IMPLEMENTATION_2026_11_21.md` |
| Analyse d'efficacité et plan d'amélioration | fait | `research/EFFICACITE_ET_AMELIORATIONS_2026_11_21.md` |
| Contre-revue des corrections | **trouvée, non vérifiée, non corrigée** | section 2 |
| Mesure sur corpus réel après D2/D3/P1–P4 | **non faite** | — |

Fixtures : 24 conformes, 10 partielles, 16 non conformes sur 50 (14 au départ).
Suite complète au scellement : 2 378 tests passés, 41 ignorés ; ruff propre.

## 2. Ouvert : contre-revue du 21 novembre (non vérifiée)

La contre-revue des corrections a produit 22 constats. Le vérificateur
adversarial n'a pas pu tourner : la limite d'usage était atteinte. **Ces
constats ne sont donc pas confirmés.** Ils sont à rejouer avant toute
utilisation de BELIEF pour un verdict `protected`.

Crédits possiblement non fondés (14) :

- lecture d'environnement enveloppée (`os.environ[k].strip()`) : la clé n'est pas
  vérifiée ;
- écritures d'environnement non vues : alias, `|=`, `operator.setitem`,
  `sys.modules['os']` ;
- réaffectation de globale non vue : `sys.modules[__name__]`, auto-import,
  `exec`, `__globals__` ;
- formes de liaison au niveau module ignorées : tuple, `for`, import, `:=`,
  `with` ;
- écriture dans un dictionnaire de module qui contient une racine ;
- réaffectation locale de la racine par `for`, `:=` ou import local ;
- réaffectation de la valeur gardée dans `match`, `:=` ou `except*` ;
- valeur ou racine modifiée après le sink dans une boucle ;
- échec de garde avalé par `contextlib.suppress` ou `finally` ;
- fusions au niveau des expressions (ternaire, `or`/`and`, concaténation) ;
- sanitizer de tout le membre droit hérité par chaque cible déballée ;
- alias par un emplacement de conteneur puis mutation (P3) ;
- `tool_results.merge_audit_cases` perd les hypothèses ;
- détection d'environnement par nom, même si `os` est réaffecté.

Régressions et refus excessifs possibles (8) :

- un sanitizer en deux étapes dans un `try` n'est plus crédité quand le handler
  termine ;
- la fusion d'entrée de handler est quadratique sur un long corps de `try` ;
- toute écriture d'environnement retire tous les crédits P2 du module ;
- un `global BASE` sans affectation retire une racine constante ;
- deux formes valides différentes sur deux branches sont refusées ;
- une clé d'environnement en f-string de constantes est refusée ;
- le déballage de liste souille chaque élément.

Données brutes (hors dépôt, scratchpad de session, volatiles) :
`tasks/wxwqh6ahb.output` et `scratchpad/review_probes/counter/`.

## 3. Pour reprendre

1. Rejouer la suite complète, puis vérifier les 22 constats de la section 2 (en
   commençant par les crédits non fondés).
2. Mesurer E2 sur independent-v1 au commit de cette branche, étiqueté « corpus
   inspecté ».
3. Suivre l'ordre du plan d'efficacité : fixtures auto-évaluées, oracle
   dynamique du crédit de garde, cohorte tenue à l'écart.

Contraintes inchangées : résultats gelés d'independent-v1 (`a7c2488`) intacts,
pas de réécriture d'historique, rapports privés des rounds 2 et 3 hors des
entrées, rien publié.
