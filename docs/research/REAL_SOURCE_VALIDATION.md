# Validation sur sources réelles - pilote Mistune exécuté

Le 8 novembre 2026, les deux snapshots existants ont été revérifiés et les quatre
invocations ont été exécutées dans Docker via le script raccordé au ledger.
Les deux baselines fonctionnelles correspondent aux attentes, la version
vulnérable produit `bypassed` et le contrôle corrigé `enforced`. Le rejeu dans
un nouveau processus Linux puis Windows vérifie les deux preuves.

Ce pilote utilise une paire déjà connue. Il démontre une intégration réelle
bornée, sans mesurer la généralisation d'un détecteur. Les résultats gelés
indépendants restent en échec et ne sont pas renotés.

## Parcours disponible au 8 novembre

`scripts/run_real_source_validation.py` propose `prepare`, `scan`, `execute`
et `replay`. `prepare` lit les blobs Git comme données et réutilise les fichiers
déjà présents s'ils correspondent exactement. Il refuse les liens et chemins
non canoniques avant écriture. `execute` est réservé à Linux/WSL, au scénario
et aux révisions épinglés : il n'accepte aucune commande, image ou cible
arbitraire. Il construit les grants depuis les véritables AuditCase du scan
frais et refuse l'absence ou l'ambiguïté de cas. Aucun constat n'est inventé.

Les snapshots sous `out/functional-readiness/mistune/snapshots/` et l'image
locale existante ont été réutilisés. Aucun téléchargement ni nouvelle
installation n'a été nécessaire. Depuis WSL, la commande exécutée est :

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -B \
  scripts/run_real_source_validation.py execute \
  --output out/functional-readiness/mistune
```

Les politiques autorisent seulement `enforced` sur le contrôle corrigé et
`bypassed` sur la version vulnérable. Une baseline cassée, une sortie inconnue,
un contrôle inversé ou une identité incorrecte ne publie pas une réussite.
L'exécution refuse de remplacer un ledger ou des pins existants ; pour les
résultats déjà livrés, utiliser le rejeu suivant dans un nouveau processus :

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -B \
  scripts/run_real_source_validation.py replay \
  --output out/functional-readiness/mistune \
  --expected-pins-sha256 6c71397fbf18a478cb2cf932f989b86d7cb88a24ff68820571ffb694546523dd
```

Le même rejeu fonctionne avec `.venv/Scripts/python.exe -B` sous Windows.
L'empreinte fournie par l'opérateur épingle les pins d'autorité, les fichiers
des cas/plans/politiques, l'identifiant du résultat et la génération exacte du
ledger. Une simple valeur `expected_outcome` dans un fichier local ne suffit
plus à autoriser le rejeu. Le ledger reconstruit ensuite toutes les liaisons
et le contenu CAS ; le score reçoit uniquement son snapshot d'origine ledger.

Les sorties comprennent les observations brutes dans le CAS, les politiques,
les pins, `replay.json` et les deux `*-statement.unsigned.json`. Les exports
SVR sont **non signés** ; aucune vérification par un consommateur externe n'est
revendiquée. Les conteneurs propres au pilote ont été supprimés et leur absence
a été vérifiée par le label `belief.sandbox`.

| Variante | Résultat réel | État de preuve au rejeu | Score et verdict |
|---|---|---|---|
| Vulnérable | `bypassed` | `verified` | 65, `needs_manual_validation` |
| Corrigée | `enforced` | `verified` | 20, `weak_signal` |

Un contournement vérifié est nécessaire mais pas suffisant pour atteindre le
seuil de rapportabilité. Le contexte d'entrée et d'exploitation reste
incomplet ; aucune route n'a été ajoutée artificiellement pour gonfler le score.
L'égalité de sortie ne prouve pas indépendamment les lectures système d'un
programme hostile. Le lien sémantique entre driver, scénario et sink suppose
toujours un examen du code épinglé par l'opérateur.

Les régressions du parcours emploient des fixtures de premier niveau et des
observations Docker simulées, distinctes de l'exécution réelle ci-dessus.
Les contrôles sous Linux couvrent aussi les liens symboliques. Les commandes
complètes et le bilan de couverture figurent dans
[l'analyse de reprise](DEVELOPMENT_REVIEW_2026_11_08.md).

## Livraison statique historique du 29 septembre

Reprise du 29 septembre 2026, base BELIEF
`c4f6ef8f604e33f6abf34abc41c8c9435e237449`. Le bridge avait enregistré l'échec de
l'adaptateur de la tentative `task_hyk7bv4zpx` sans livrable. La reprise réutilise
`task_9xc683f2gw` et un lease limité aux fichiers autorisés ; elle ne remplace pas
les obligations Docker/ledger de la tâche plus large.

## Fichiers remis

Le [protocole](../../benchmark_real_execution/mistune_include/PROTOCOL.md)
contient les instructions de préparation, invocations, interprétation et
acceptation destinées au manager.

- [driver.py](../../benchmark_real_execution/mistune_include/driver.py) appelle
  le vrai paquet complet, crée les canaris dans le tmpfs et émet le HTML brut.
  Il ne fournit ni `oracle_passed` ni classification de sécurité.
- [oracle.json](../../benchmark_real_execution/mistune_include/oracle.json)
  contient les argv, trois sorties exactes attendues, l'image immuable et les
  limites du sandbox. Ces attentes proviennent de la lecture du code, pas d'une
  capture dynamique.
- [sources.json](../../benchmark_real_execution/mistune_include/sources.json)
  contient les révisions, arbres/blobs Git, tailles, SHA-256 de chaque fichier,
  du driver, de l'oracle et des assemblages attendus.
- [verify_sources.py](../../benchmark_real_execution/mistune_include/verify_sources.py)
  vérifie les blobs comme données et leur syntaxe sans import de Mistune.
- [source-verification.json](../../benchmark_real_execution/mistune_include/source-verification.json)
  conserve le résultat de la vérification statique et les 82 commandes Git
  effectivement exécutées, chacune avec code de sortie et hash de stdout.
- [verification-log.json](../../benchmark_real_execution/mistune_include/verification-log.json)
  conserve les commandes locales, sorties et codes de sortie de cette reprise,
  y compris les erreurs préparatoires corrigées.
- [source-pin-generation.json](../../benchmark_real_execution/mistune_include/source-pin-generation.json)
  conserve les lectures Git ayant produit l'inventaire initial.

## Provenance et scope

Dépôt local lu : `F:/belief-rd/open-source-independent-v1/repos/lepture__mistune`.
Son origin observé est `https://github.com/lepture/mistune.git`.
Le paquet complet `src/mistune` et `LICENSE` représentent **37 fichiers par
révision** : 176 352 octets pour le parent et 177 779 pour le correctif.
Les sources tierces n'ont été ni extraites pour exécution ni importées sur
l'hôte. `git cat-file` et `ast.parse` les ont traitées comme données.

| Variante | Révision | Hash SHA-256 d'`include.py` |
|---|---|---|
| Vulnérable | `c7101fcbb6e8790e8e39157c5ca2238fc6dd6cbc` | `b53d207b33841cb05fd58134b0ae4007674e5bcd3c45651e3675e2168c855d39` |
| Corrigée | `1bef343ade163fc3bb95572b15be720084cdb993` | `8bde6d30761c5dd3e2966b16b6e53dab7043d650acead8dc16a4a29251629c14` |

Le correctif a le parent attendu. Les pins correspondent à la paire déjà
connue `mistune-cve-2026-59924`. Le manifeste gelé `independent-v1/cases.json`
lu pendant la vérification porte le SHA-256
`350db7418224aac1fcb3619e52a423c4a9ebfb84e57a39b61d77d97fb5bec9a5`.
Aucun fichier frozen, seuil ou résultat n'a été modifié.

Driver SHA-256 : `57494eab15c8fa4b50e74f8be1538097bccaece39c48d706f6438884ccf4b4b0`.
Les digests suivants sont ceux de l'**assemblage attendu** (37 blobs + driver),
calculés selon `source_tree_digest`. Ils ne prétendent pas qu'un snapshot
matérialisé a déjà été mesuré ou exécuté :

| Variante | `target_sha256` attendu |
|---|---|
| Vulnérable | `d463256ea12225fcb9a62f7068a314305de918913aa9f5ecf8d8db40983ca643` |
| Corrigée | `13de1c553fb413c649e51617faabf2b755818c39f6d40cde3b5346e07ae3b007` |

## Examen de l'oracle et correction limitée

Le comparateur exact-output existant refuse les pannes, stderr non vide, sorties
tronquées, OOM, mauvaise baseline et réponse inconnue. Les nouvelles régressions
confirment aussi le refus des pins d'autorité/sujet incorrects et des changements
d'identité source/politique/image entre observations. Une modification des octets
du driver change le digest du snapshot puis le pin de l'exécuteur.

Un test avec des observations volontairement fabriquées démontre la limite
intrinsèque : les mêmes octets sont acceptés quel que soit leur mode de
production. Le comparateur ne prouve donc pas indépendamment qu'une lecture a
eu lieu, ni qu'aucune lecture cachée n'a eu lieu. Il suppose le paquet et le
driver épinglés et examinés. Cette limite figure désormais dans la documentation
du module et dans les `limitations` retournées par `DockerAuditExecutor`.
Le test vérifie sa présence dans les résultats. **Aucun changement de
l'algorithme de comparaison** n'a été introduit, faute de défaut démontré dans
le contrat borné. Un canari aléatoire partagé avec le même processus ne résoudrait
pas la question d'une cible arbitrairement hostile.

Le scénario couvre une inclusion RST d'un fichier texte relatif stable sur
Linux, avec `escape=False`. La racine est le répertoire du document source.
La baseline doit rendre le canari public sur les deux versions ; la sonde doit
rendre le canari extérieur sur le parent et la réponse exacte de la garde sur
le correctif. Les erreurs de fichier absent ou de source manquante sont refusées.
Les autres correctifs du commit, XSS, symlinks, courses et chemins Windows sont
hors scope. Ce pilote ne mesure pas le rappel d'un détecteur.

## Vérifications réellement exécutées

Les commandes sont exécutées depuis la racine BELIEF sous PowerShell. Python
est lancé avec `-B`, pytest sans cache ni autoload de plugins, Ruff sans cache ;
les fichiers temporaires de tests restent dans le périmètre autorisé.

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'; .venv/Scripts/python.exe -B -m pytest -q -p no:cacheprovider --basetemp=benchmark_real_execution/mistune_include/.test-tmp-release tests/test_docker_executor.py tests/test_docker_sandbox.py tests/test_audit_case_proof_executor.py
```

Code **0** : `76 passed, 1 skipped in 0.80s`. Les observations Docker de ces
tests sont simulées ; il s'agit de tests du backend et de l'autorité, pas
d'exécutions du paquet cible. Un test reste ignoré dans cet environnement.

```powershell
.venv/Scripts/python.exe -B -m ruff check --no-cache belief/validation/docker_executor.py tests/test_docker_executor.py benchmark_real_execution/mistune_include/driver.py benchmark_real_execution/mistune_include/verify_sources.py
```

Code **0** : `All checks passed!`.

```powershell
.venv/Scripts/python.exe -I -S -B benchmark_real_execution/mistune_include/verify_sources.py --repository F:/belief-rd/open-source-independent-v1/repos/lepture__mistune
```

Code **0** : `passed: true`, 37 fichiers par variante, 82 commandes Git avec
code **0**, syntaxe Python des blobs vérifiée sans les exécuter.

Le journal conserve aussi la baseline initiale (`32 passed, 1 skipped`) et le
premier passage des tests enrichis (`60 passed, 1 skipped`), tous deux code 0.
Une commande préparatoire de génération du manifeste a d'abord échoué avec
une erreur de parenthèse Python, code 1, avant toute écriture ; sa correction a
réussi, code 0. Les recherches de chemins absents et leurs codes non nuls sont
conservés, sans les rebaptiser réussites de vérification.

## Gates qui restaient à exécuter le 29 septembre

1. Matérialiser et vérifier les deux snapshots exacts du protocole ; vérifier
   l'image locale épinglée et préparer les AuditCase/grants réellement liés.
2. Exécuter les quatre invocations dans Docker, conserver les observations
   brutes et exiger `bypassed` sur le parent, `enforced` sur le correctif.
3. Vérifier le nettoyage, publier avec les pins de l'hôte d'exécution, puis
   recharger et vérifier le ledger dans un nouveau processus avant l'export.

Ces trois gates étaient **non exécutées le 29 septembre**. La présence d'un
driver et les tests d'observations simulées ne suffisent pas à les déclarer
réussies. Les vérifications réelles réalisées le 8 novembre sont décrites en
tête de ce document ; elles ne transforment pas les tests historiques en
exécutions dynamiques.
