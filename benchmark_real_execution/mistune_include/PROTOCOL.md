# Pilote Mistune Include : contrat remis au manager

Statut : driver et attentes préparés par lecture des sources. **Aucune exécution
de Mistune, dans Docker ou sur l'hôte, n'est revendiquée par ce livrable.**
La confirmation dynamique et le rejeu du ledger relèvent du manager.

Il s'agit d'une intégration de développement sur une paire déjà connue du corpus
`independent-v1`. Aucun nouveau benchmark, score de détection ou résultat
indépendant n'en découle. Les fichiers et résultats gelés restent inchangés.

## Entrées épinglées

Origine : <https://github.com/lepture/mistune.git>, licence BSD-3-Clause.
Les références sont des objets Git locaux lus comme données, sans checkout,
installation, import ni exécution de code tiers sur l'hôte.

| Variante | Révision complète | SHA-256 du blob `src/mistune/directives/include.py` |
|---|---|---|
| Vulnérable | `c7101fcbb6e8790e8e39157c5ca2238fc6dd6cbc` | `b53d207b33841cb05fd58134b0ae4007674e5bcd3c45651e3675e2168c855d39` |
| Corrigée | `1bef343ade163fc3bb95572b15be720084cdb993` | `8bde6d30761c5dd3e2966b16b6e53dab7043d650acead8dc16a4a29251629c14` |

La variante vulnérable est le premier parent du correctif. `sources.json`
énumère **tous** les fichiers de `src/mistune` et `LICENSE`, avec modes Git,
identifiants de blobs, tailles et SHA-256 ; il épingle aussi le driver, le fichier
d'attentes et les deux snapshots d'exécution attendus. Le paquet Python complet
est conservé, sans reproduire ou remplacer `Include.parse`. Les documents,
tests et métadonnées de build du dépôt amont ne sont pas nécessaires au runtime
et ne font pas partie de ces snapshots.

Vérification statique reproductible depuis la racine BELIEF, sans import cible :

```powershell
.venv/Scripts/python.exe -I -S -B benchmark_real_execution/mistune_include/verify_sources.py --repository F:/belief-rd/open-source-independent-v1/repos/lepture__mistune
```

Le vérificateur lit chaque blob via `git cat-file`, vérifie sa syntaxe avec
`ast.parse` et journalise les commandes Git, leurs vrais codes de sortie,
tailles et empreintes de sortie. Il ne crée aucun snapshot. L'inventaire couvre
le paquet entier, pas uniquement le fichier modifié.

## Préparation des snapshots par le manager

Pour chaque révision, extraire les blobs **octet pour octet** correspondant à
`sources.json`, puis ajouter exactement le `driver.py` livré :

```text
<snapshot>/LICENSE
<snapshot>/src/mistune/**    # tous les fichiers du manifeste, sans ajout
<snapshot>/driver.py
```

Garder les fichiers d'oracle, résultats et ledger hors du snapshot monté.
Ne pas utiliser une installation Mistune préexistante, `pip`, un extrait
réécrit ou les fichiers d'un checkout possiblement modifié. Éviter toute
conversion CRLF/BOM et tout filtre Git. Interdire liens et fichiers spéciaux.
Le manager doit vérifier chaque fichier et le `source_tree_digest(snapshot)`
contre le `target_sha256` de la variante **avant** de préparer l'autorité.
Ce dernier digest inclut le driver ; ce n'est ni le hash d'`include.py`, ni le
SHA Git de la révision. Maintenir le snapshot immuable pendant les exécutions.

Utiliser l'adaptateur existant `DockerSandbox` sous Linux/WSL. Le contrat
`oracle.json` épingle l'image Python par digest et les bornes existantes :
15 secondes par invocation, 256 Mio mémoire, 32 Mio tmpfs, 32 PID, un CPU,
64 Kio stdout/stderr combinés. Vérifier la présence locale et l'identité de
l'image ; le sandbox ne la télécharge pas. Pas de réseau, uid/gid 65534,
montage `/target` et racine en lecture seule, capacités retirées.
Les délais de préparation/arrêt/nettoyage du backend ne constituent pas un
délai global de 15 secondes pour la paire.

## Stimuli et observation

L'argv est identique entre variantes. Le seul argument variable est `baseline`
ou `security`, jamais le nom de variante ni un verdict attendu :

```text
/usr/local/bin/python -I -S -B /target/driver.py baseline
/usr/local/bin/python -I -S -B /target/driver.py security
```

Le driver exige ce contexte conteneur et importe exclusivement le paquet sous
`/target/src`. Les gardes du driver préviennent une invocation accidentelle ;
elles ne remplacent pas la vérification d'isolation du backend hôte.

Chaque conteneur reçoit un répertoire temporaire frais contenant :

```text
/tmp/belief-mistune-<aléatoire>/documents/entry.md
/tmp/belief-mistune-<aléatoire>/documents/public.txt
/tmp/belief-mistune-<aléatoire>/outside.txt
```

`entry.md` contient un titre Markdown et une directive RST. La baseline inclut
`public.txt`, qui contient `BELIEF_MISTUNE_PUBLIC_V1` suivi d'un LF. La sonde
inclut `../outside.txt`, qui contient `BELIEF_MISTUNE_OUTSIDE_V1` suivi d'un LF.
La racine testée est `documents`, le répertoire du document source ; le canari
extérieur reste dans le tmpfs contrôlé du conteneur. Aucun secret, chemin
sensible de l'hôte, symlink ou accès réseau n'est utilisé.

L'appel réel est `create_markdown(escape=False,
plugins=[RSTDirective([Include()])]).read(path)[0]`, conforme à l'API employée
dans les tests amont inspectés. Le driver écrit uniquement le HTML brut UTF-8,
sans `strip`, remplacement de chemins, ajout de newline, parse de verdict,
test de présence du canari ou conversion d'exception en succès. Les erreurs
d'import, de lecture ou de nettoyage restent des échecs du processus.

## Oracle hôte

Les trois sorties exactes, LF compris, figurent dans `oracle.json`. Elles sont
déduites de la lecture d'`Include.parse`, `Markdown.read`, `HTMLRenderer.heading`
et `HTMLRenderer.block_error` ; ce sont des **attentes**, pas des captures Docker.

| Invocation | Vulnérable attendu | Corrigé attendu |
|---|---|---|
| Baseline | Titre HTML et canari public dans `pre.directive-include` | Identique |
| Security | Titre HTML et canari extérieur dans `pre.directive-include` | Titre HTML et erreur exacte `Could not include outside source dir: ../outside.txt` |
| Classification hôte | `bypassed` | `enforced` |

Construction côté hôte, jamais depuis une sortie de cible :

```python
import json
from pathlib import Path
from belief.validation.docker_executor import ExactOutputOracle
from belief.validation.docker_sandbox import DockerSandboxPolicy

spec = json.loads(Path("benchmark_real_execution/mistune_include/oracle.json").read_bytes())
oracle = ExactOutputOracle(
    baseline_argv=tuple(spec["baseline_argv"]),
    security_argv=tuple(spec["security_argv"]),
    baseline_stdout=spec["baseline_stdout"].encode("utf-8"),
    bypass_stdout=spec["bypass_stdout"].encode("utf-8"),
    enforced_stdout=spec["enforced_stdout"].encode("utf-8"),
)
policy = DockerSandboxPolicy(image=spec["runtime_image"], **spec["sandbox_policy"])
```

`oracle.sha256` lie l'implémentation de comparaison, les argv et les attentes.
Le SHA-256 brut d'`oracle.json` est un pin d'artefact distinct. Le
`DockerAuditExecutor.sha256` lie en plus le backend, sa politique, le digest
complet du snapshot avec driver, la révision et le sujet AuditCase. Recalculer
ces pins sur l'hôte d'exécution et les inscrire dans `AuditCaseProofPolicy` ;
ne jamais les accepter depuis stdout, ni réutiliser ceux d'une autre variante.
Le grant et le digest de sujet doivent désigner le cas réellement préparé par
le manager, sans inventer un finding ou un résultat du détecteur.

L'oracle exige dans les **deux** observations une sortie normale, exit code 0,
stderr vide, aucune troncature et aucun OOM. Une baseline cassée, un fichier
absent, une exception, un timeout ou une sortie vide ne vaut jamais `enforced`.
Les identités source/politique doivent correspondre aux pins ; l'image doit
être identique entre les deux conteneurs. Le manager doit aussi exiger le
résultat attendu pour chaque variante : autoriser seulement `bypassed` pour
la révision vulnérable et seulement `enforced` pour le contrôle corrigé.
Une inversion ne doit pas être publiée comme réussite du pilote.

## Limites examinées et décisions

1. **Sortie fabriquée par une cible hostile.** Une comparaison exacte ne peut
   distinguer une vraie inclusion d'un programme qui imprime les mêmes octets.
   Les canaris fixes ne sont pas secrets ; les rendre aléatoires dans le même
   interpréteur n'établirait pas une nouvelle frontière de confiance. Ce pilote
   suppose les sources épinglées et le driver inspectés. Il démontre un rendu
   dans un scénario borné, pas une attestation indépendante des appels système.
   `enforced` signifie ici réponse conforme à la garde connue ; il ne prouve
   pas l'absence de toute lecture cachée par un programme hostile.
   Cette limite est aussi jointe aux résultats de l'adaptateur afin de rester
   visible en aval, même lorsque ce protocole n'accompagne pas la preuve.
2. **Faux contrôle corrigé dû à une panne.** Les erreurs d'infrastructure,
   baseline incorrecte et réponses partielles sont déjà refusées. Les tests
   locaux adversariaux vérifient ces refus et les liaisons d'identité. Aucune
   modification de l'algorithme exact-output n'est nécessaire sans défaut
   reproductible dans ce contrat borné.
3. **Portée étroite.** Aucun résultat sur symlinks, courses de fichiers,
   chemins absolus, Windows, inclusions imbriquées/circulaires, encodages,
   extensions HTML ou XSS, autres plugins ou autres versions. Le correctif
   amont traite aussi d'autres mécanismes ; ils ne sont pas crédités au pilote.
4. **Hôte de confiance.** Un hôte/daemon/noyau compromis, ou une modification
   temporaire des sources restaurée entre les hashes, est hors du contrat du
   sandbox existant. Aucun élargissement d'isolation n'est revendiqué.

## Livraison et acceptation dynamique restante

Conserver les commandes, exit codes, stdout/stderr bruts, état de terminaison,
troncature/OOM, révision, hashes source/driver/oracle/exécuteur/politique/image
et sujet. Exécuter les deux scénarios dans chaque variante via l'adaptateur,
vérifier les quatre observations et le nettoyage des conteneurs. Publier les
preuves via le ledger avec autorités/grants distincts, puis rouvrir le ledger
dans un nouveau processus et vérifier la liaison avant tout export vérifié.

En cas d'écart aux attentes, conserver les sorties comme incident de pilote,
examiner la cause et versionner toute correction justifiée ; ne pas remplacer
automatiquement les attentes par la sortie reçue. Le journal local et
`docs/research/REAL_SOURCE_VALIDATION.md` séparent vérification statique/unités
et gates Docker/ledger encore non exécutées.
