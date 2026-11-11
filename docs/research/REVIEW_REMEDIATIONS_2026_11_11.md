# Contre-exemples de revue et corrections — 11 novembre 2026

La revue de conception `task_0q40vs3yw6` est COMPLETE ; son artefact est
`art_23jw60kd9m`. La revue adversariale `task_za1v86kpq1` a trouvé trois
blocages. Son retour final est un **NO-GO**, conservé comme tel. Le bridge a
refusé l'enveloppe à cause d'une contradiction entre `passed` et `exit_code`,
puis refusé une reprise depuis FAILED. Aucun remplacement de cette revue ni
changement manuel d'état n'a été effectué.

Le coordinateur a récupéré uniquement le dernier texte de ce worker précis,
en lecture seule, pour traiter ses objections. Cela n'est pas une approbation
canonique. Aucun rapport privé de campagne n'a été consulté.

| Blocage reproduit par Claude | Correction | Vérification de non-régression |
|---|---|---|
| B1 : `p += source_b` perd b et conserve le nettoyage de a | L'affectation augmentée combine cible et valeur comme une expression binaire ; origines multiples conservées, protection retirée | Deux formes équivalentes testées ; mutations append/indice/attribut marquées ambiguës |
| B2 : un audit forgé déclare un chemin entre deux expressions réellement indépendantes | Nouvelle analyse des octets épinglés ; un candidat doit reproduire le chemin complet observé ; empreinte exacte de l'audit et digest des chemins réanalysés intégrés à la sortie | Un faux chemin connecté sur `q = 'constant'; open(q)` est refusé ; entrée sans audit possible |
| B3 : `replay --read-only` nettoie des temporaires du ledger | Mode d'ouverture sans création, nettoyage, verrou fichier ou récupération ; génération externe obligatoire ; transactions en attente refusées ; inventaire revérifié | Fichier `.planted.tmp-1` conservé ; transaction en attente refusée sans changement d'un octet ; racine absente non créée |

Autres remarques traitées : vérification de la casse de chaque composant de
chemin même sous Windows ; abréviations argparse désactivées pour le pilote ;
identifiants historiques conservés sans colonne structurée, et identité
positionnelle distincte pour les appels sur une même ligne. Les anciennes
preuves restent attachées à leurs sujets et générations enregistrés :
recalculer un cas exige de nouveaux accords d'autorité, sans migration implicite.

Les mutations de conteneurs ne disposent pas d'un modèle précis par élément.
Elles conservent les origines observées et sont explicitement ambiguës. Les
alias, effets de bord et récepteurs interprocéduraux non résolus restent des
limites de couverture, sans garantie de protection accordée.

Vérification coordinateur après correction : 177 tests réussis, 2 ignorés dans
les tests de provenance, attribution, CLI, pilote, ledger, causalité et AuditCase.
Une revue supplémentaire, **distincte et limitée aux nouveaux correctifs B1/B2/B3
et au lecteur de ledger**, est requise avant conclusion ; elle ne répète pas
l'audit général et ne remplace pas son état FAILED.

La revue bornée `task_m28cdpsehm` a effectivement conclu GO sur B1/B2/B3 et
sur le lecteur, avec 99 tests existants réussis et 28 sondes adversariales
réussies après correction d'une erreur du test de revue. Son état canonique
reste PARTIAL tant que l'échec initial de cette sonde n'est pas remplacé par
une vraie répétition réussie de la même commande. Deux remarques sont aussi
traitées : les axes de garde/triage sont désormais ceux de la réanalyse, et
les deux helpers privés de finalisation refusent read_only avant leurs
vérifications de type. La reprise du même enfant a confirmé ces remarques
corrigées avec 100 tests et 28 sondes passantes. Son statut canonique conserve
l'échec initial de la sonde ; cette réserve formelle reste explicite.

Les suites finales du coordinateur sont entièrement passantes : Windows
2251 réussites/41 ignorés, Linux 2272 réussites/20 ignorés. Le dernier ajustement
donne la priorité à l'explication `root_tainted` lorsqu'une racine distante
rend également le chemin ambigu ; toutes les raisons secondaires sont
conservées. Les tests existants de refus de garde vérifient ce contrat.
