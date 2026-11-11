# Attribution exacte et attestations authentifiées

## Mesurer l'attribution, séparément des anciens scores

`belief localize` compare des AuditCases complets à un oracle distinct
`belief.localization_oracle.v2`. Il ne réévalue aucun ancien résultat et ne
mesure pas l'exploitabilité. Les annotations sont écrites et leur empreinte
est figée avant l'analyse concernée. Les anciennes projections qui ont perdu
les extrémités structurées ne sont pas comparables.

Exemple de structure d'oracle (les valeurs de position sont à annoter sur la
source réellement épinglée, et les empreintes ci-dessous sont illustratives) :

```json
{
  "schema_version": "belief.localization_oracle.v2",
  "annotations": [{
    "path": "app/views.py",
    "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "function_qualname": "handle",
    "sink": {"line": 3, "column": 11, "canonical_api": "builtins.open",
             "operand_role": "path", "path_operation": "read"},
    "source": {"line": 2, "column": 11, "expression": "request.args['path']",
               "source_type": "user_input"}
  }]
}
```

```console
belief localize --oracle oracle-v2.json --audit audit-complet.json --source-root ./source-epinglee --output attribution-v2.json
```

`--audit` est facultatif. Sans cet argument, les cas proviennent directement
de l'analyse des octets épinglés. Avec un audit importé, chaque chemin positif
doit être retrouvé par la même analyse locale ; déclarer des arêtes dans un
fichier retouché ne suffit pas. L'empreinte de cet audit et le digest des
chemins réanalysés font partie de la sortie.

Les colonnes sont les décalages AST Python en octets UTF-8, base zéro. La
colonne du sink désigne l'appel ; son rôle distingue les arguments d'une même
API. Le chemin, sa casse, l'empreinte, la fonction, la position de l'appel,
l'API, le rôle, l'opération et la source doivent correspondre exactement.
Une ligne `def` seule ne suffit pas. Les chemins ambigus, tronqués ou
déconnectés restent dans le dénominateur, sans attribution positive. Les
origines multiples sont conservées et marquées ambiguës ; aucune garantie
d'une composante n'est transférée à une autre. Les noms de fonctions
redéfinis restent ambigus. Les wrappers, sources de frameworks et types
interprocéduraux non modélisés restent des limites de couverture.

`localized_exact` signifie seulement que l'opération statique a été attribuée
exactement. Les statuts de triage et les gardes sont conservés séparément ;
aucune preuve dynamique n'est créée. Le fichier de sortie est créé une seule
fois ; une répétition identique est permise, un remplacement différent refusé.

## Signer et vérifier une déclaration

Installer l'option dans l'environnement existant :

```console
python -m pip install -e ".[attestation]"
belief attest sign --statement statement.unsigned.json --private-key cle-operateur.pem --output statement.dsse.json
belief attest verify --envelope statement.dsse.json --trusted-key cle-publique-approuvee.pem --expectations attentes-independantes.json
```

L'opérateur fournit sa clé Ed25519 privée au format PEM PKCS8 non chiffré au
signataire local. Aucune clé n'est générée, choisie ou publiée automatiquement.
Le vérificateur reçoit la clé publique PEM et les attentes par un canal
indépendant de l'enveloppe. Il ne fait confiance à aucun `keyid` ni à une clé
contenue dans le document reçu.

```json
{
  "schema_version": "belief.statement_expectation.v1",
  "statement_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "subject_name": "sujet-epingle",
  "subject_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "verifier_id": "urn:belief:verificateur-approuve",
  "policies": [{"uri": "urn:belief:politique-approuvee",
                "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}]
}
```

L'empreinte du statement porte sur les octets sérialisés signés, obtenus de
l'autorité attendue. Elle épingle aussi le contenu de l'extension BELIEF et
la génération acceptée : un ancien statement différent est refusé. La
révocation et la mise à jour de ces attentes restent une décision opérateur.
La vérification est un profil strict SVR v0.2 à un seul sujet, avec au moins
une signature Ed25519 valide parmi les clés approuvées ; aucun seuil de
plusieurs signataires, certificat ou service de transparence n'est revendiqué.

Une signature valide authentifie les octets et leur émetteur. La sortie
`proof_authority_granted: false` indique qu'elle n'a aucun effet sur le ledger
ou le niveau de preuve BELIEF. Les contrôles de sujet, de politique et de
preuve restent distincts. Une déclaration mensongère signée reste une
déclaration mensongère signée.

Le format applique l'encodage préauthentifié du
[protocole DSSE](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md)
et le format [in-toto Statement v1](https://in-toto.io/Statement/v1).

## Rejouer le pilote existant sans écrire

```console
python -I scripts/run_real_source_validation.py replay --installed --read-only --output out/functional-readiness/mistune --expected-pins-sha256 EMPREINTE_DE_CONFIANCE_EXISTANTE
```

`--installed` utilise le paquet installé ; `--read-only` conserve les artefacts
déjà enregistrés, y compris les temporaires. Le lecteur exige la génération
épinglée, ne crée pas de stockage ni de verrou fichier, et refuse une
transaction en attente au lieu de la récupérer. Ce rejeu recharge les preuves et leurs attaches depuis le
ledger, dans un nouveau processus, sans exécuter de cible ou de conteneur.
Il confirme le pilote connu, sans démontrer une découverte prospective.
