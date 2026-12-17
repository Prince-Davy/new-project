# LegacyGuard V1.5 — concordance de l'inventaire Maven ↔ CycloneDX

## Pourquoi cette fonctionnalité ?

Le diagnostic Maven V0.6 rapproche déjà des coordonnées et des versions, mais ne donnait pas une lecture simple des **écarts dans les deux sens** : dépendances présentes dans le fichier `dependency:tree` mais pas dans le SBOM, différences de versions, et entrées du SBOM qui ne correspondent pas aux versions résolues dans l'arbre Maven.

La V1.5 ajoute un panneau « Concordance de l'inventaire Maven ↔ SBOM ». Il utilise uniquement les **fichiers fournis volontairement** par l'utilisateur. LegacyGuard ne déclenche aucun plugin Maven et ne lit pas de dépôt source.

## Prérequis

Sur un projet Maven **de confiance et dont l'analyse est autorisée**, depuis le module et la révision concernés, générer :

```powershell
.\mvnw.cmd -B org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom "-DoutputFormat=json"
.\mvnw.cmd -B org.apache.maven.plugins:maven-dependency-plugin:3.9.0:tree "-DoutputType=json" "-DoutputFile=target/dependency-tree.json"
.\mvnw.cmd -B org.apache.maven.plugins:maven-help-plugin:3.5.2:effective-pom "-Doutput=target/effective-pom.xml"
```

**Attention :** générer ces artefacts exécute des plugins Maven et potentiellement du code du projet. Ne le faites pas sur un dépôt non fiable hors d'un environnement d'isolation adapté. Évitez les projets privés sans autorisation et ne transmettez pas de secrets.

1. Importer `target/bom.json` dans **Nouvelle analyse** (la recherche OSV est facultative).
2. Ouvrir le rapport, section **Diagnostic Maven V0.6 / V1.5**.
3. Importer `target/dependency-tree.json` et, facultativement, `target/effective-pom.xml`.
4. Lire **Concordance de l'inventaire Maven ↔ SBOM · V1.5**, examiner les écarts et vérifier les profils, modules, scopes et dates de génération avant toute interprétation.

## Démonstration hors ligne (sans Maven)

Importer `samples/graph-demo-sbom.json`, puis `samples/maven-demo-tree.json` et `samples/maven-demo-effective-pom.xml`.

Résultat attendu dans la réconciliation V1.5 :

| Mesure | Valeur |
| --- | ---: |
| Dépendances distinctes dans l'arbre Maven fourni | 5 |
| Entrées Maven distinctes dans le SBOM | 5 |
| Correspondances exactes | 3 |
| Présentes dans l'arbre mais absentes du SBOM | 1 |
| Divergence de version dans l'arbre | 1 |
| Entrées du SBOM non retrouvées dans l'arbre | 2 |

**Les deux entrées du SBOM non retrouvées** comprennent les versions du composant `example:serializer` qui diffèrent de la version résolue. Ce ne sont pas forcément deux anomalies indépendantes : les compteurs présentent des vues complémentaires.

## Signification des états

- `GAPS_FOUND` : différences de coordonnées ou de versions observées **entre les deux fichiers soumis**. Vérifier origine, scope et date.
- `CONTEXT_REVIEW` : aucune différence dans les coordonnées comparables, mais contexte ambigu ou données incomplètes ; ou aucune entrée exploitable.
- `NO_GAPS_OBSERVED` : pas d'écart de coordonnées/version observé entre les inventaires Maven comparables, dans les limites du périmètre fourni. **Ce n'est pas une validation complète du build.**

Le panneau signale séparément les PURL absents (comparaison Maven **présumée** à partir de groupId/artifactId), les composants explicitement non-Maven exclus, les coordonnées/versions incomplètes et le nombre d'entrées de scopes `test`, `provided` ou `system`.

Les noms de projet SBOM et Maven peuvent correspondre sans prouver que les artefacts viennent de la même révision. À l'inverse, leurs noms peuvent différer légitimement dans un contexte multi-module. Le statut d'identité `REVIEW` demande une revue humaine, pas un rejet automatique.

## Stockage et limites

- Le résultat de réconciliation est dérivé à la demande puis stocké dans le diagnostic Maven local associé au rapport.
- Le POM effectif brut n'est **pas** stocké.
- Les statistiques couvrent jusqu'à 10 000 nœuds Maven acceptés par l'analyseur, sous la limite d'import globale.
- L'aperçu V1.5 conserve au maximum **120 anomalies**, dont **60 affichées** à l'écran ; les totaux portent sur toutes les entrées traitées. Pour chaque anomalie, les versions SBOM détaillées sont limitées à **8** et le nombre de variantes supplémentaires reste indiqué. Ne considérez pas cet aperçu comme un export exhaustif des anomalies.
- Les anciens diagnostics Maven V0.6 demeurent lisibles, avec l'indication « Réconciliation V1.5 indisponible » tant que leurs preuves ne sont pas réimportées.
- Les résultats n'établissent ni provenance cryptographiquement attestée, ni exactitude de l'arbre Maven fourni, ni complétude d'un SBOM multi-module, ni absence de vulnérabilités, ni compatibilité d'une mise à jour.

## Tests

`bash ./test.sh` (Java 21 et Node.js) couvre les correspondances exactes, absences dans les deux sens, versions divergentes, PURL absents, écosystèmes exclus, nom de module différent, plafonnement de l'aperçu, persistence API et protection des données HTML.

Le pipeline GitHub **Real-world PetClinic smoke test** vérifie en outre la réconciliation sur un projet public épinglé par commit, sans autoriser l'exécution de projets clients arbitraires.

## Documentation Maven

- [Maven Dependency Plugin — dependency:tree](https://maven.apache.org/plugins/maven-dependency-plugin/tree-mojo.html)
- [Maven Help Plugin — effective-pom](https://maven.apache.org/plugins/maven-help-plugin/effective-pom-mojo.html)
