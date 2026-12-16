# LegacyGuard V0.5 — Graphe déclaré de dépendances CycloneDX

## Fonctionnement effectif

V0.5 lit les relations **CycloneDX JSON 1.x** `dependencies[]`, `ref`, `dependsOn[]` et les identifiants `bom-ref` des composants. Elle conserve le graphe dans le rapport local afin de le retrouver après redémarrage.

- **Directe déclarée** (`DIRECT_DECLARED`) : un composant est listé directement dans `dependsOn` de la racine `metadata.component` identifiée par son `bom-ref` (ou son `purl` si cette référence est utilisée dans le graphe).
- **Transitive déclarée** (`TRANSITIVE_DECLARED`) : un composant est atteignable depuis la racine, mais pas par une arête directe.
- **Non classée** (`UNCLASSIFIED`) : impossible de montrer un chemin depuis la racine déclarée ; ne signifie ni inutilisée ni inutile.
- **Multiples versions** : une même coordonnée `group:artifact` apparaît avec plusieurs versions dans l'inventaire. Il s'agit d'un signal à examiner, **pas d'une preuve de conflit de résolution Maven**, d'un échec du build ou d'une coexistence à l'exécution.
- **Impact indicatif d'une mise à jour** : pour chaque fiche de remédiation, classe le composant identifié, indique les parents immédiats dans le graphe et un exemple de chemin depuis la racine. Aucune résolution Maven cible n'est effectuée.

Le calcul est borné et tolère les cycles sans récursion non contrôlée. Les références manquantes sont signalées ; les `dependsOn` dupliqués ne sont pas comptés plusieurs fois.

## Statuts et limites

| Statut | Interprétation |
|---|---|
| `DECLARED_GRAPH` | Une racine et un graphe déclaré ont été trouvés, sans référence manquante ni composant non classé. Cela ne prouve pas l'exhaustivité réelle du build. |
| `PARTIAL_GRAPH` | Un graphe exploitable existe, mais des références sont manquantes ou des composants ne sont pas atteignables depuis la racine. |
| `UNAVAILABLE` | La section `dependencies` est absente, la racine ne peut pas être identifiée ou aucune relation de cette racine n'est déclarée. |

Un SBOM CycloneDX n'indique **pas de manière fiable** quel parent POM, BOM importé ou bloc `dependencyManagement` a sélectionné une version Maven. LegacyGuard retourne donc `bomManagement=NOT_DETERMINABLE_FROM_SBOM`. Le graphe représente une déclaration de dépendances, **pas** un graphe d'appels de code, la reachability d'une CVE, la résolution de versions d'un build avec profils spécifiques, ni la compatibilité d'une mise à jour.

Pour établir l'origine et la compatibilité réelles, faire dans un environnement autorisé et isolé : `mvn help:effective-pom`, `mvn dependency:tree` et résolution complète sous les profils/JDK/scopes applicables, puis build et tests. Ne jamais exécuter des Maven plugins provenant de sources inconnues sur une machine de travail sans autorisation.

## API et rapports

- `GET /api/v1/scans/{id}/dependencies` : état, statistiques, composants classés, chemins exemples et versions multiples.
- `GET /api/v1/scans/{id}/dependencies.csv` : export CSV de **tous** les composants classés avec protection contre les formules CSV.
- `GET /api/v1/scans/{id}` : conserve `dependencyGraph` et expose `dependencyAnalysis`.
- Les fiches `remediationPlan.plans[]` incluent `dependencyImpact`, avec `compatibility=NOT_VERIFIED`.
- Le rapport HTML imprimable présente les statistiques et les **150 premiers** composants ; le tableau de bord présente les **100 premiers**. Le CSV n'est pas tronqué par ces plafonds d'affichage.

L'import reste limité à **2 Mio de JSON**, 10 000 composants de la nomenclature, et au plus 50 000 arêtes de dépendance déclarées. Aucune connexion externe n'est nécessaire pour lire le graphe. Les requêtes OSV restent facultatives et explicites.

## Reproduction locale

Un exemple représentatif est fourni dans `samples/graph-demo-sbom.json`. Pour un rapport local :

```powershell
cd "$HOME\legacyguard"
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

Dans le navigateur `http://127.0.0.1:8080`, importer le fichier exemple et consulter **Graphe Maven V0.5**. L'absence de vulnérabilité dans cet import *hors ligne* n'est pas une analyse de sécurité.

Pour un projet Maven de confiance (ex. Spring PetClinic), depuis le dossier du projet :

```powershell
.\mvnw.cmd -B org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom "-DoutputFormat=json"
```

Importer `target/bom.json` et vérifier que le statut du graphe est disponible. La CI `.github/workflows/petclinic-smoke.yml` vérifie le graphe sur une révision épinglée de PetClinic.

## Prochaine étape : véritable résolution Maven

Importer séparément la sortie vérifiée de `dependency:tree` et de `effective-pom`, faire correspondre les scopes/profils/modules et les dépendances gérées par BOM, vérifier l'existence des artefacts cibles, puis **proposer** des modifications contrôlées avant compilation et tests dans un worker isolé. Aucune modification automatisée de POM, de dépôts clients ou de branches n'est réalisée en V0.5.