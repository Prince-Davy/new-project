# LegacyGuard V1.8 — requêtes OSV regroupées et métriques vérifiables

## But

Limiter les requêtes redondantes sans perdre une seule ligne de couverture du SBOM original, puis afficher des mesures de fonctionnement réellement observées. Cette version ne prétend pas améliorer le risque ni garantir une accélération absolue.

## Regroupement

Les requêtes OSV Maven utilisent la paire **(groupId:artifactId, version)**. Deux composants CycloneDX de même groupe, artifactId et version peuvent différer par leur PURL, leurs qualifiers ou leurs métadonnées, mais conduire au même corps de requête OSV. V1.8 envoie cette recherche **une seule fois pendant ce scan** et réattribue le résultat à chaque index du SBOM concerné.

La couverture OSV continue donc à compter les **entrées individuelles du SBOM**. Exemple avec six entrées Maven dont deux décrivent exactement la même paire :

| Indicateur | Valeur |
| --- | ---: |
| Entrées du SBOM | 6 |
| Clés Maven/version distinctes | 5 |
| Entrées regroupées | 1 |
| Résultats de recherche complets si OSV répond | 6 |
| Appels querybatch si aucune pagination | 1 |

La limite de **1 000 clés distinctes** par scan reste en place. Si 1 001 clés sont présentes, la 1 001e n'est pas interrogée ; un duplicata de la première clé, même placé ensuite, reçoit néanmoins le résultat de sa requête réellement effectuée. L'absence de réponse, une pagination inachevée, un écosystème non pris en charge ou des coordonnées manquantes continuent de générer des motifs explicites dans le diagnostic V1.4.

Il n'y a **pas de cache persistant entre analyses**. Un nouveau scan fait de nouvelles recherches OSV pour tenir compte des mises à jour de la base. Les détails d'avis partagés entre plusieurs composants restent téléchargés au plus une fois par ID dans la même analyse, dans les limites déjà existantes.

## Nouvelles métriques

Chaque nouveau scan OSV en ligne contient `osvPerformance` :

- `uniqueEligible` : clés Maven/version distinctes éligibles dans le SBOM, **y compris celles au-delà de la limite** ;
- `reusedEntries` : entrées SBOM additionnelles regroupées sur une clé déjà présente ;
- `batchRequests` : tentatives HTTP de recherche OSV, y compris les pages supplémentaires et les tentatives en échec ;
- `detailRequests` : tentatives HTTP de récupération de fiches d'avis OSV, y compris les échecs ;
- `durationMillis` : durée observée côté moteur OSV, avec une horloge monotone, en millisecondes.

Un scan hors ligne ne fait pas de contrôle OSV : métriques **indisponibles**, et non zéro seconde. Les anciens scans dépourvus de ces champs restent lisibles. Des métriques corrompues dans un fichier de rapport sont traitées comme indisponibles et ne suppriment pas le rapport.

L'interface affiche les cinq mesures dans le détail du rapport. Le rapport HTML imprimable présente les mêmes données ; les métriques peuvent être consultées dans le JSON du rapport. Les valeurs sont des mesures locales ; elles varient selon le réseau, le fournisseur OSV, la pagination et le nombre d'avis. **Elles ne démontrent ni accélération garantie ni qualité de détection.**

## Tester sans envoyer de données externes

Depuis un clone local de confiance et avec Java 21 / Node.js :

```bash
bash ./test.sh
```

Le nouveau test `OsvPerformanceTests` utilise exclusivement un serveur HTTP de test sur `127.0.0.1`, et couvre :

- une paire Maven dupliquée (quatre entrées SBOM, deux recherches distinctes, un écosystème ignoré) ;
- la suppression de deux appels identiques et le téléchargement unique d'une fiche d'avis ;
- une erreur HTTP 503 : chaque entrée dupliquée reste classée **non interrogée**, jamais « vérifiée » ;
- une pagination : un appel par page et par clé distincte ;
- la limite des 1 000 clés, sans ignorer les doublons légitimes ;
- la persistance et l'affichage des statistiques et les anciens rapports sans mesures.

Dans l'interface, importer `samples/demo-sbom.json` avec la recherche OSV activée produira des compteurs d'appels réels. Cette option envoie les coordonnées des dépendances vers OSV ; utiliser uniquement un SBOM dont le traitement et la transmission sont autorisés. **Ne pas utiliser les données clients privées pendant l'évaluation de ce prototype.**

## Limites avant exploitation commerciale

Les requêtes restent séquentielles, avec bornes HTTP et sur les tailles de réponses déjà prévues. La V1.8 ne met pas en place de retries ou un cache inter-utilisateurs susceptibles d'accroître la charge OSV et les problèmes de confidentialité. Le suivi de débit, les réponses HTTP 429/503 et le respect documenté d'un éventuel `Retry-After` feront l'objet d'une étape séparée avec tests et limites contractuelles. Un diagnostic de dépendances n'atteste pas l'absence de failles applicatives ou une compatibilité de correctif.

Pour la qualité : contrôler la couverture, les motifs des non-interrogations, puis qualifier les avis et les correctifs sur un environnement autorisé.

## Référence

Documentation officielle de l'API OSV (querybatch et détails) : https://google.github.io/osv.dev/api/
