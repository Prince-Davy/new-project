# Rapports réels pour le lot 1B (tests P6, P8, P10)

Rapports produits par les JAR publiés ou construits, non retouchés, à partir des SBOM publics du dépôt
(`samples/demo-sbom.json`, `samples/graph-demo-sbom.json`) et des preuves Maven de démonstration
(`samples/maven-demo-tree.json`, `samples/maven-demo-effective-pom.xml`). Aucun projet client, aucun secret,
aucun chemin local.

| Dossier | Produit par | Contenu |
|---|---|---|
| `v2.3.2/` | JAR de la version publiée `v2.3.2` (SHA-256 `2c2c2ed3…2500`) | 2 rapports analysés en ligne (CHECKED, dont 23 avis), 2 hors ligne (NOT_CHECKED), preuves Maven de 2 rapports |
| `lot1/` | JAR standard construit depuis `main` (`7e8f7d2`, lot 1) | 4 rapports en ligne (CHECKED, deux passes successives), 2 rapports incomplets (PARTIAL, OSV injoignable), preuves Maven de 3 rapports |

`scans/` et `maven-evidence/` reproduisent le dossier de données de LegacyGuard (`LEGACYGUARD_DATA_DIR` et son
voisin `maven-evidence`). Les tests copient ces fichiers dans un dossier temporaire et vérifient qu'aucun n'est
réécrit.
