# LegacyGuard V1.4 — Comprendre les dépendances non interrogées

## Périmètre exact

Chaque nouveau scan stocke le nombre de composants de l'inventaire CycloneDX et le nombre ayant reçu des réponses OSV complètes. La V1.4 ajoute pour chaque **entrée non interrogée** un motif technique, son index dans l'inventaire importé et une action indicative.

L'analyseur en ligne interroge uniquement les coordonnées de dépendances Maven valides, jusqu'à 1 000 entrées par scan. Il ne consulte pas le code, n'exécute pas de build et ne déduit pas la sécurité d'une application.

| Code | Signification | Action |
| --- | --- | --- |
| MISSING_COORDINATES | groupId / artifactId incomplets | Corriger la génération du SBOM Maven. |
| MISSING_VERSION | Version absente | Régénérer à partir des dépendances résolues. |
| UNSUPPORTED_ECOSYSTEM | Dépendance non-Maven | Utiliser un contrôle adapté à son écosystème. |
| QUERY_LIMIT | Au-delà de 1 000 requêtes | Réduire le périmètre et vérifier les entrées restantes. |
| OSV_REQUEST_FAILED | Réponse indisponible | Vérifier le réseau et relancer. |
| OSV_INVALID_RESPONSE | Réponse OSV inexploitable | Vérifier l'intégration ou réessayer. |
| OSV_PAGINATION_LIMIT | Séquence paginée inachevée après 4 pages | Compléter manuellement / limiter le périmètre. |
| NOT_ATTEMPTED_AFTER_FAILURE | L'analyse a été interrompue en cours de batch | Relancer après correction de l'erreur. |
| NOT_REQUESTED | Option de recherche OSV désactivée | Relancer en activant OSV (coordonnées Maven envoyées en ligne). |

**Important :** le statut `PARTIAL` reste possible avec 100 % des recherches achevées si les détails d'un avis OSV n'ont pas été enrichis. Ces erreurs de détail sont documentées dans les avertissements du scan, **pas** comme une recherche de dépendance manquante.

## Rapport et export

Le détail affiche 100 lignes au maximum pour rester lisible. Le lien **Dépendances non interrogées CSV** télécharge toutes les lignes ; les champs sont échappés pour ne pas devenir des formules de tableur. Le rapport HTML imprimable présente 100 lignes et indique la présence d'éventuelles lignes restantes dans le CSV.

Les rapports créés avant V1.4 n'ont jamais stocké les motifs individuels. L'interface mentionne **Motifs indisponibles** plutôt que de les calculer artificiellement. Les anciens scans ne sont ni modifiés ni réanalysés.

## Vérification locale

Depuis un clone de confiance de LegacyGuard :

```powershell
cd "$HOME\legacyguard"
git status
git pull --ff-only origin main
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

Ouvrir http://127.0.0.1:8080 (ne jamais publier le service sur Internet). Importer `samples/demo-sbom.json` sans cocher OSV : le nouveau rapport doit indiquer 0/5 et cinq motifs `NOT_REQUESTED`, puis proposer le CSV. Le même fichier avec OSV activé déclenche des vérifications en ligne, dont le résultat dépend de la disponibilité du service et des données OSV.

Exécuter `bash ./test.sh` dans un environnement de développement Java 21 / Node. Les tests simulent sans accès Internet des réponses complètes, des erreurs HTTP, une réponse malformée, la pagination partielle, un PURL non Maven, des coordonnées manquantes et une limite de 1000 requêtes.

## Limites de sécurité

La couverture mesure les réponses OSV du sous-ensemble déclaré dans le SBOM, non l'exhaustivité des dépendances réellement utilisées. Les composants non-Maven demandent un autre analyseur. Les fiches OSV peuvent évoluer et la portée des failles dépend du code et de sa configuration. **Aucune conclusion sur la sécurité, l'exploitabilité ou la compatibilité des correctifs ne peut être tirée de ces seuls compteurs.**

LegacyGuard reste un **prototype strictement local** (127.0.0.1), non adapté aux dépôts clients arbitraires ni à une mise en ligne SaaS.
