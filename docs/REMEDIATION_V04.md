# LegacyGuard V0.4 — Validation OSV ciblée, sans modification de code

## But

Une fiche V0.3 présente des **versions candidates** issues des événements `fixed` des avis OSV. V0.4 ajoute un contrôle manuel, **à la demande**, qui interroge OSV sur **la version candidate elle-même**, au lieu d'inférer qu'un avis qui la cite serait corrigé.

Cela reste un contrôle de **métadonnées OSV** sur une seule coordonnée Maven. Le programme ne résout pas la version dans un registre Maven, ne calcule pas le graphe effectif du projet, ne détecte pas les dépendances transitives introduites, ne lance aucun build et n'applique aucune modification.

## Parcours

1. Importer un SBOM CycloneDX JSON et activer le contrôle OSV, idéalement avec `status=CHECKED`.
2. Ouvrir un rapport et sa section **Moteur de remédiation V0.4**.
3. Choisir une dépendance et cliquer sur **Contrôler cette version sur OSV** sous une version candidate.
4. Le serveur limite cette demande au composant/version proposé dans la fiche : pas de requête libre vers une autre cible.
5. OSV reçoit une requête `querybatch` avec `ecosystem=Maven`, `group:artifact` et la version candidate ; les identifiants sont récupérés avec pagination bornée, sans téléchargement d'artefacts ni code source.
6. Le résultat apparaît sous la version candidate. Il n'est pas conservé dans les scans (le temps, les données OSV et les résultats peuvent changer).

## API

`POST /api/v1/scans/{scanId}/verify-candidate`

```json
{
  "component": "org.apache.logging.log4j:log4j-core",
  "currentVersion": "2.14.1",
  "candidateVersion": "2.25.4"
}
```

- Content-Type `application/json`, corps maximum **2 Kio**.
- Un seul composant/package connu du rapport et version candidate déjà approuvée **pour interrogation** par la fiche V0.3 (non approuvée pour déploiement).
- Retour JSON avec `verdict`, `matchingAdvisoryIds`, `originalMatchesStillPresent`, `otherMatchingAdvisories`, `checkedAt`, `compatibility=NOT_TESTED`, `automatedChanges=false` et une notice de sécurité.
- HTTP 400 si la cible n'est pas proposée, 415 si Content-Type différent, 413 si taille excessive, 404 si rapport inexistant.

## Interprétation

| Verdict | Sens strict | Action |
|---|---|---|
| `OSV_MATCHES_FOUND` | OSV associe encore un ou plusieurs avis à ce paquet/version. | Examiner les avis persistants et nouveaux, ne pas considérer la version comme corrigée. |
| `NO_OSV_MATCHES` | OSV n'a retourné aucun avis pour **ce paquet/version** dans les limites de la requête. | Pas une validation de sécurité ; vérifier BOM, transitives, existence de l'artefact, tests, reachability et rescanner un SBOM cible. |
| `INCONCLUSIVE` | Couverture initiale ou nouvelle insuffisante, OSV inaccessible ou coordonnées Maven impossibles à établir. | Ne tirer aucune conclusion positive et réessayer après diagnostic. |

Une ID OSV ancienne absente du retour **ne prouve pas** que la faille est corrigée : les données et alias peuvent évoluer. Les autres avis OSV ne sont pas automatiquement synonymes d'exploitabilité.

## Pour valider réellement un correctif (prochaine phase)

- Résoudre le POM parent, le BOM, les dépendances directes/transitives et les profils Maven actifs, avec permissions explicites.
- Confirmer l'existence de chaque artefact dans une source de confiance, les signatures et sa compatibilité selon les notes officielles.
- Proposer un diff sur une branche, **avec revue humaine**, sans exécuter des scripts inconnus sur la machine utilisateur.
- Exécuter compilation, tests unitaires/d'intégration, SAST et tests fonctionnels dans un environnement isolé.
- Régénérer un CycloneDX SBOM **effectif** et comparer les résultats OSV du graphe complet, avec conservation des preuves et approbation.

Ne jamais exposer le serveur V0.4 à Internet : aucune authentification, chiffrement serveur ou isolation client n'a encore été implémenté.