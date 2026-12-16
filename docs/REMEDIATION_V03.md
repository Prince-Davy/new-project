# LegacyGuard V0.3 — Moteur de remédiation (local)

## Objectif

Transformer les correspondances OSV d'un SBOM Maven en **fiches de travail** par composant/version affecté : priorité indicative, références des avis, pistes `fixed` issues des fiches OSV, nature *approximative* du changement et liste des validations requises.

**Aucune piste ne constitue une recommandation de mise en production.** Aucune version n'est déclarée corrigée, testée, compatible ou approuvée. Le code d'une application analysée n'est jamais modifié.

## Chaîne de traitement

1. Import CycloneDX (2 MiB maximum) puis contrôle OSV facultatif (coordonnées Maven publiques seulement).
2. Enrichissement des avis OSV : ID, alias, sévérité déclarée, `affected[].ranges[].events[].fixed` pour le package correspondant.
3. Regroupement **par `group:artifact` et version installée exacte** ; exclusion des événements de correction associés à un autre package.
4. Filtrage des pistes : versions numériques simples supérieures à la version installée, sans qualifier SNAPSHOT/RC/alpha ; aucune rétrogradation suggérée.
5. Tri heuristique des pistes par proximité apparente (patch / mineur / majeur), puis par version numérique décroissante ; **ce tri ne constitue pas un calcul de couverture de vulnérabilités**.
6. Production d'une checklist de remédiation et d'un export CSV sûr pour les tableurs.

La classification patch/mineur/majeur repose sur des segments numériques ; elle **n'implémente pas** l'algorithme complet de version Maven, les règles de compatibilité des bibliothèques ni les relations entre BOM. Une version *fixed* fournie pour **un avis** ne prouve pas qu'elle couvre les **autres avis**.

## API et interface

| Route | Résultat |
|---|---|
| `GET /api/v1/scans/{id}` | Contient `remediationPlan` en plus des champs V0.2 |
| `GET /api/v1/scans/{id}/remediations` | Plan JSON de travail |
| `GET /api/v1/scans/{id}/remediations.csv` | Export CSV de synthèse par dépendance |
| `GET /api/v1/scans/{id}/report` | Rapport HTML avec nouvelle section remédiation |

Le tableau de bord affiche les fiches par dépendance, les candidats issus de la source, la priorité et les étapes de validation. Les historiques V0.1/V0.2 sont lisibles ; les anciens avis non enrichis restent marqués comme incomplets.

### Exemple de processus opérationnel

1. Qualifier l'usage réel de la bibliothèque, l'exposition externe, les CVE et les scénarios d'exploitation.
2. Identifier si la dépendance est directe, transitive ou gérée par un BOM (`mvn dependency:tree`).
3. Rechercher une version cible *réellement publiée*, officiellement maintenue, compatible avec les dépendances liées et ne correspondant pas à une préversion.
4. Interroger à nouveau les bases OSV pour **la version cible**, examiner les avis nouveaux ou non résolus ; vérifier si un avis a été retiré ou modifié.
5. Proposer le changement dans une branche isolée avec revue humaine. Ne pas exécuter des projets inconnus hors sandbox.
6. Exécuter compilation, tests unitaires/d'intégration, tests de sécurité et parcours fonctionnels.
7. Régénérer le SBOM, rescanner et comparer ; produire des preuves et faire approuver la modification.

## Sémantique du résultat

- `status = NOT_CHECKED` : aucun plan de vulnérabilités ; `0` avis signifie **pas de contrôle**, pas absence de défaut.
- `status = PARTIAL` : plans éventuellement disponibles mais couverture OSV incomplète.
- `evidenceStatus = INCOMPLETE_METADATA` : au moins un avis n'est pas enrichi ou ne fournit pas de version `fixed`.
- `evidenceStatus = COMPLETE_METADATA` : les avis de ce groupe affichent des métadonnées de correction ; **cela ne signifie pas que l'univers des avis OSV est complet**.
- `verification = NOT_TESTED`, `validatedRemediations = 0` : aucune suggestion validée par des tests ni un nouveau scan.
- `candidateHint` : version citée par OSV retenue par une heuristique de proximité de changement ; **pas** une preuve de correction globale, de compatibilité ni une version à déployer.

## Ce qui reste à développer pour une correction automatisée fiable

- Résolution Maven complète, scopes, BOM, versions effectives et graphes de transitivité.
- Résolution et recherche de releases dans des registries fiables, comparateur Maven complet et préreleases.
- Validation par un **nouveau contrôle OSV** pour chaque candidat, sur l'ensemble du graphe de dépendances.
- Analyse d'utilisation/reachability, CVSS/EPSS/KEV avec provenance, acceptation des risques par un humain.
- Génération de branches/PR isolées et revues, exécution de tests dans un worker sécurisé.
- Authentification, stockage chiffré, audit trail et multi-tenant avant toute exposition réseau.