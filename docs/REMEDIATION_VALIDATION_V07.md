# LegacyGuard V0.7 — Preuve de validation d'une mise à jour en copie isolée

## Ce qui fonctionne

Un workflow GitHub Actions exécuté sur un **runner GitHub-hosted éphémère** compare deux copies indépendantes d'un **dépôt public autorisé, épinglé par SHA** : Spring PetClinic au commit `9a5d50cf5343558e12b528f7299af8698fb753fc` (juin 2026). Dans cette révision, le POM déclare `org.webjars.npm:bootstrap` version `5.3.8` via la propriété `webjars-bootstrap.version`.

1. La copie **baseline** reste inchangée.
2. La copie **candidate** reçoit un remplacement **strictement autorisé et contrôlé** de `5.3.8` par `5.3.9` dans sa propriété POM (patch textuel minimal, jamais un `mvn versions:use-latest` non borné).
3. Maven compile et exécute un sous-ensemble déclaré de tests unitaires dans **chaque** copie. Les échecs restent visibles et font échouer le contrôle final.
4. CycloneDX génère deux SBOM réels. Le script compare le composant modifié, les coordonnées restantes et les rapports Surefire ; un JSON contenant les preuves est conservé.
5. OSV est interrogé **uniquement pour les deux versions de cette coordonnée publique**, avec limites de délai/taille ; un échec réseau rend le contrôle OSV **INCONCLUSIVE** sans masquer les résultats de compilation.
6. Le workflow conserve `remediation-validation.json`, les SBOM, la modification POM, les logs de build et les résultats des tests pendant 7 jours.

**Ce changement de Bootstrap est une démonstration de modernisation, pas une remédiation CVE démontrée.** Le rapport distingue le succès des builds/tests du périmètre et des limites d'OSV. Il n'affirme jamais que l'application est sécurisée, compatible sur tous les environnements, ni qu'une vulnérabilité a été corrigée.

## Sécurité et limites

- Workflow déclenché par un push autorisé sur les fichiers du pipeline, ou manuellement via **Actions > Pinned PetClinic remediation validation V0.7 > Run workflow**. Aucun déclenchement via `pull_request_target`, commentaires ou dépôt fourni dynamiquement.
- `permissions: contents: read`, `persist-credentials: false` sur les trois checkouts ; aucun secret de déploiement. Aucune modification du dépôt source distant, aucune PR automatique, aucun déploiement, et aucune commande Maven exécutée par l'application LegacyGuard locale.
- Maven et les plugins **exécutent du code du projet** sur le runner : c'est une exécution contrôlée sur un commit public connu, **pas** un conteneur sandbox durci adapté à des projets clients non fiables. Pour un futur SaaS, prévoir des workers dédiés, une isolation conteneur/VM, quotas CPU/mémoire, réseau sortant limité, politique de secrets, suppression des données et piste d'audit.
- Le workflow vérifie une seule propriété et une seule famille de dépendances ; il ne valide pas les conflits BOM, les tests de bout en bout, le comportement en production, la reachability des vulnérabilités, ni l'ensemble du parc d'applications.
- Les appels OSV transmettent uniquement des coordonnées de package et versions ; les SBOM et logs restent dans les artefacts du dépôt public GitHub (attention à ne pas y exécuter des projets privés).
- Tout échec de tests ou incohérence d'inventaire fait échouer le contrôle final ; les artefacts sont néanmoins produits pour analyse.

## Commandes de validation locale (sans exécuter Maven)

Depuis LegacyGuard :

```powershell
python -m unittest discover -s tests -p test_remediation_pipeline.py -v
```

Les tests Python de V0.7 utilisent uniquement la bibliothèque standard, des POM et SBOM synthétiques en répertoire temporaire ; aucun accès réseau ni aucune écriture dans les projets existants.

## Prochaine étape

Après revue des résultats de PetClinic, proposer un format de demande de correction validée par l'utilisateur, puis une exécution en worker VM/conteneur durci avec réseau limité, sans secrets et sans écriture sur le dépôt client. **Ne pas accepter de chemins, d'URL de dépôt ou de commandes arbitraires dans le workflow actuel.**