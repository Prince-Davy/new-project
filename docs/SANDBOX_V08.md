# LegacyGuard V0.8 — Contrôles d'exécution offline (preuve de concept)

## Objectif

V0.7 prouve la mise à jour d'une dépendance sur deux copies d'un projet public épinglé, avec compilation, tests et deux SBOM. La V0.8 ajoute un **second passage des tests du candidat dans un conteneur Docker à réseau désactivé**, après que les dépendances ont été obtenues au cours des tests V0.7 sur le runner GitHub hôte.

La V0.8 n'accepte **ni dépôt arbitraire, ni URL, ni commande libre, ni projet client**. L'application locale Java ne lance toujours aucun build.

## Garde-fous effectivement vérifiables

- Deux copies séparées d'une révision publique autorisée de `spring-projects/spring-petclinic`, SHA `9a5d50cf5343558e12b528f7299af8698fb753fc`.
- Patch POM autorisé : une seule propriété `webjars-bootstrap.version` 5.3.8 → 5.3.9. Toutes les autres variations de composants détectées dans le SBOM font échouer le contrôle V0.8.
- Docker : `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, processus non-root, quotas 2 CPU / 2 GiB / 256 PIDs, limite de temps de 180 secondes.
- `mvn -o` dans le conteneur pour interdire la résolution Maven via Internet. Le volume `~/.m2/repository` est monté pour l'accès aux dépendances déjà téléchargées, **sans `settings.xml` ni secret de déploiement**.
- Le conteneur reçoit seulement la copie candidate et le cache Maven. L'hôte GitHub peut joindre le réseau pour les étapes d'initialisation autorisées, pas le conteneur de revalidation.
- Une image Docker téléchargée par tag est lancée via son **ID SHA256 immuable pour l'exécution courante**, consigné dans le rapport. **Attention :** cela n'est pas un pin de digest de registre maintenu et revu à l'avance.
- Le verdict `OFFLINE_CONSTRAINED_REPLAY_PASS` exige un `docker run` terminé avec code 0 ; échec/absence/timeout rend la validation V0.8 non réussie. Rapports et logs conservés 7 jours dans les artefacts GitHub Actions.
- Le jeton GitHub ne reçoit que `contents:read` ; `persist-credentials:false`. Ni secret de déploiement, ni PR automatique, ni upload du code client.

## Limites de sécurité critiques

**Ce n'est pas un environnement d'exécution réellement durci pour des projets inconnus.** Un conteneur Docker partage le noyau de son hôte. Le projet public épinglé est également construit sur l'hôte lors du préchauffage des dépendances Maven : on ne peut donc pas transférer ce workflow à des dépôts non fiables.

Avant une utilisation client : VM éphémère dédiée par job, gestion de l'identité et du consentement, absence de secrets, réseau sortant limité durant le provisioning, cache de dépendances signé ou vérifié, aucune exécution Maven sur un hôte mutualisé, limites disque/temps, confinement LSM/seccomp vérifié, traces et rétention conformes, contrôles d'approbation et tests d'attaque sur sandbox.

La réussite des builds ne certifie pas la sécurité ni l'absence de vulnérabilités ; OSV reste un contrôle ponctuel d'une seule coordonnée de dépendance.

## Utilisation

Sur GitHub : **Actions → Pinned PetClinic remediation validation V0.8 → Run workflow** (si autorisé). Le workflow ne dépend pas de Docker installé sur ton ordinateur : il s'exécute sur un runner GitHub Actions Linux. L'interface LegacyGuard reste en 0.6.0 local.

Télécharger l'artefact `petclinic-v08-remediation-evidence`, puis inspecter `sandbox-validation.json`, `sandbox-build.log`, `remediation-validation.json`, la différence du POM, les SBOM et les rapports Surefire.

Tests unitaires déterministes, sans Docker ni connexion réseau :

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

La CI GitHub est l'unique validation de la vraie commande Docker dans cette version.