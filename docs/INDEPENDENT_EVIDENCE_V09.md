# LegacyGuard V0.9 — Vérification indépendante des preuves (démo publique)

## Objectif

V0.8 compile et teste un commit public **épinglé** de Spring PetClinic, compare les SBOM et rejoue les tests dans Docker hors ligne. V0.9 ajoute une **étape indépendante sur un second runner GitHub-hébergé** qui **n'exécute ni Maven, ni Docker, ni le code de PetClinic**. Elle ne reçoit qu'une sélection bornée d'artefacts de l'exécution précédente, et refuse les données non conformes à notre scénario public autorisé.

La V0.9 ne remplace pas un service de workers isolés pour dépôts clients : elle améliore l'intégrité, le contrôle d'admission et l'audit d'un cas public connu.

## Séquence de contrôle

1. Lancement par `push` sur les scripts du pipeline de ce dépôt, **uniquement pour le projet public épinglé**, ou par `workflow_dispatch` manuel avec la phrase exacte `APPROVE_PINNED_PUBLIC_PETCLINIC`.
2. Premier job `validate` : compilation/tests, deux SBOM, comparaison des seules versions autorisées, replay Docker hors ligne et contrôles V0.8. Les échecs bloquent la suite.
3. Un manifeste contient SHA-256, tailles et chemins de tous les éléments de preuve retenus. Son SHA-256 est envoyé comme **sortie native du premier job**, séparément de l'archive téléchargée.
4. L'artefact du run courant `petclinic-v09-audit-bundle` est téléchargé sur un **autre runner GitHub-hébergé**. Le job `independent-audit` compare le SHA-256 du manifeste à la sortie du job précédent, puis les empreintes des fichiers, le contexte du workflow, la provenance et le projet admis, l'unique changement de version attendu, les comptes Surefire réels, le SBOM et les indicateurs du replay Docker.
5. Le job échoue au moindre écart ; son résultat est conservé dans `petclinic-v09-independent-verification/verification.json` avec un verdict explicite.

### Contrôles de rejet

- Source autre que `spring-projects/spring-petclinic`, SHA de source non épinglé, événement GitHub autre que les deux permis.
- `workflow_dispatch` sans phrase d'accusé de réception exacte ; **ce texte ne constitue pas une approbation indépendante**.
- Fichiers supplémentaires, manquants, symboliques, trop volumineux, hors périmètre, ou dont l'empreinte/longueur diverge.
- Manifeste modifié même lorsque ses entrées sont recalculées, car le SHA du premier job reste une comparaison distincte.
- Patch POM autre que `webjars-bootstrap.version` 5.3.8 → 5.3.9 ; divergence des deux SBOM par rapport à la version attendue ; preuves Surefire incohérentes avec les compteurs d'exécution.
- Verdict de replay Docker non-PASS, réseau autre que `none`, indicateurs de privilèges incompatibles, ou image sans empreinte SHA-256 pour l'exécution courante.

Le contrôle OSV reste **limité à une seule coordonnée publique**. Un résultat vide ne signifie pas une application sans vulnérabilité.

## Démarrer et récupérer les preuves

Sur GitHub : **Actions → Pinned PetClinic remediation validation V0.9 → Run workflow** ; saisissez `APPROVE_PINNED_PUBLIC_PETCLINIC`. Ce déclenchement ne peut sélectionner aucun dépôt ni aucune commande de build libre.

Le workflow produit trois artefacts selon l'état des contrôles : les preuves V0.8, l'archive de vérification V0.9 et le reçu indépendant. Aucun dépôt client ni aucune pull request de correction n'est modifié.

La CI exécute aussi les tests unitaires locaux :

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

## Limites explicites et prochaine barrière

- Les **deux jobs GitHub** reçoivent chacun un runner hébergé distinct, mais aucun contrôle dédié de l'hyperviseur, de l'isolement réseau au niveau VM, ou de l'attestation matérielle n'est démontré.
- Le premier job lance toujours Maven **sur l'hôte temporaire** pour un commit public connu avant de rejouer le test Docker sans réseau ; le code client inconnu reste **interdit**.
- Le code Python du vérificateur n'effectue aucune requête réseau ni build ; la machine GitHub conserve son réseau système, notamment pour le checkout et le téléchargement d'artefacts.
- Les SHA-256 et résultats GitHub Actions constituent une **vérification d'intégrité et de cohérence**, pas une signature cryptographique, une attestation indépendante de GitHub, ou une preuve que les actions exécutées étaient exemptes de compromission.
- Le texte d'accusé de réception `workflow_dispatch` n'est pas une revue humaine indépendante. La future version commerciale aura besoin d'un **environnement protégé avec reviewers, consentement explicite et audit de décisions**, sans déployer de secrets dans les workers.
- Les artefacts sont publics dans ce dépôt public : aucun code, secret ou SBOM client ne doit y être déposé.

**Étape réellement nécessaire avant le moindre projet client :** workers isolés par VM dédiées avec identité et réseau restreints, provisioning de caches hors code client, capacités de destruction vérifiées et contrôles de provenance/consentement, puis tests de sécurité offensifs.