# LegacyGuard V1.0 — Revue locale des preuves publiques (lecture seule)

## Objectif et périmètre

La première intégration UI du pipeline GitHub est une **revue en lecture seule** des archives de preuves générées par V0.9. Le serveur local n'exécute **ni Java du projet, ni Maven, ni Docker, ni scripts contenus dans l'archive**. Aucune archive n'est conservée sur disque ou liée à un scan. Le tableau de bord permet de lire un ZIP de preuves issues **uniquement** du projet public épinglé `spring-projects/spring-petclinic`, SHA `9a5d50cf5343558e12b528f7299af8698fb753fc`.

La mention V1.0 correspond à la **version du tableau de bord et de l'import de preuves**, pas à une première version commerciale SaaS. Le serveur reste attaché à `127.0.0.1`, sans authentification ni multi-tenant, et ne doit pas être exposé au réseau.

## Tutoriel de test sur Windows

1. Ouvrir GitHub Actions dans `Prince-Davy/new-project` et choisir une exécution réussie de **Pinned PetClinic remediation validation V0.9** ; exemple réel : `https://github.com/Prince-Davy/new-project/actions/runs/50057068293`.
2. Télécharger l'artefact ZIP `petclinic-v09-audit-bundle` de cette même exécution. Ne pas choisir `petclinic-v08-remediation-evidence`, qui est un format différent.
3. Dans les logs de l'étape **Seal allowlisted public evidence with SHA256 manifest**, copier la valeur `V0.9 evidence manifest SHA256: ...` obtenue **hors de l'archive ZIP**. Pour le run d'exemple : `f5e1a5c0096cfc0cd1424317d98f3274a8b42ade811ae72f0eec937f09b131d1`.
4. Depuis PowerShell : `cd "$HOME\legacyguard"` ; `git status` ; `git pull --ff-only origin main` ; `powershell -ExecutionPolicy Bypass -File .\run.ps1`. Ouvrir `http://127.0.0.1:8080` et actualiser via `Ctrl+F5`.
5. Dans le nouveau bloc **Examiner les preuves du pipeline**, choisir le ZIP, coller l'empreinte externe, cocher l'autorisation **de lecture locale uniquement**, puis cliquer **Vérifier cette archive**.
6. Un contrôle positif rend `EVIDENCE_CONSISTENT_UNATTESTED` : projet public épinglé, SHA de l'archive contrôlé par son manifeste, comparaison 5.3.8→5.3.9, nombre de tests Surefire recalculé et replay Docker déclaré. Le résultat ne signifie ni correctif CVE, ni production-ready.

## API et limites de ressources

`POST /api/v1/evidence-review`, `Content-Type: application/zip`, en-tête `X-Manifest-SHA256` (64 caractères minuscules). Le corps binaire est borné à 2 Mio. Retour JSON. L'API rejette les origines étrangères lorsqu'un en-tête `Origin` est présent.

- Archive ZIP : au plus 33 entrées explicitement autorisées, chacune ≤2 Mio décompressés et ensemble ≤8 Mio ; doublons/chemins anormaux interdits ; aucune extraction sur disque.
- Manifeste V0.9 : 12 fichiers attendus dans la preuve connue, empreintes SHA-256 individuelles, chemins triés, contexte GitHub `push`/`workflow_dispatch`, SHA du projet épinglé, liste d'artefacts limitée.
- Rapports : contrôle de la mutation exacte du POM, du composant CycloneDX dans les deux SBOM et de l'absence de mutations supplémentaires, des compteurs Surefire recalculés à partir des XML (DTD/entités externes refusées), des drapeaux Docker et de l'état OSV.
- Le résultat ne contient ni code source, ni log complet, ni données d'un projet client. Il n'est pas persisté par l'API.

## Vérification de sécurité et ce qu'elle ne démontre PAS

Un SHA-256 est une **empreinte**, pas une signature. La valeur de référence **doit être obtenue indépendamment du ZIP**, idéalement via un workflow GitHub connu. Si un attaquant contrôle à la fois l'archive et l'empreinte saisie, ce contrôle ne constitue pas une attestation d'origine. Le statut de réussite est donc volontairement `EVIDENCE_CONSISTENT_UNATTESTED`.

Ce contrôle local n'approuve **aucune correction automatique**, **aucun déploiement** et **aucune utilisation de code client**. L'autorisation de lecture du formulaire est une confirmation UX, pas une autorisation juridique ou contractuelle. La future première utilisation client demande une identité et un consentement vérifiables, de l'isolation sur VM éphémère, l'absence de build exécuté sur hôte partagé, une politique d'accès réseau sortant, des quotas et une analyse de sécurité indépendante.

## Tests et critères de refus

`bash ./test.sh` : tests Java API/contrats, nouveaux tests de cohérence ZIP (y compris une archive synthétique qui passe), refus de modification, de suppression, d'empreinte erronée, d'archive décompressée trop grande et d'origine HTTP externe, ainsi que tests JavaScript de l'interface. Pour une démonstration réelle, une archive publique vérifiée est disponible depuis l'exécution GitHub ci-dessus. Il est déconseillé de committer des XML de résultats Surefire récupérés, pouvant contenir des détails d'environnement.