# LegacyGuard — production-readiness roadmap

A fully featured commercial security product cannot safely be described as "complete" simply because its dashboard runs. The following gates must be passed before any public deployment or customer data handling.

## V1.8 — Observabilité des interrogations OSV et déduplication

- [x] Regrouper les recherches OSV par coordonnées Maven/version tout en conservant la couverture par entrée SBOM originale.
- [x] Appliquer la limite des 1000 requêtes aux clés distinctes et répercuter fidèlement les erreurs et paginations sur les doublons.
- [x] Mesurer les appels de recherche/détails, les clés distinctes et la durée OSV ; enregistrer sans altérer les anciens rapports.
- [x] Afficher ces mesures, expliciter leurs limites et les tester sur serveur HTTP OSV simulé.
- [ ] Banc de performance reproductible sur plusieurs tailles de SBOM, avec comparaison pré-V1.8 et intervalles de mesure.
- [ ] Maîtrise des réponses temporaires OSV (429/503), backoff borné et respect Retry-After ; à valider contre les règles du service.
- [ ] Maîtriser les quotas et la montée en charge SaaS dans un worker isolé, sans cache cross-client ni stockage de secrets.

## V1.7 — Qualification des métadonnées OSV et calcul CVSS v3

- [x] Calcul de gravité à partir d'un vecteur CVSS v3.0/3.1 complet et validé, conformément à FIRST.
- [x] Prioriser les vecteurs de package Maven sans les appliquer à des composants ou versions ambigus.
- [x] Rendre visibles la provenance et le score de base dans l'application, le CSV et le rapport HTML.
- [x] Distinguer les avis non qualifiés, détails absents et fiches retirées ; ne pas assimiler zéro gravité haute à zéro risque.
- [x] Préserver l'état des rapports historiques et tester les erreurs de saisie CVSS, la non-inférence CVSS v4 et le triage.
- [ ] CVSS v4 validé, sources de risque contextuel et validation humaine avec journal de justification.
- [ ] Scanner un petit jeu de projets Java publics connus et mesurer l'exactitude de la classification par rapport aux avis d'origine avant un pilote payant.

## V1.6 — Barrière de cohérence des preuves Maven

- [x] Refuser par défaut un arbre Maven dont l'artifactId ne correspond pas au nom de projet SBOM sélectionné.
- [x] Autoriser explicitement les cas multi-modules justifiés, et conserver la justification dans le diagnostic local.
- [x] Enregistrer empreintes SHA-256 des contenus fournis, coordonnées de racine Maven et référence Git déclarée.
- [x] Marquer l'authenticité des preuves et le commit commun comme non vérifiés ; préserver les résultats historiques.
- [x] Tester les refus côté API, contrôles navigateur et empreintes via tests de non-régression.
- [ ] Attestation cryptographique d'origine, égalité de commit vérifiée dans un worker isolé et preuves de scopes/modules/profils avant usage client.
- [ ] Signatures et vérificateur de confiance indépendant pour les futures attestations.

## V1.5 — Contrôle croisé du SBOM et de l'arbre Maven fourni

- [x] Comparer les inventaires Maven ↔ SBOM dans les deux sens et séparer différences de versions, absences et entrées supplémentaires.
- [x] Exclure les composants explicitement non-Maven et signaler PURL, version ou coordonnées manquantes.
- [x] Afficher un diagnostic borné, avec état prudent et avertissements sur le contexte module/profils/scopes/révision non attesté.
- [x] Conserver la compatibilité des anciens imports Maven, sans conserver le POM effectif brut.
- [x] Tests unitaires, HTTP, frontend et smoke test PetClinic épinglé.
- [ ] Attestation cryptographique de provenance des artefacts et contrôles d'exhaustivité multimodules selon les profils ciblés.
- [ ] Export exhaustif des anomalies avec traçabilité et signature des preuves avant toute commercialisation sensible.

## V1.4 — Diagnostic des recherches manquantes

- [x] Tracer les dépendances non interrogées avec un motif par entrée SBOM et une action indicative.
- [x] Distinguer erreurs d'OSV, pagination inachevée, limites, identifiants Maven incomplets et autres écosystèmes.
- [x] Persister ces éléments sans réécrire les rapports antérieurs.
- [x] Afficher un aperçu accessible des motifs et exporter toutes les lignes en CSV.
- [x] Tester avec un serveur OSV simulé, y compris la limite de 1000 requêtes et les erreurs réseau.
- [ ] Auditer indépendamment l'intégrité de la base de vulnérabilités et les écosystèmes supplémentaires.
- [ ] Valider la chaîne de génération du SBOM (CI, inventaire effectif, exclusions) avant toute attestation.

## V1.3 — Périmètre mesurable des scans OSV

- [x] Un composant SBOM ignoré rend le statut OSV partiel, même si les autres requêtes réussissent.
- [x] Compteurs persistés pour les nouveaux scans : total de l'inventaire, interrogés et non interrogés.
- [x] Rapports historiques sans compteurs explicitement marqués « mesure indisponible ».
- [x] Affichage clair dans l'interface et les rapports HTML/PDF, sans promesse de sécurité.
- [x] Tests Java et JavaScript pour la couverture, les limites et la rétrocompatibilité.
- [ ] Vérifier la complétude d'inventaires multi-écosystèmes, les éléments exclus et les métadonnées partiellement enrichies.
- [ ] Ajouter un export machine-readable signé et audit externe avant toute prétention de conformité.

## V1.2 — Ergonomie, localisation et cycle de vie des sessions

- [x] Présentation distincte du rôle et de l'espace LOCAL ; écrans principaux en français.
- [x] Recommandations futures en français, messages historiques connus traduits seulement à l'affichage.
- [x] Déconnexion après 30 minutes d'inactivité et durée maximale de 8 heures, appliquées côté serveur.
- [x] Rejet des duplications d'en-têtes Cookie/CSRF et gestion du rechargement après expiration.
- [x] Tests Java HTTP / horloge contrôlée et tests frontend.
- [ ] Authentification SSO/OIDC entreprise et approbation par une tierce personne réelle.
- [ ] Worker éphémère à isolation réseau auditée pour projets clients, signé et sans secrets.

## V1.1 — Local role-based access and pinned public VM demonstration

- [x] Mandatory ephemeral local login with VIEWER/REVIEWER/ADMIN roles and server-side read/write separation.
- [x] CSRF and same-origin checks, HttpOnly cookie session, explicit logout, invalid login throttling.
- [x] Improved validation evidence table, scoped risk statements and human-action checklist.
- [x] Admission-only GitHub job and *separate* GitHub-hosted worker job, hardcoded to one public PetClinic commit, fail-closed SHA256 contract.
- [ ] **True enterprise identity**: SSO/OIDC, user provenance, protected environment and independent reviewer approvals.
- [ ] **Customer execution**: dedicated short-lived VMs with network egress firewall, no untrusted host-side build, verified images, no client secrets in build, lifecycle audit.
- [ ] Signed attestations, tenant isolation, encrypted storage, customer consent, contracts, rate limiting/monitoring and independent security assessment.

## V1.0 — Bounded public evidence review in local dashboard

- [x] Local ZIP evidence import on loopback, with independently supplied manifest digest.
- [x] Fail-closed checks for pinned public scope, SBOM diff, Surefire evidence, Docker receipt and per-file SHA-256.
- [x] No code execution, no archive persistence; explicit confirmation of *read-only* public evidence review in UI.
- [x] Java HTTP/unit and frontend tests plus real V0.9 public archive validation.
- [ ] **Strong authenticity:** signed artifact provenance and trusted identities/keys, not a user-provided hash alone.
- [ ] **Customer runtime:** per-job ephemeral VM, reviewed network egress policy, no build outside VM, runtime isolation audit.
- [ ] Independent human approval, authenticated workspaces, audit logs, encryption, consent and commercial liability controls.

## V0.9 — Evidence integrity and separate verification runner (public PetClinic only)

- [x] Separate GitHub-hosted runner verifies CI evidence; no project build, Maven or Docker on the verification runner.
- [x] Fail-closed SHA-256 manifest cross-checked against producer job output and allowlisted file paths.
- [x] Recheck test counts against Surefire XML, POM diff, SBOM versions, original source SHA and sandbox result.
- [x] Exact acknowledgement required on manual dispatch for the public fixed demo.
- [ ] **Strong client authorization:** protected GitHub environment with independent reviewers, scoped OAuth/GitHub App consent and audit trails.
- [ ] Per-client ephemeral worker VM isolation and egress policies enforced at network boundary; build never runs in shared host.
- [ ] Signed provenance/attestations, immutable reviewed OCI image digests, retention/privacy policy and independent security audit.

## V0.8 — Safety controls for a trusted pinned public build

- [x] Offline, no-network Docker replay of selected Maven tests in an ephemeral workspace.
- [x] Non-root execution, resource bounds, read-only container root, capability drop and no-new-privileges.
- [x] Fail-closed gate when offline container replay fails or has no result.
- [x] Reject extra SBOM dependency mutations beyond the approved one-coordinate patch.
- [ ] **Hard gate for customer code**: dedicated per-job VM, isolated cache provisioning, image digest preapproval, no Maven execution on a shared host, attested evidence, authorization and deletion controls.
- [ ] Security review/penetration testing of build isolation before connecting to any private source.

## V0.7 — Prototype de validation en copie (pas un moteur SaaS)

- [x] Deux copies indépendantes d'un commit officiel épinglé de PetClinic sur runner éphémère
- [x] Patch explicite et borné d'une seule propriété Maven, sans modification du dépôt source
- [x] Compilation et tests de contrôle dans chaque copie, comparaison des SBOM et capture des preuves
- [x] Contrôle OSV borné et indication INCONCLUSIVE en cas d'échec réseau
- [ ] Worker durci acceptant des dépôts clients autorisés, avec quotas et isolation réseau
- [ ] Génération de correctifs multi-modules, résolution BOM cible et approbation humaine avant PR
- [ ] Validation complète des tests de bout en bout, intégrations, performance et vulnérabilités contextuelles

## Gate 0 — validated local prototype (v0.5)

- [x] CycloneDX JSON intake, bounded parsing, local report persistence
- [x] OSV querybatch pagination, advisories, enriched source metadata and partial-status handling
- [x] Source-declared priority hints, fixed-version candidates and migration checklist
- [x] V0.3 remediation worksheet, version-change heuristic and explicit review/test gates (not autofix)
- [x] V0.4 opt-in OSV version re-query for candidate packages, with conservative outcomes and explicit no-compatibility guarantee
- [x] V0.5 declared CycloneDX dependency graph, direct/transitive hints, paths, multiple-version signals and read-only impact
- [ ] **Effective** Maven resolution with dependency:tree + effective-pom + BOM provenance, and target artifact release validation
- [x] Printable HTML, CSV findings, scan comparison and frontend filters
- [x] Unit/integration/CI tests and source disclosure boundaries
- [ ] Browser end-to-end automation in a permitted Chromium environment
- [ ] Real external OSV API integration smoke check in CI/staging with safe rate budget

## Gate 1 — pilot-ready, private controlled environment

- [ ] Confirm employer IP/exclusivity/loyalty restrictions and legal status
- [ ] Define service terms, liability limits and data processing terms
- [ ] Encrypt storage, backup/restore and establish retention/deletion controls
- [ ] Authentication, CSRF/authorization review, workspace isolation and audited actions
- [ ] Dependency reachability triage workflow, CVSS verified scoring, exploitability context, human approvals
- [ ] Robust ingestion of SBOMs produced by trusted build pipelines; no untrusted build execution
- [ ] Integration tests on open-source Java projects and documented false-positive checks
- [ ] Client-side access audit and clear terms for third-party OSV data transfer

## Gate 2 — repeatable B2B SaaS

- [ ] Spring Boot 4 API adapter reusing pure-Java domain, PostgreSQL, database migrations
- [ ] Angular dashboard, accessible UX, multi-workspace management
- [ ] GitHub/GitLab integration through short-lived OAuth/GitHub App credentials and least privilege
- [ ] Isolated job workers, queues, timeouts, resource quotas and SBOM provenance
- [ ] CI/CD, SAST/DAST/secret scanning, signed images, SBOM, dependency policy
- [ ] Monitoring, rate limiting, disaster recovery exercises, SSO/RBAC, incident response
- [ ] License inventory, DORA/NIS2/CRA *evidence assistance* without compliance guarantees
- [ ] Usage analytics with consent, subscriptions/invoicing, support/operational SLOs

## Gate 3 — differentiated remediation platform

- [ ] OpenRewrite recipes and source-compatible upgrade suggestions, each in a reviewable PR
- [ ] Regression and integration tests in constrained isolated runners
- [ ] Risk/rule engine with CVSS, optional EPSS and CISA KEV provenance; no raw numeric hallucination
- [ ] Portfolio trending, recurring scans, exception approvals and SLA tracking
- [ ] Audit-ready evidence exports with provenance, data minimization and review signatures

## Commercial verification

Do not infer willingness to pay from demo completion. Interview 20–40 prospects after employment constraints are checked. Define a fixed-scope paid pilot, its report, cost of manual review, time required and acceptance criteria. Abort or pivot if demand is not substantiated.