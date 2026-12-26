## 3.0 · lot 1C-2, PR A : préférences d'affichage, serveur (sur branche, non publié)

- Fichier versionné `preferences.json` à côté du dossier des rapports (`PreferencesStore`). Format strict : schema 1, deux langues `fr`/`en`, 1 Kio, aucune clé en double. Un fichier absent ou invalide donne français / français et n'est jamais réécrit. L'écriture passe par un fichier temporaire suivi d'un déplacement atomique ; si ce déplacement atomique est impossible, elle est refusée et l'ancien fichier reste intact.
- Routes : `GET /api/v1/preferences/display` (public, langue d'interface seule), `GET /api/v1/preferences` (session), `PUT /api/v1/preferences` (session, opération `PREFERENCES_WRITE`, même origine, CSRF, `Content-Type` lu comme type de média, JSON strict à chiffres ASCII, tous les refus avant écriture). Nouvelle capacité `PREFERENCES` (module core, trois distributions) ; les 16 opérations existantes gardent toutes leurs décisions.
- `?lang` strict sur `GET /api/v1/scans/{id}`, `/remediations` et `/dependencies` : seuls 26 chemins changent avec la langue. Sans `?lang`, la réponse reste celle de main. Les préférences ne changent aucune réponse ni aucun export.
- Isolation des tests (`LEGACYGUARD_TEST_ISOLATION=1`, chemin réel, `user.home`) ; `test.sh` vérifie que le vrai `~/.legacyguard/preferences.json` est inchangé.
- Tests : `PreferencesStoreTests`, `PreferencesApiTests`, `CapabilitiesTests` C2-1 à C2-7, `tests/preferences_1c2.py` (J1–J5, S, P1, P2, T4 sur les trois JAR, contre la référence authentifiée de main 1bf3e76). Détails : `docs/PREFERENCES_LOT1C2.md`.

## 3.0 · rapport technique, PR 3 : libellés de projection FR/EN (sur branche, non publié)

- Plan Spring Boot (priorités et section) : « 29 des 142 avis initiaux seraient absents, mais 118 resteraient, dont 5 nouveaux », à vérifier par compilation, tests et nouvelle analyse ; plus d'« Avis corrigés » ni de « corrige tout ce que gère Spring Boot ». `SpringBootPlan.summaryLine` (API, interface) inchangé.
- Couverture partielle ou non mesurée : restants « au moins », avis hors des avis initiaux jamais dits « apportés », réserve sur les projections. Analyse non vérifiée : « — non vérifié », jamais un résultat nul.
- Occurrences, avis distincts et CVE distinctes séparés (tuiles, CISA KEV, EPSS) ; EPSS « hors KEV » seulement si le catalogue KEV a été lu ; « Aucune nouvelle dépendance ni version déplacée n'a été relevée dans les POM consultés », avec la réserve de complétude.
- Tests : `TechnicalReportWordingTests` ; `tests/report_wording_p3.py` (24 rapports face à la référence 9fcf1c0 authentifiée par l'empreinte 8db839c, seules des régions de libellés autorisées ; 96 CSV, 24 synthèses, 12 plans identiques) ; R1 adapté ; R11 : tolérance verticale des boîtes de mots proportionnelle à leur hauteur (un titre en haut de page), contrôle d’encre des marges inchangé. Détails : `docs/RAPPORT_TECHNIQUE_LIBELLES.md`.
- Contre-audit : couverture partielle présentée comme projection sur les données disponibles (ni complète ni minimum garanti) ; CVE KEV distinctes comptées sur tous les alias d'un avis ; comparateur à grammaire stricte, rapproché du plan, 20 autotests négatifs ; R11 : mesure des quatre bords, test négatif de rognage (6 débordements partiels détectés, témoin non signalé).

## 3.0 · synthèse dirigeant, PR 2 : document FR/EN (sur branche, non publié)

- `ExecutiveSummaryHtml` : synthèse dirigeant autonome, FR ou EN, imprimable en A4 (1 page sans vérification, 2 sinon), rendue depuis le modèle `ExecutiveSummary`. Styles en ligne, aucun script ni ressource à charger. Rapport technique et 4 CSV inchangés.
- Route `GET /api/v1/scans/{id}/summary`, opération `REPORT_EXPORT` (Lecteur), contrat `?lang` strict, 400/404/401 comme le rapport ; lien « Synthèse dirigeant (A4) » dans l'interface, qui suit la langue de rapport.
- Chaque inconnue, projection bornée, incohérence et absence de preuve est écrite : « — non vérifié », « — non évalué », « au moins », « Projection bornée », trajectoire retenue sans chiffre, trois constats de preuve ; « 0 CVE KEV identifiée restante » n'est jamais présenté comme « 0 vulnérabilité future ».
- Tests : `ExecutiveSummaryHtmlTests` (contenu des 16 cas FR/EN et route, sans navigateur), `tests/executive_summary_print.py` (32 PDF A4 dans Chrome : pages, identifiant, quatre bords, cellules sans chevauchement, échelle, polices, contraste, titres, aucune requête externe), cas `ExecutiveSummaryCases`. Détails : `docs/SYNTHESE_DIRIGEANT.md`.
- Contre-audit : « EPSS ≥ 10 % tous avis » quand le catalogue KEV manque (exclusion non évaluable) ; bloc candidat sans parent Spring Boot présenté comme surcharges seules ; causes multiples écrites en page 1, sans renvoi à une page absente, et preuve sur chaque document ; tableaux en mise en page automatique (plus de cellule qui déborde sur sa voisine).

## 3.0 · synthèse dirigeant, PR 1 : modèle de calcul (sur branche, non publié)

- `ExecutiveSummary`, calcul pur et déterministe depuis le scan enregistré et les plans existants (`SpringBootPlan`, `OverrideSnippets`) : sans réseau, sans fichier, sans texte. Aucune route, aucun bouton, aucun HTML, aucune nouvelle sortie ; rapports et CSV inchangés.
- Couverture décidée sur l'inventaire réel : aucune recherche OSV, même archivée sans mesure, donne « non vérifié » sans aucune valeur ; compteurs incohérents avec l'inventaire inutilisables (inconnus, valeurs brutes à part, jamais 0 ni négatifs) ; couverture partielle ou non mesurée en « au moins » ; KEV et EPSS indisponibles « non évalués », jamais zéro.
- Trajectoires en projections bornées, seulement en couverture complète : versions effectives par paire installée (une coordonnée en plusieurs versions n'est jamais descendue), cibles du BOM comprises et dédupliquées ; avis restants identiques au plan, sinon trajectoire retenue sans chiffre ; gravité lue sur la coordonnée et la version retenues, sinon inconnue ; KEV limité aux CVE identifiées, alias connus conservés, CVE non évaluées, avis sans enregistrement et nouveaux avis sans CVE signalés.
- Lignes composants calculées sur leurs propres occurrences ; KEV inconnu sans catalogue.
- Preuve de correction en trois constats indépendants, jamais déduits. Une nouvelle analyse de même nom sans filiation établie ou de périmètre différent n'est pas comparable.
- Tests : `ExecutiveSummaryTests` (186 vérifications) et `ExecutiveSummaryRegressionTests` (10 contre-exemples du contre-audit, 55 vérifications ; 9 échouent sur `4ba1351`), fixture simulée `tests/fixtures/executive-summary/` reproductible, contenu JSON canonique identique après régénération (`tests/test_executive_summary_fixtures.py`). Détails : `docs/SYNTHESE_DIRIGEANT_MODELE.md`.

## 3.0 · affichage écran des rapports (sur branche, non publié)

- À l'écran, un bloc de code large défile dans sa propre boîte et la page reste à la largeur de l'écran : 360 px sur téléphone au lieu de 1 566 px, 1 280 px au lieu de 1 642 px (`@media screen{pre{overflow-x:auto;max-width:100%}li{overflow-wrap:anywhere}}`) ; les longues coordonnées Maven des listes peuvent se couper si nécessaire. Code non replié et identique ; impression strictement inchangée (styles calculés identiques à 1c3c255).
- R13 bloquant, FR et EN, à 5 largeurs (360 à 1 920 px), clavier et tactile dans Chromium, test négatif sans le bloc écran. R1 reconnaît les 2 ajouts (#56, #57) sans régénérer la référence. Détails : `docs/AFFICHAGE_ECRAN_RAPPORTS.md`.

## 3.0 · impression des rapports (sur branche, non publié)

- Impression : les blocs de code longs se replient dans la page A4 (`pre{white-space:pre-wrap;overflow-wrap:anywhere}` en `@media print` uniquement). Le document imprimé n'est plus plus large que la page : Chromium ne réduit plus tout le rapport à ~67 %, et aucune ligne de code n'est coupée au bord. À l'écran, rien ne change.
- R11 bloquant : 0 élément plus large que sa boîte à la largeur A4, 0 mot hors page, 492/492 lignes de code, 376/376 identifiants, cellules lisibles, échelle identique en FR et en EN. R1 prouve que le rapport HTML ne diffère de main que par cette règle, sans régénérer la référence. Détails : `docs/IMPRESSION_RAPPORTS.md`.

## 3.0 · lot 1C-1 — rapports clients en français et en anglais (sur branche, non publié)

- Langue du rapport choisie indépendamment de l'interface : sélecteur « Langue du rapport » à côté des téléchargements, `?lang=fr|en` sur le rapport HTML/PDF et les 4 exports CSV ; valeur vide, absente après `lang`, répétée ou inconnue refusée (400).
- Français par défaut, octet pour octet identique à main `8db839c` (11 rapports × 5 sorties) ; identifiants, versions, scores, statuts, codes et blocs de code jamais traduits ; descriptions des sources conservées.
- Aucun champ ajouté aux rapports enregistrés : les phrases enregistrées sont reconnues depuis leurs modèles centraux ; un texte inconnu reste dans sa langue d'origine et est signalé. Anciens rapports jamais réécrits.
- Catalogue `ReportCatalog` (204 libellés, 19 phrases), sans service externe ni dépendance, extensible à d'autres langues.
- Tests : `tests/report_i18n_1c1.py` (86 vérifications, 19 avant / 86 après, PDF dans Chrome), `ReportI18nTests`. Détails : `docs/RAPPORTS_FR_EN_LOT1C1.md`.

## 3.0 · lot 1B — isolation physique des distributions (sur branche, non publié)

- La distribution `consultation` ne contient plus que le cœur : build (`init`), analyse en ligne et vérification de cible, patch et GitHub en sont physiquement absents ; `java-patch` sans GitHub ; `standard` et sa publication inchangés.
- Cœur sans référence aux modules : interfaces `Modules` chargées par nom après décision ; inventaire hors ligne `SbomInventory`, repris tel quel par le moteur en ligne ; code de patch (`PatchCommand`) et d'`init --open` (`InitCommand`) sortis de `Main`, `ApiServer` et `Launch`.
- `package.sh` compile chaque module seul depuis `modules/*.txt` ; `tools/check-distribution.sh` contrôle chaque JAR livré ; composition vérifiée au démarrage (« Distribution invalide », sans repli).
- Tickets n° 47 et n° 48 : libellés de l'interface issus des décisions du serveur.
- Tests : `ModularityTests`, `tests/isolation_1b.py` (P1 à P9), `tests/browser_1b.py` (P10, 18 combinaisons), rapports réels 2.3.2 et lot 1. Détails : `docs/MODULARITE_LOT1B.md`.

## 3.0 · lot 1 — profils de distribution (sur branche, non publié)

- Droit effectif = distribution (descripteur du JAR, classes présentes) ∩ mission (`--profile`, `LEGACYGUARD_PROFILE`) ∩ rôle ; décidé avant tout effet de bord, en CLI et sur l'API ; l'interface affiche les décisions du serveur.
- Profils `standard` (inchangé, sans option), `consultation` et `java-patch` ; `--capabilities` ; code de sortie 4 pour une opération absente de la distribution ou de la mission.
- Connecteur GitHub découplé (`PullRequestConnector`) et physiquement exclu des distributions restreintes (`package.sh --profile`) ; build, analyse en ligne et patch restent une restriction logique en consultation (lot 1B proposé).
- Contre-audit de `18f40d1` : commandes de relance qui gardent la mission, profil sélectionné quel que soit l'ordre des arguments (`--profile=NOM` accepté), `package.sh` strict avec contrôle du profil produit, instructions d'import adaptées et distribution affichée à côté du rôle.
- Tests : `CapabilitiesTests` (44 cas), 5 tests web, `tests/profile-smoke.sh` sur les JAR empaquetés. Détails : `docs/MODULARITE_LOT1.md`.

## Correctifs avant pilote client (sur branche, à valider)

- Le seuil d'enrichissement OSV passe de 60 à 400 avis distincts, avec quatre requêtes parallèles au maximum et un budget temporel de 45 secondes. Aucun faux contrôle complet en cas de dépassement.
- Les avis OSV connus des scans `PARTIAL` sont visibles dans les indicateurs, avec détail séparé du nombre de scans complets/partiels.
- Calcul uniquement indicatif du premier seuil commun d'événements `fixed` ; confirmation OSV en direct et tests Maven nécessaires, sinon état non déterminable.
- Synthèse des cinq décisions à examiner avant l'annexe détaillée, numéros de versions internes retirés des intitulés visibles.
- Tests ciblés sur 70 avis enrichis, métriques partielles, filtre des scans hors ligne, seuil de version non certifié et compatibilité des historiques.

## 1.7.0 — Classification CVSS v3 explicite et qualité de qualification

- Calcul de la gravité depuis les vecteurs OSV CVSS v3.0/v3.1 complets (FIRST), avec sélection prudente d'une gravité propre au package Maven quand elle est applicable.
- Score CVSS de base numérique et provenance visibles dans le tableau de bord et les exports HTML/CSV ; aucun calcul automatique pour CVSS v4 ou vecteurs incomplets.
- Compteur séparé des avis non qualifiés, retirés ou sans détail, avec avertissement explicite quand le compteur de gravité haute est à zéro.
- Rétrocompatibilité des scans historiques : ne pas inventer des libellés de gravité ni modifier les priorités sauvegardées ; scores recomputables depuis les vecteurs déjà persistés.
- Tests mathématiques FIRST, scoping de package Maven, ambiguïtés, mock HTTP OSV, CSV/HTML et frontend.
- Le signal volumétrique /100 reste distinct de la gravité CVSS, qui ne constitue pas un score de risque métier.

## 1.6.1 — Import Maven : messages de validation explicites

- Détection et refus guidés des fichiers CycloneDX, POM XML, JSON enveloppés et arbres sans `groupId`/`artifactId` à la racine.
- Prévalidation locale du fichier dans l'interface avant l'envoi, même contrôle coté moteur Java et messages d'erreur compréhensibles.
- Guide de choix des fixtures Maven dans le formulaire et le README.
- Tests Java, API HTTP et JavaScript pour éviter les erreurs silencieuses et préserver les diagnostics déjà enregistrés.

## 1.6.0 — Contrôle d'identité des preuves Maven et empreintes de contenu

- Comparaison du projet sélectionné et de l'artifactId racine de l'arbre Maven lors de chaque importation ; refus serveur par défaut si noms différents.
- Dérogation multi-module possible uniquement après confirmation et justification explicites enregistrées.
- Empreintes SHA-256 locales des contenus Maven reçus, racine du module, révision Git déclarative facultative et absence explicite d'attestation.
- Alerte renforcée sur les comparaisons historiques entre projets différents, sans modifier les rapports sauvegardés.
- Tests API Java et frontend ; mise en garde sur les limites d'authenticité et guide d'utilisation.

## 1.5.0 — Concordance bidirectionnelle des inventaires Maven et SBOM

- Ajout d'une réconciliation conservatrice `inventoryReconciliation` aux diagnostics Maven : correspondances exactes, absences côté SBOM, dérives de version et entrées présentes uniquement dans le SBOM.
- Comparaison limitée aux coordonnées Maven, avec exclusions explicites des autres écosystèmes, revue des PURL absents, coordonnées incomplètes, identité apparente du module et scopes Maven.
- Réconciliation affichée dans le dashboard (120 observations au maximum enregistrées, 60 visibles) avec messages d'action et avertissements sur l'absence de provenance attestée.
- Anciens résultats Maven V0.6 lisibles sans inventer des données de concordance.
- Tests Java, API HTTP, frontend et pipeline PetClinic public épinglé, sans exécuter de code client.

## 1.4.0 — Diagnostic des dépendances non interrogées par OSV

- Chaque entrée SBOM non interrogée reçoit un motif technique contrôlé et une recommandation de vérification, sans la qualifier de vulnérable.
- Couverture OSV calculée composant par composant, y compris les résultats paginés partiellement complets, les erreurs réseau et la limite de 1 000 requêtes.
- Nouveau diagnostic détaillé dans le tableau de bord et dans l'export HTML ; export CSV intégral, résistant aux formules.
- Anciens rapports sans motifs = « diagnostic indisponible ». Persistance compatible et aucun traitement rétroactif.
- Tests Java HTTP/mocks OSV, bornes, pagination, anciennes versions et sécurité de l'affichage frontend.
- Prototype toujours strictement local ; pas de scan non-Maven, build ni accès au code client.

## 1.3.0 — Visibilité du périmètre OSV et sécurité des conclusions

- Le statut `CHECKED` ne peut plus être attribué si une partie de l'inventaire SBOM n'a pas été interrogée par OSV ; le signal sur 100 reste indisponible en cas de couverture partielle.
- Enregistrement des compteurs de couverture OSV (total, interrogés, non interrogés) dans chaque nouveau rapport, avec lecture rétrocompatible des rapports historiques.
- Affichage explicite du périmètre dans le tableau de bord et dans l'export HTML/PDF, avec avertissements sur les limites du SBOM et de la recherche OSV.
- Tests locaux simulés OSV, persistance, compatibilité archives, impression et affichage frontend.
- Aucun changement des contrôles d'identité, du périmètre localhost, ni autorisation de build de code client.

## 1.2.1 — Amélioration de la lisibilité et des diagnostics

- Rapports détaillés empilés sous les analyses récentes, utilisant la largeur disponible plutôt qu'une colonne étroite.
- États du graphe CycloneDX et diagnostics Maven V0.6 traduits pour la lecture, tout en préservant les identifiants techniques dans les données.
- Écarts SBOM, versions gérées et portées Maven expliqués en français ; avertissements historiques connus traduits sans modifier les archives.
- Aperçu des exceptions Maven indique maintenant combien de lignes sont réellement visibles si la liste est tronquée.
- Tests frontend pour la traduction, les statuts inconnus non modifiés, le rendu des anomalies Maven, la protection des textes inconnus et l'absence de doublons lors d'un nouveau rendu.
- Aucun changement des API, permissions, bases OSV, inventaires ni moteurs de build ; toujours un prototype localhost.

## 1.2.0 — Français, UX des rôles et expiration d'inactivité

- Affichage séparé du rôle, sidebar clarifiée, titres statiques de la page d'accueil traduits en français.
- Nouveaux recommandations/avertissements ScanEngine en français et traduction à l'écran des messages reconnus dans les rapports historiques, sans migration de données.
- Sessions côté serveur : timeout d'inactivité de 30 minutes + limite absolue 8 h, tests déterministes à horloge simulée.
- Rejet des en-têtes Cookie/CSRF dupliqués et en-têtes de défense supplémentaires.
- Gestion du retour HTTP 401 pendant une session, déconnexion considérée effective seulement après confirmation serveur.
- Tests supplémentaires Java (sessions, API HTTP) et JavaScript (traduction, déconnexion, expiration).
- Pas de changement du worker public épinglé, aucune ouverture vers du code client.

## 1.1.0 — Local role sessions, public-only VM admission and evidence UX

- Local three-role login with cryptographically random ephemeral codes printed only to startup console, 8-hour HttpOnly/SameSite Strict in-memory sessions, logout, basic login throttling.
- Server-side API authorization: VIEWER, REVIEWER, ADMIN; same-origin and CSRF validation for all modifying requests.
- Evidence review enhanced with plain-language results, before/after test counts, scope limitations and human-action checklist.
- New GitHub Actions workflow: admission contract on one runner, fail-closed verification and fixed public PetClinic Maven tests on a **different GitHub-hosted runner**; no arbitrary repositories/commands.
- Java HTTP tests of role boundaries, unauthorized writes, CSRF, bad origin, logout and regression APIs; JS and Python policy tests.
- Important: not a production identity provider, not a genuine two-person approval, no private/customer code enabled, no VM egress firewall guarantee.

## 1.0.0 — Revue locale des preuves publiques du pipeline

- Nouveau panneau « Examiner les preuves du pipeline » dans le tableau de bord local et version UI V1.0.0.
- Endpoint local `POST /api/v1/evidence-review`, lecture binaire ZIP + empreinte SHA-256 indépendante obligatoires ; aucun stockage ni exécution de build.
- Vérification bornée des fichiers de preuves V0.9 : manifeste/empreintes, source publique épinglée, patch POM unique, versions et deltas SBOM, XML Surefire recalculés, drapeaux Docker et statut OSV.
- Refus fail-closed des archives malveillantes, entrées supplémentaires, chemins ZIP suspects, incohérences, XML DTD et requêtes cross-origin.
- Tests Java unitaires + HTTP et tests JS ajoutés ; guide de démonstration et limites documentées.
- **Ce n'est pas** une autorisation de build pour du code tiers, un worker VM sécurisé, une vérification d'identité cryptographique ou un produit client prêt.

## 0.9.0 — Indépendance des vérifications et admission publique stricte

- Deux jobs GitHub Actions sur des runners distincts : build/test/replay puis vérification des preuves **sans exécution Maven ni Docker**.
- Manifeste SHA-256 relié à la sortie du job producteur ; fichiers limités, chemins autorisés, hash, taille et contexte GitHub vérifiés.
- Revalidation des rapports JSON, de la modification POM unique, des versions dans les SBOM et des statistiques Surefire XML d'origine.
- Accusé de réception obligatoire pour tout lancement manuel sur le scénario public épinglé.
- Tests de refus : corruption, symlinks, mauvais projet, modifications additionnelles, rapports falsifiés et faux verdict Docker.
- Ni worker VM client durci, ni approbation indépendante activée, ni preuve cryptographique de provenance.

## 0.8.0 — Offline constrained Docker replay (expérimental)

- Revalidation du candidat PetClinic épinglé dans un conteneur Docker Maven sans réseau et en mode Maven offline.
- Restrictions de capacités, privilèges, filesystem racine, UID non-root, CPU, mémoire, PIDs et timeout ; image exécutée par ID SHA256 local et identifiée dans les preuves.
- Ajout des tests de refus pour contexte non-GitHub, révision non approuvée, symlinks, image mutable et commandes non autorisées.
- Contrôle de comparaison du SBOM strict : aucune dépendance autre que la version WebJar explicitement autorisée ne peut changer sans faire échouer le pipeline.
- Verdict distinct pour le conteneur ; échec fail-closed même si les tests hôtes réussissent.
- **Non adapté au code client non fiable :** Maven s'exécute encore sur l'hôte durant la préparation, et Docker partage le noyau hôte.

## 0.7.0 (pipeline expérimental, interface locale 0.6 inchangée)

- Preuve de validation sur deux copies indépendantes de PetClinic, révision publique épinglée.
- Upgrade conservateur démontré : Bootstrap WebJar 5.3.8 → 5.3.9, patch d'une seule propriété POM.
- Builds/tests de chaque copie, deux CycloneDX SBOM, comparaison JSON et interrogation OSV bornée.
- Garde-fou CI : aucun résultat positif si compilation, tests ou inventaire attendus échouent ; artefacts conservés même en cas d'échec.
- Workflow sans accès écriture au dépôt, sans secrets de déploiement, sans projet arbitraire ou modification de sources clients.
- Ne prouve ni remédiation CVE ni compatibilité de production, et n'est pas un sandbox sécurisé pour code inconnu.

## 0.6.0 — Diagnostic Maven depuis les artefacts résolus

- Import local de `dependency:tree` au format JSON et du `effective-pom` XML facultatif, sans lancement de Maven.
- Rapprochement des coordonnées/version du graphe résolu avec le SBOM enregistré, classifications directes/transitives et signalement des écarts de versions.
- Comparaison indicative avec `dependencyManagement`; origine BOM explicitement inconnue et compatibilité non validée.
- API `/api/v1/scans/{id}/maven-evidence`, stockage atomique par scan des résultats dérivés sans conserver le POM brut, suppression en cascade.
- Sécurisation de l'analyse XML (DTD/entités et accès externes interdits), limites de taille et tests Java/HTTP/frontend.

# Changelog LegacyGuard

## 0.5.0 — Graphe de dépendances déclaré

- Analyse des relations CycloneDX `bom-ref` / `dependsOn`, classification directe/transitive, chemins depuis la racine et parents immédiats.
- Détection et signalement des références manquantes, racines inconnues, cycles et variantes de versions d'une même coordonnée (sans assimiler ces variantes à un conflit Maven prouvé).
- Ajout des indices d'impact du graphe aux plans de remédiation : **aucune compatibilité ni gestion par BOM inférée**.
- API JSON dédiée, export CSV complet protégé contre les formules, section dashboard et rapport HTML imprimable.
- Conservation rétrocompatible des anciens rapports ; statut `UNAVAILABLE` pour les graphes absents.
- 27 tests Java et 15 tests JavaScript locaux ; le workflow PetClinic est étendu aux contrôles de graphe.

# Changelog

## 0.4.0 — Read-only OSV candidate check

- Add an explicit per-version OSV re-query using Maven coordinates and version only; no source code uploads.
- Restrict network checks to versions already present in the saved remediation worksheet.
- Report `OSV_MATCHES_FOUND`, `NO_OSV_MATCHES` or `INCONCLUSIVE` without calling a candidate safe or compatible.
- Distinguish persisting original advisory IDs from other matches and preserve unverified compatibility state.
- Add local POST endpoint, frontend buttons, live result presentation, security and REST regressions.
- Preserve preexisting scan persistence, localhost binding and all previous endpoints.

## 0.3.0 — Remediation Engine (conservative)

- Group OSV advisories by exact installed Maven component/version; rank source-declared severity labels.
- Publish only unverified candidate fixed versions from matching OSV records with visible evidence gaps.
- Add patch/minor/major heuristic classification, mandatory verification checklist, and no-autofix safety warnings.
- New JSON and CSV remediation endpoints; HTML report and dashboard sections.
- Backward compatibility and expanded Java/JS regressions.
- The service remains bound to localhost, without login, not production-ready.

## v0.2.1 — Portfolio metrics clarification

- Count distinct applications by normalized project name instead of counting reports.
- Display component counts from the newest scan of each application, without inflating totals with historical re-scans.
- Deduplicate historical OSV advisory IDs per project and component, counting only checked scans.
- Clarify that historical advisories are not a current exposure inventory.
- Add regression tests for repeated scans, multiple applications and offline data.

# Changelog

## 0.2.0 — Remediation intelligence

- Querybatch pagination, bounded OSV detail lookups and conservative partial statuses.
- CVE aliases, OSV summaries, source-declared severity, CVSS vector reference and Maven-fixed candidates.
- Candidate-first migration planning for Java 11 and Spring Boot 2.x/3.x, with verification gates.
- Filterable advisories, candidate fixes, triage labels and scan comparisons in the dashboard.
- Printable executive HTML report and CSV export with formula-injection safeguards.
- Backward compatibility with local v0.1 scan files, 15 Java checks and 6 JS tests.
- Production-readiness roadmap and documented security boundaries.

## 0.1.1 — UI reliability

- Restore selected report after reload and remove hidden advisory display truncation.

## 0.1.0 — Initial local MVP

- Local Java 21 HTTP API, CycloneDX import, optional OSV batch query, dashboard, HTML report, local storage and CI.