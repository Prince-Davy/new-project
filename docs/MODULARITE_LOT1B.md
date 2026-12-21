# LegacyGuard 3.0 · Lot 1B : isolation physique des distributions

Statut : **branche `feat/lot-1b-isolation-physique`, PR dédiée ouverte pour contre-vérification, non fusionnée.**
Aucun changement de version, aucun tag, aucune publication, aucun déploiement. Coût marginal : 0 € (outils locaux,
GitHub Actions déjà utilisé, Chrome et Playwright gratuits).

## 1. Point de départ

| Vérification | Résultat |
|---|---|
| Base | `main` = `7e8f7d220ef90cc63961c99bbe2319b8d64f57af` (lot 1, PR n° 46) |
| `bash test.sh` sur la base | vert (suite Java, 98 tests web, 35 tests Python, JAR autonome, `profile-smoke.sh`) |
| JAR de la base (`package.sh qa --profile …`) | standard 486 305 o ; consultation 470 667 o ; java-patch 470 668 o |
| Exclusion physique de la base | connecteur GitHub seulement (4 fichiers `.class`) ; build, analyse en ligne et patch restaient dans le JAR consultation, refusés logiquement |

## 2. Modules et dépendances

```
core ◄── pom-model ◄── java-analysis ◄──┐
  ▲          ▲                          ├── java-build
  │          └──── java-patch ◄─────────┘
  │                    ▲
  └────────────────────┴──── connector-github
(A ◄── B : B a besoin de A pour compiler ; tous dépendent de core)
```

| Module | Sources | Requiert | Capacités | Rôle |
|---|---|---|---|---|
| `core` | 30 (`modules/core.txt`) | — | lecture, export, inventaire, revue de preuves, écriture, suppression | serveur local, accès par rôle, rapports, HTML/CSV, inventaire hors ligne (`SbomInventory`), chargement des modules (`Modules`) |
| `pom-model` | `PomModel` | core | — | **composant partagé** : lecture d'un `pom.xml` avec positions, utilisée par java-analysis (dépendances entrantes) et java-patch |
| `java-analysis` | 11 | core, pom-model | analyse en ligne | OSV, CISA KEV, EPSS, Maven Central, BOM Spring Boot, vérification des cibles (`ScanEngine`, `CandidateVerifier`…) |
| `java-patch` | 6 | core, pom-model | génération de patch | correcteurs Maven et Gradle, `PatchCommand` (API et `--patch-pom`) |
| `java-build` | 2 | core, pom-model, java-analysis, java-patch | build du projet | `init`, `init --open` et l'ouverture du navigateur (`InitCommand`, `ProjectInit`) |
| `connector-github` | `GitHubPullRequest` | core, pom-model, java-patch | PR GitHub | branche et pull request |

Code partagé et justification :
- **Écriture et suppression de rapports** restent dans le cœur (`ScanStore`, routes `POST /scans`, `DELETE`) : la
  distribution consultation les refuse logiquement (capacités absentes du profil, 403 `UNAVAILABLE`, code 4). Les
  retirer imposerait un second magasin de rapports en lecture seule, sans gain de sécurité mesurable : aucune de ces
  routes n'atteint le réseau, un processus externe ou le projet du client.
- **`SbomInventory`** (cœur) porte tout le chemin hors ligne et les parties communes d'un rapport ; `ScanEngine`
  (java-analysis) l'appelle tel quel. Un inventaire fait par le JAR consultation est donc, par construction, celui du
  JAR standard (test M4 : rapports identiques hormis identifiant et date).
- **`Coordinates`** (cœur) : validation syntaxique `groupId:artifactId`, auparavant dans le client Maven Central ;
  `MavenCentralClient.valid` délègue désormais (compatibilité des appels existants).

| Distribution | Modules physiquement présents |
|---|---|
| standard | core, pom-model, java-analysis, java-patch, java-build, connector-github |
| java-patch | core, pom-model, java-analysis, java-patch, java-build |
| consultation | core |

Matrice modules × missions × rôles (V = Lecteur, R = Validateur, A = Administrateur ; « absent » = refus
`UNAVAILABLE`, jamais rétabli par un rôle) :

| Opération | standard | java-patch | consultation |
|---|---|---|---|
| Serveur, session, anciens rapports, HTML/CSV | V R A | V R A | V R A |
| Inventaire CLI hors ligne | oui | oui | oui |
| Revue locale de preuves | R A | R A | R A |
| Import SBOM, import de preuves Maven, suppression | A | A | absent |
| Analyse en ligne, vérification de cible | A / R A | A / R A | absent (module absent) |
| Patch (API, `--patch-pom`) | R A | R A | absent (module absent) |
| `init`, `init --offline`, `init --open` | oui | oui | absent (module absent) |
| PR GitHub | R A | absent (module absent) | absent (module absent) |

**Mission restreinte sur le JAR standard** (`--profile consultation`) : le binaire reste le JAR standard, avec tous
ses modules. La mission ne retire aucun fichier ; elle restreint les décisions. Le lot 1B garantit en plus que, sous
cette mission, aucune classe d'un module exclu n'est chargée (P3, journal de chargement de la JVM), que le moteur
utilisé est l'inventaire du cœur et que chaque module n'est chargé par son nom qu'après une décision favorable. Pour
que le code soit physiquement absent, il faut livrer le JAR `consultation`.

## 3. Ce qui a changé

- **Cœur sans référence aux modules exclus**, même paresseuse : `ApiServer`, `Main` et `Launch` ne dépendent plus
  que d'interfaces du cœur (`Modules.Analyzer`, `CandidateCheck`, `Patches`, `Init`). Les dépendances de patch
  (`ProjectPatcher.PomFile`, `Omitted`, références de méthode `ProjectPatcher::patch`, `PomPatcher::patch`, champs
  statiques, conversion JSON, limites) sont passées dans `PatchCommand`. Le code `init --open` et l'ouverture du
  navigateur (seul `ProcessBuilder` du cœur) sont passés dans `InitCommand`.
- **Chargement** : `Modules.load` décide d'abord la capacité (`require`), puis charge la classe par son nom. Une
  classe attendue mais absente donne un refus (code 4, 403 `UNAVAILABLE`), jamais un repli. Le moteur en ligne n'est
  chargé que si la mission autorise l'analyse en ligne.
- **Composition contrôlée au démarrage** (`Capabilities.checkComposition`) : chaque module de la distribution
  complet, aucun module d'une autre distribution présent, même partiellement. Sinon : « Distribution invalide », code 1,
  avant toute action. Un JAR consultation privé de son descripteur n'est plus pris pour un standard.
- **Construction par sélection explicite** (`package.sh`, `modules/*.txt`) : chaque module est compilé seul, avec
  pour seul chemin de classes la sortie de ses modules requis (`-implicit:none`, `-sourcepath` vide) ; une source non
  affectée, affectée deux fois ou manquante arrête la construction. Les sources d'un module exclu ne sont ni compilées
  ni nécessaires : elles peuvent être absentes du dossier.
- **Contrôle de livraison** (`tools/check-distribution.sh`, section 12) : **statique par défaut**, il lit l'archive sans
  jamais l'exécuter (entrées, doublons, descripteur, classes, ressources, `jdeps` avec son code de sortie) ; à la
  première anomalie statique, refus immédiat. L'exécution (`--run`) est réservée à un JAR construit ici (`--classes`,
  comparaison exacte à la sortie de construction) ou authentifié (`--sha256`), et exige le code de sortie 0.
  `package.sh` l'appelle avec `--classes` et `--run` ; en cas d'écart, la sortie est supprimée.
- **Publication standard inchangée** : `build/dist/legacyguard-VERSION.jar`, sans descripteur, même workflow de
  release.
- Tickets n° 47 et n° 48 : commit distinct (section 6).

## 4. Commandes reproductibles

```bash
bash test.sh                                        # inclut ModularityTests et tests/isolation_1b.py (P1 à P9, L1 à L8)
for p in standard consultation java-patch; do bash package.sh qa --profile "$p"; done
(cd build/dist && sha256sum --check legacyguard-qa.jar.sha256)    # idem dist-consultation, dist-java-patch
java -jar build/dist-consultation/legacyguard-qa-consultation.jar --version
java -jar build/dist-consultation/legacyguard-qa-consultation.jar --capabilities
jar tf build/dist-consultation/legacyguard-qa-consultation.jar
jdeps --missing-deps --multi-release 21 build/dist-consultation/legacyguard-qa-consultation.jar   # aucune sortie
bash tools/check-distribution.sh build/dist-consultation/legacyguard-qa-consultation.jar consultation   # statique, n'exécute rien
bash tools/check-distribution.sh --classes build/jar-classes-consultation --run \
     build/dist-consultation/legacyguard-qa-consultation.jar consultation                            # construit ici : identité, puis exécution
python3 tests/browser_1b.py                         # P10 (Playwright, Chrome)
```

## 5. JAR avant / après

| JAR | Octets avant → après | Fichiers `.class` | Classes de premier niveau | Ressources |
|---|---|---|---|---|
| standard | 486 305 → 498 554 | 125 → 132 | 46 → 51 | 10 → 10 |
| consultation | 470 667 → 290 488 | 121 → 76 | 45 → 30 | 11 → 11 |
| java-patch | 470 668 → 482 917 | 121 → 128 | 45 → 50 | 11 → 11 |

- Retirées de consultation (par rapport au standard du lot 1B) : BomReader, CandidateVerifier, Compatibility,
  EpssClient, GitHubPullRequest, GradlePatcher, IncomingDependencies, InitCommand, KevClient, MavenCentralClient,
  OsvClient, OsvEnrichment, PatchCommand, PomModel, PomPatcher, ProjectInit, ProjectPatcher, ScanEngine,
  SpringBootBomClient, TargetVerifier, UnifiedDiff.
- Retirée de java-patch : GitHubPullRequest. Nouvelles classes : Coordinates, InitCommand, Modules, PatchCommand,
  SbomInventory.
- **Reproduction du contenu ≠ identité binaire** : deux constructions successives donnent le même contenu (noms et
  octets de chaque entrée : P2, dans les deux ordres, et copie réduite = copie complète) mais pas le même fichier
  (horodatages ZIP), donc pas le même SHA-256. Les empreintes de contenu et les SHA-256 des JAR mesurés figurent dans le
  compte rendu de la PR.
- Exécution isolée de chaque JAR : P5 (section 6).

## 6. Matrice des tests

Résultats bruts mesurés par `tests/isolation_1b.py` et `tests/browser_1b.py` (rapports JSON :
`build/isolation-1b.json`, `build/browser-1b.json`, aussi conservés par la CI). « Avant » : les mêmes tests sur le
code de `7e8f7d2` (JAR de la base fournis par `--jars` quand P1 ne peut pas construire).

| Test | Attendu | Avant (`7e8f7d2`) | Après | Témoin / commande / preuve |
|---|---|---|---|---|
| P1 | consultation construite depuis une copie sans les sources exclues | **1/3** : javac « cannot find symbol » (ApiServer, Main… référencent les classes exclues) | 2/2 | copie propre sans `src/test` ni sources exclues ; `package.sh qa --profile consultation` |
| P2 | java-patch sans sources GitHub ; standard ; ordre indifférent | 3/3 (le lot 1 isolait déjà GitHub) | 4/4 | 2 ordres de construction, empreinte du contenu identique ; copie réduite = copie complète |
| P3 | familles absentes (`jar tf`), aucune référence binaire, aucune empreinte, `jdeps` vide, aucune classe exclue chargée | **11/21** : consultation contenait build, en ligne, patch, pom ; classes exclues chargées en mission consultation | 21/21 | `jar tf`, recherche d'octets dans chaque `.class`, `jdeps --missing-deps`, `-Xlog:class+load` |
| P4 | classe interdite réintroduite, classe requise retirée, descripteur retiré : refus à la livraison et au démarrage | **0/12** : aucun contrôle applicable à un JAR ; démarrage accepté (consultation sans descripteur pris pour un standard) | 12/12 | `tools/check-distribution.sh`, `java -jar ALTÉRÉ.jar --capabilities` (6 JAR altérés) |
| P5 | chaque JAR seul, chemin avec espaces, données temporaires, port libre, appels bornés, dossier de travail intact | 15/15 | 15/15 | 5 couples distribution × mission |
| P6 | rapports 2.3.2 et lot 1 : lecture, comparaison, HTML, 4 CSV, graphe, historique, preuves, incomplets, hors ligne, revue de preuves ; aucun appel distant ; aucun rapport réécrit | 45/45 | 45/45 | 10 rapports réels × 10 routes ; proxy piège (0 tentative) ; empreintes et dates du dossier de données |
| P7 | 9 couples × 3 syntaxes : 18 autorisés (0), 9 refusés (4) | 1/1 | 1/1 | `--profile M`, `--profile=M`, `LEGACYGUARD_PROFILE=M` |
| P8 | consultation : 7 refus CLI (code 4), 8 refus API (403 `UNAVAILABLE`, Administrateur), rien écrit, aucun réseau | 17/17 | 17/17 | compteurs de refus ; comparaison des dossiers avant/après |
| P9 | standard et java-patch : patch Maven et Gradle réels, import, suppression, vérification de cible (réseau intercepté), GitHub (connecteur chargé, dépôt invalide, sans réseau ; le double local est dans `GitHubPullRequestTests`) ; refus de rôle distincts | 26/26 | 26/26 | API et CLI sur les JAR ; `init --offline` avec build double |
| P10 | navigateur : 6 couples × 3 rôles = 18 combinaisons ; port occupé ; relance ; `init --open` | 94/94 (non-régression : l'interface suivait déjà les décisions du serveur) | 94/94 | Chrome sans interface, Playwright ; étiquette, 6 commandes, rapport, console et réseau, proxy piège |
| M1 à M6 | registre cohérent, compositions, refus de composition, inventaire identique, refus en ligne avant lecture, chargement par mission | — (nouveaux) | 6/6 | `ModularityTests` |
| L1 à L8 (correctif de la contre-vérification, section 12) | contrôle de livraison : statique par défaut, JAR invalide jamais exécuté, codes de sortie de Java et de `jdeps`, doublons, classes internes | voir section 12 | 19/19 | `tests/isolation_1b.py` (L) |
| Ticket 47 | analyse partielle : PR GitHub proposée seulement si `GITHUB_PR` est autorisée ; libellé 2.3.2 en standard | **échec** (libellé avec PR en java-patch) | réussi | `decision.test.cjs`, rendu réel de `renderDetail` |
| Ticket 48 | note de patch indisponible : mission ≠ distribution, avec les mots du serveur | **échec** (« pas disponible dans cette distribution » pour une mission) | réussi | `decision.test.cjs` |

Échecs restants : aucun. Échecs initiaux liés à la présence réelle des implémentations : P1, P3, P4 (aucun test
n'appelait une interface future).

## 7. Trois preuves indépendantes par famille exclue (JAR consultation)

| Famille | 1. Contenu (`jar tf`) | 2. Octets des classes | 3. Exécution |
|---|---|---|---|
| Build (`init`) | `ProjectInit`, `InitCommand` absents | aucun `java/lang/ProcessBuilder`, aucun `maven.apache.org/download.cgi` | `init`, `init --offline`, `init --open` : code 4, dossier inchangé (P8) ; `mvnw` témoin jamais lancé (`CapabilitiesTests` C8) |
| En ligne et vérification de cible | 11 classes absentes | aucun `java/net/http/HttpClient`, aucune URL OSV, EPSS, KEV, Maven Central | `--scan --online` : code 4 ; `POST /scans?online=true`, `verify-candidate` : 403 ; proxy piège : 0 tentative |
| Patch | 6 classes absentes (+ `PomModel`) | aucun en-tête `+++ b/` | `--patch-pom` (fichier, dossier) : code 4 ; `pom-patch`, `project-patch` : 403 ; aucun `pom.legacyguard.xml` |
| GitHub | `GitHubPullRequest` absent | aucun `https://api.github.com` | `--github-pr` (jeton présent) : code 4, jeton jamais affiché ; `github-pr` : 403 |

À chaque fois s'ajoutent `jdeps --missing-deps` (aucune dépendance manquante) et le journal de chargement de la JVM
(aucune classe exclue chargée, y compris sur le JAR standard en mission consultation).

## 8. Notation (mesures définies avant la note)

| Critère | Mesure | Résultat brut | Note |
|---|---|---|---|
| Isolation physique | P3 et section 7 sur consultation et java-patch | 21/21, 3 preuves par famille | 9/10 : l'écriture et la suppression de rapports restent dans le cœur, refusées logiquement (justifié section 2) |
| Composition explicite, sans repli | P1, P2, P4, M1 à M3 | 18/18 + 3/3 | 9/10 |
| Contrôle de livraison | L1 à L8, P4 | 19/19, 12/12 ; aucun JAR non conforme exécuté | 9/10 : garanties structurelles seulement pour un JAR reçu (section 12) |
| Non-régression | `test.sh`, P5 à P9, P10, corpus, PetClinic 28ea39c (deux modes) | voir compte rendu de la PR | 9/10 si la CI est verte sur le SHA final |
| Reproductibilité de la livraison | contenu reproductible, binaire non identique | P2 | 8/10 : identité binaire non atteinte (horodatages ZIP) ; aucune note supérieure annoncée |
| Windows | exécution réelle | non exécutée | non mesuré |

## 9. Retour arrière

Revenir à `7e8f7d2` (`git revert` des commits de la PR) : aucune donnée n'est migrée, les rapports écrits restent
lisibles des deux côtés (même format), aucun tag ni publication à retirer.

## 10. Risques résiduels

- `modules/*.txt` et `Capabilities.MODULES` portent deux fois la liste des classes : M1 échoue s'ils divergent.
- Le contrôle au démarrage et le contrôle statique d'un JAR reçu sont **structurels** : ils vérifient les classes de
  premier niveau, les ressources, les doublons et les dépendances manquantes, pas l'identité de chaque octet. Une
  classe interne inconnue d'une classe autorisée (`ScanStore$X.class`) ou des octets remplacés dans une classe
  autorisée passent ce contrôle (L7, L4, limites testées). Seule la comparaison à la sortie de construction
  (`--classes`, réservée à un JAR construit ici) garantit l'identité exacte de toutes les entrées ; l'authenticité
  d'un JAR reçu ne se prouve que par la somme SHA-256 publiée.
- Le dossier temporaire et le délai de 60 s du contrôle dynamique ne sont pas une isolation de sécurité : `--run`
  n'est accepté que pour un JAR construit ici ou authentifié.
- Ajouter un module demande d'éditer `modules/ID.txt`, `Capabilities.MODULES` et la liste des profils de
  `package.sh` et `check-distribution.sh` : trois endroits, vérifiés ensemble par M1 et la construction.
- Windows non exécuté.

## 11. Verdict proposé

Lot 1B réalisé : la distribution consultation se construit et fonctionne sans les sources ni les classes du build, de
l'analyse en ligne, du patch et de GitHub ; java-patch sans GitHub ; standard inchangé dans son usage et sa
publication. Fusion proposée **après contre-vérification** de la PR, la CI étant verte sur le SHA final. Le lot 2
n'est pas commencé.

## 12. Correctif de la contre-vérification (PR n° 49)

**Défaut relevé** : `tools/check-distribution.sh` accumulait les anomalies statiques puis exécutait tout de même le
JAR (`java -jar JAR --capabilities`) avant de conclure. Les JAR altérés de P4 étaient donc lancés par le contrôleur
avant leur refus. Le code de sortie de Java et celui de `jdeps` n'étaient pas vérifiés, et une entrée en double
passait.

**Tests écrits avant la correction** (`tests/isolation_1b.py`, série L, attentes indépendantes du contrôleur) :

| Test | Attendu | Avant (`1d8fe01`) | Après |
|---|---|---|---|
| L1 | les 3 distributions valides acceptées, contrôle statique par défaut | réussi | réussi |
| L2 | les 3 distributions valides acceptées en mode de confiance (`--classes`, `--run`) | option inconnue (interface nouvelle) | réussi |
| L3 | JAR statiquement invalide (classe interdite, `Main` témoin écrivant un fichier) jamais exécuté, dans les 3 modes | **échec : fichier témoin écrit (JAR exécuté)** en mode par défaut | réussi : refus, aucun témoin |
| L4 | exécution en erreur : sortie attendue mais code de sortie 3, refusée en citant le code | **échec** : l'ancien contrôleur accepte ce JAR (vérifié à part, code 0) ; option `--sha256` inconnue | réussi |
| L4 | octets d'une classe remplacés : refus avant exécution face à la construction | option inconnue | réussi |
| L5 | `jdeps` en erreur sans message (code 2) : refus citant `jdeps` | **échec : accepté** | réussi |
| L5 | classe corrompue | refus seulement **après exécution** (`UnsupportedClassVersionError`) | réussi : refus statique par `jdeps` |
| L6 | entrée en double | **échec : accepté** | réussi |
| L7 | classe interne inconnue d'une classe autorisée : acceptée par le contrôle statique d'un JAR reçu (limite documentée), refusée face à la construction | réussi / option inconnue | réussi / réussi |
| L7 | classe interne d'une classe exclue (`ProjectInit$Kind`) | réussi | réussi |
| L8 | `--run` sans `--classes` ni `--sha256`, ou avec une empreinte fausse : jamais exécuté | — (nouveau) | réussi |

Avant : 8/17 sur le contrôleur de `1d8fe01` (L8 n'existait pas). Sur les 9 échecs, 3 sont des défauts réels (L3
exécution d'un JAR invalide, L5 erreur de `jdeps` ignorée, L6 doublon accepté) et 6 viennent d'options nouvelles
(`--run`, `--classes`, `--sha256`), signalés comme tels ; le défaut du code de sortie ignoré (L4) a été reproduit à
part sur l'ancien contrôleur (JAR sortant en code 3 accepté, code 0). Après : 19/19, P4 12/12.

**Garanties obtenues**, sans les présenter comme une preuve d'intégrité ou d'authenticité :

| Contrôle | JAR reçu (statique, défaut) | JAR construit ici (`--classes`) |
|---|---|---|
| Classes de premier niveau exactes par module | oui | oui |
| Classes internes | acceptées si leur classe de premier niveau est autorisée ; nom et octets non vérifiés | identité exacte de chaque entrée (nom et octets) |
| Doublons, chemins absolus ou `..` | refusés | refusés |
| Ressources exactes | oui (noms) | oui (noms et octets) |
| Dépendances manquantes | `jdeps`, code de sortie et rapport | idem |
| Exécution | jamais | après tous les contrôles statiques, code de sortie 0 exigé |
| Authenticité | non : somme SHA-256 publiée | — |
