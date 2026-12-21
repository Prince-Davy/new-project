# LegacyGuard 3.0 · Lot 1 : prouver la modularité sur les fonctions Java existantes

Statut : **branche `feat/modularite-profils`, PR n° 46 ouverte pour contre-vérification, non fusionnée** (corrections du
contre-audit de `18f40d1` : section 12). Aucun changement de
version, aucun tag, aucune publication. Coût marginal : 0 € (outils locaux et CI GitHub Actions déjà utilisée).

## 1. Point de départ vérifié

| Vérification | Résultat |
|---|---|
| `git rev-parse 'v2.3.2^{commit}'` (tag annoté) | `a83bfc2f8eadc370b3effac604e9aa5afb44638a` |
| `origin/main` | identique au tag, aucun delta |
| PR ouvertes | n° 18 (en pause, sans lien avec ce lot) |
| Tickets 40, 43, 44 | lus pour leur contexte (accord « 1 avis », sélection du rapport de démonstration, « 0 » au lieu de « — ») ; **non traités ici**, sans lien avec le lot 1 |
| `bash test.sh` sur une copie propre du tag | vert : suite Java dont les 44 cas de contre-audit, 93 tests web, 35 tests Python, JAR empaqueté |
| `bash package.sh 2.3.2`, SHA-256, `--version` | `legacyguard-2.3.2.jar: OK`, « LegacyGuard 2.3.2 » |
| JAR publié (459 772 octets) / JAR reconstruit (461 749 octets) | mêmes 127 entrées ; classes, interface web et démo **identiques octet pour octet** ; seule l'archive ZIP diffère (compression, horodatages). Le contenu est reproductible, l'archive ne l'est pas au bit près. |

Outils : OpenJDK 21.0.13 (Temurin), Node 22.23, Python 3.13, Maven 3.9.11, Gradle 8.14.3, Linux.
Windows : **non exécuté** dans ce lot ; seuls les tests unitaires existants de citation des chemins (`LaunchTests`) le simulent.

Comportement 2.3.2 relevé avant le lot :
- `--profile` placé après `--scan` est ignoré sans avertissement ;
- `--profile` ou `--capabilities` en première position démarrent le serveur au lieu d'échouer (une option inconnue
  en tête démarre toujours le serveur : comportement existant, inchangé pour les autres options).

## 2. Cartographie des appels

| Entrée | Effets de bord | Opération | Capacités utilisées |
|---|---|---|---|
| CLI `--version`, `--help` | aucun | — | — |
| CLI `--capabilities` (nouveau) | aucun | — | — |
| CLI `--server PORT` (défaut sans argument) | écoute 127.0.0.1, lit les rapports | `SERVE` | lecture |
| CLI `--scan SBOM` | lit le SBOM, affiche le JSON, **n'enregistre rien** | `SBOM_INVENTORY` | inventaire |
| CLI `--scan SBOM --online` | réseau OSV, KEV, EPSS, Maven Central | `SBOM_ANALYSE_ONLINE` | inventaire, analyse en ligne |
| CLI `--patch-pom pom.xml\|DOSSIER` | lit le projet, écrit `pom.legacyguard.xml` ou `legacyguard.patch` | `PATCH_POM` | génération de patch |
| CLI `--github-pr` | réseau GitHub, branche et PR distantes | `GITHUB_PR` | génération de patch, PR GitHub |
| CLI `init [--offline] [--open]` | lance mvnw/gradlew, réseau (en ligne), enregistre le rapport, écrit `legacyguard.patch` | `INIT` / `INIT_ONLINE` (+ `SERVE`) | build, enregistrement, patch (+ en ligne) |
| API `GET /scans`, `/scans/{id}`, `dependencies`, `remediations`, `compare`, `maven-evidence` | lecture | `REPORT_READ` (Lecteur) | lecture |
| API `GET report`, `*.csv` | export | `REPORT_EXPORT` (Lecteur) | lecture, export |
| API `POST /scans[?online=true]` | enregistre un rapport (+ réseau) | `SBOM_IMPORT[_ONLINE]` (Administrateur) | inventaire, enregistrement (+ en ligne) |
| API `POST maven-evidence` | enregistre des preuves | `MAVEN_EVIDENCE_IMPORT` (Administrateur) | enregistrement |
| API `POST evidence-review` | revue en mémoire, rien d'enregistré | `EVIDENCE_REVIEW` (Validateur) | revue de preuves |
| API `POST verify-candidate` | réseau OSV | `TARGET_VERIFY` (Validateur) | analyse en ligne |
| API `POST pom-patch`, `project-patch` | génère un patch en mémoire | `PATCH_POM`, `PATCH_PROJECT` (Validateur) | génération de patch |
| API `POST github-pr` | réseau GitHub | `GITHUB_PR` (Validateur) | patch, PR GitHub |
| API `DELETE /scans/{id}` | supprime un rapport | `REPORT_DELETE` (Administrateur) | suppression |
| Web | appelle ces routes ; ne décide rien | opérations reçues dans la session | — |
| `package.sh` | construit une distribution | — | — |

Les rôles de chaque route sont ceux de la 2.3.2 (GET : Lecteur ; revue, vérification, patch, PR : Validateur ; le reste :
Administrateur). Une route hors de cette table garde la règle d'avant.

**Rapports, extraits de correction et nouveau patch.** Un rapport enregistré contient déjà ses blocs de correction à copier
(`remediations`, priorités, versions cibles) : c'est de la lecture, disponible en consultation. Générer un nouveau patch à
partir des fichiers du projet (`pom-patch`, `project-patch`, `--patch-pom`, `init`) est la capacité « génération de patch »,
refusée en consultation.

## 3. Le changement livré

- `Capabilities` : capacités, profils (`standard`, `consultation`, `java-patch`), opérations, modules déclarés.
  - Droit effectif = **distribution** (descripteur du JAR, limité aux classes réellement présentes) ∩ **mission**
    (`--profile` ou `LEGACYGUARD_PROFILE`) ∩ **rôle** (web).
  - Une mission plus large que la distribution est refusée (code 4). Un profil inconnu est une erreur (code 1), jamais
    un retour au standard. Un descripteur invalide bloque le démarrage (on ne bascule jamais en standard).
- Décision unique **avant tout effet de bord** :
  - CLI : `Main` décide pour toutes les options combinées de `--scan`, et pour `init` ; `ProjectInit` vérifie aussi en
    tête, pour les appels directs.
  - API : une table route → opération ; un refus de distribution renvoie `403 {"reason":"UNAVAILABLE"}`, distinct du
    refus de rôle (`Insufficient local role`, inchangé). Administrateur et `--force` ne réactivent rien.
- Web : la session renvoie `distribution`, `mission` et `operations`, décidées par le serveur. `access.js` et `app.js`
  les affichent : une fonction absente de la distribution est masquée, un refus de rôle reste visible et désactivé avec
  son motif. La politique des rôles n'est plus recalculée en JavaScript.
- Connecteur GitHub découplé : le cœur ne connaît que `PullRequestConnector`, et charge `GitHubPullRequest` par son nom
  seulement s'il est installé et autorisé.
- `package.sh [VERSION] [--profile …]` : sans option (ou `standard`), sortie identique à la 2.3.2 dans `build/dist`. Les
  autres profils sortent dans `build/dist-PROFIL/`, avec leur descripteur et **sans les classes du connecteur GitHub** ;
  une release (`build/dist/*`) ne peut donc pas embarquer une distribution restreinte.
- Codes de sortie des opérations autorisées inchangés (0, 1, 2, 3). Nouveau code 4 : opération absente de la distribution
  ou de la mission.
- Sélection du profil quel que soit l'ordre des arguments, `--profile NOM` ou `--profile=NOM`, jamais ignorée.
- Commandes proposées (relance sur un port libre, rapport, nouvelle analyse) : elles reprennent `--profile MISSION` quand
  la mission est plus étroite que la distribution ; sinon elles restent celles de la 2.3.2.

### Profils démontrés

| Opération | Standard | Consultation | Java avec patch local |
|---|---|---|---|
| Ouvrir un rapport existant, exporter | oui | oui | oui |
| Inventorier un SBOM local sans réseau | oui | **oui en CLI (`--scan`, rien d'enregistré)** ; import web refusé (il enregistre un rapport) | oui |
| Build, analyse en ligne, vérification de cible | oui | refus | sur demande (`init`, `--online`, import en ligne, vérification) |
| Génération de patch Maven ou Gradle | oui | refus | oui (Validateur et Administrateur) |
| Ouverture de PR GitHub | oui | refus | refus, même pour l'Administrateur |
| Suppression d'un rapport | oui (Administrateur) | refus | oui (Administrateur) |

## 4. Commandes reproductibles

```bash
bash test.sh                                   # toutes les suites, dont CapabilitiesTests et tests/profile-smoke.sh
bash package.sh 2.3.2                          # standard, build/dist (inchangé)
bash package.sh 2.3.2 --profile consultation   # build/dist-consultation/legacyguard-2.3.2-consultation.jar
bash package.sh 2.3.2 --profile java-patch     # build/dist-java-patch/legacyguard-2.3.2-java-patch.jar
java -jar build/dist-consultation/legacyguard-2.3.2-consultation.jar --capabilities
java -jar build/dist/legacyguard-2.3.2.jar --profile consultation --server 0   # mission restreinte sur le standard
jar tf build/dist/legacyguard-2.3.2.jar | sort > std.txt; jar tf build/dist-consultation/*.jar | sort > con.txt; diff std.txt con.txt
```

## 5. Matrice des tests : attendu / observé / preuve

Les tests ont été écrits avant l'implémentation. Sur la base, `CapabilitiesTests` ne compile pas (64 erreurs : l'API
n'existe pas), et le JAR 2.3.2 ignore `--profile` ou démarre le serveur. Chaque refus est opposé à la même opération
autorisée ailleurs, avec le même rôle, la même requête et le même projet.

| Profil | Entrée | Attendu | Observé | Preuve |
|---|---|---|---|---|
| tous | règles | intersection, mission non élargie, profil inconnu en échec, descripteur invalide bloquant, classes absentes = indisponible | conforme | `CapabilitiesTests` R1–R9 |
| consultation | CLI `--scan` hors ligne | autorisé, aucun fichier écrit | 0, aucun fichier | C1 |
| consultation | CLI `--scan --online` | refus avant lecture et réseau | 4 ; java-patch passe la décision (1, fichier introuvable) | C2 |
| consultation | CLI `--patch-pom --force` | refus, pas de `pom.legacyguard.xml` | 4, aucun fichier | C3 |
| consultation / java-patch | CLI `--github-pr` (jeton présent) | refus, jeton jamais affiché | 4 / 4 ; standard passe la décision | C4, profile-smoke |
| consultation | `--profile standard` ou `LEGACYGUARD_PROFILE=standard` | refus | 4 | C5, profile-smoke |
| tous | `--profile inconnu`, `--profile` sans nom | échec, aucune action | 1 | C6, profile-smoke |
| consultation | CLI `init --open` | refus avant build, analyse, écriture | 4, wrapper non lancé, aucun fichier | C8, I1, profile-smoke |
| java-patch | `init` Gradle de confiance | patch écrit | 0, plugin 2.7.18 et MySQL déplacé | I2 |
| consultation | API, Administrateur : project-patch, pom-patch, github-pr, verify-candidate, import SBOM, import en ligne, preuves Maven, suppression | 403 UNAVAILABLE | 8 × 403 UNAVAILABLE | A1 |
| consultation | mêmes requêtes | 0 appel au générateur, au réseau, au connecteur ; aucun fichier créé ou modifié | 0 / 0 / 0, arborescence identique | A2 (doubles locaux) |
| consultation | API lecture et exports | 200 | 200 | A3, profile-smoke |
| standard | mêmes requêtes que A1 | autorisées | patch produit, connecteur appelé 1 fois | A5 |
| java-patch | API patch Maven, Gradle, pom isolé (Validateur) | 200, fichiers attendus | 200, `pom.xml` et `build.gradle` modifiés | A6, profile-smoke |
| java-patch | API patch par un Lecteur | 403 rôle | 403 `Insufficient local role`, générateur non appelé | A7 |
| java-patch | API github-pr (Administrateur) | 403, connecteur jamais appelé | 403 UNAVAILABLE, 0 appel | A8, profile-smoke |
| java-patch | import en ligne, vérification de cible | autorisés | 201, 200, OSV local appelé | A9 |
| java-patch | suppression | Administrateur seulement | 403 Validateur, 200 Administrateur | A10 |
| consultation | web : session et boutons | fonctions absentes masquées ou désactivées avec motif ; rôle inchangé | conforme | `access.test.cjs`, `decision.test.cjs` (3 tests) |
| consultation, java-patch | JAR sans connecteur : serveur, PR, CLI | aucune `NoClassDefFoundError` | aucune, refus propre | profile-smoke |
| tous | JAR empaquetés : espaces, port libre, rapport 2.3.2 repris, hors ligne | fonctionne | conforme | profile-smoke |

Rejoué : suite Java complète (dont `CompatibilityAuditTests` 44 cas, `CapabilitiesTests` 44 cas), 98 tests web (93 + 5),
35 tests Python, `jar-smoke.sh`, `profile-smoke.sh`. Aucun échec ; aucun échec préexistant découvert.

## 6. Comparaison des JAR (`jar tf`)

| JAR | Octets | Entrées |
|---|---:|---:|
| 2.3.2 publié | 459 772 | 127 |
| standard (ce lot) | 485 382 | 140 (+ `Capabilities` et ses types, `PullRequestConnector`, coutures de test de l'API) |
| consultation | 469 744 | 138 |
| java-patch | 469 745 | 138 |

Consultation et java-patch = standard **moins** `GitHubPullRequest.class`, `GitHubPullRequest$GitHubException.class`,
`GitHubPullRequest$Request.class`, `GitHubPullRequest$Session.class`, **plus** `META-INF/legacyguard/distribution.properties`.
Les ressources web sont identiques.

**Exclusion physique démontrée : le connecteur GitHub.** **Restriction logique uniquement** pour le build, l'analyse en ligne
et la génération de patch dans la distribution consultation : leurs classes restent embarquées, car `ScanEngine` instancie
les clients réseau et `ProjectPatcher` sert aussi à des fonctions de lecture (`isBuildFile`, `bootUpgrade`, versions
déclarées), au rapport et à l'interface. Les refuser est sûr (décision serveur, avant tout effet), mais leur code est présent.

## 7. Proposition de lot 1B (avant d'annoncer une livraison sélective)

1. Séparer `ScanEngine` en inventaire hors ligne et enrichissement en ligne (interface `AdvisorySource`), pour exclure les
   clients OSV, KEV, EPSS et Maven Central de la consultation.
2. Extraire de `ProjectPatcher` les utilitaires de lecture, puis placer la génération derrière une interface `PatchGenerator`
   chargée comme le connecteur.
3. Rendre `ProjectInit` optionnel (module `java-analysis`).
4. Étendre `profile-smoke.sh` : chaque module retiré doit disparaître du JAR sans casser les autres.

## 8. Retour arrière

- Le standard sans option se comporte comme la 2.3.2 : rien à faire côté utilisateur.
- Pour annuler le lot : revert du commit de fusion. Aucune donnée n'est migrée ; les rapports restent lisibles par la 2.3.2.
- Une distribution restreinte se remplace par le JAR standard ; ses rapports sont lus tels quels.

## 9. Notation (mesures définies avant la note)

| Critère | Mesure | Résultat | Note |
|---|---|---|---|
| Exactitude | cas attendus observés (Java, web, JAR) | 36/36 + 3/3 + profile-smoke ; contre-vérification externe à venir | 9/10 |
| Robustesse | refus avant effet, échec fermé (profil inconnu, descripteur invalide, classe absente), ordre des arguments, empaquetage strict | 6,5/10 au contre-audit de `18f40d1` (3 défauts) ; corrigés et testés sur les vrais JAR ; Windows non exécuté | 8/10, à confirmer par contre-vérification |
| Lisibilité | messages de refus en français, motif distinct du rôle, `--capabilities`, instructions adaptées aux opérations disponibles | ergonomie 7,5/10 au contre-audit (instructions d'import en consultation) ; corrigée ; non mesurée auprès d'utilisateurs | non mesuré |
| Isolation | exclusion physique par module | 1 module sur 4 exclu physiquement ; les autres restreints logiquement | **6/10, sous l'objectif** (lot 1B) |
| Reproductibilité | mêmes commandes, contenu de JAR identique | contenu reproductible, archive non identique au bit près | 7/10 |

Aucun défaut bloquant connu. La moyenne n'efface pas l'isolation sous 8/10 : la livraison sélective n'est pas acquise.

## 10. Limites

- Consultation : l'import web d'un SBOM est refusé, car il enregistre un rapport. L'inventaire sans écriture existe en CLI
  (`--scan`) uniquement. Aucune seconde chaîne d'analyse n'a été créée.
- Le bouton d'import des preuves Maven suit aussi la décision du serveur : il est désactivé, avec le motif de la
  distribution. Cette partie n'est couverte que par les tests existants de `maven-evidence.js` et par le refus 403 testé
  côté serveur (A1).
- L'intégrité du descripteur n'est pas signée : l'exclusion physique est la vraie garantie ; la restriction logique
  protège contre l'usage, pas contre une modification volontaire du JAR.
- Une option inconnue en première position démarre toujours le serveur (comportement 2.3.2 inchangé).
- Non validé commercialement ; le critère des deux minutes reste à mesurer avec des utilisateurs externes.

## 11. Feuille de route conservée (lots 2 à 8)

Chaque lot demandera une instruction dédiée.

| Lot | Contenu |
|---|---|
| 2 | Java et validation : Spring classique, Spring Boot, Kotlin/JVM, Gradle ; parent, BOM, catalogue, transitifs, versions explicites ; validation facultative sur copie isolée |
| 3 | DevOps : GitLab, Azure Pipelines, Jenkins (CLI d'abord), puis connecteurs GitLab et Azure Repos ; GitHub préservé |
| 4 | npm d'abord (TypeScript, Angular, React, Vue, backend Node.js), puis Yarn et pnpm |
| 5 | Docker et images OCI autonomes, sans Java ni Git ni cloud |
| 6 | .NET/NuGet, Python, PHP, Go |
| 7 | Docker, Kubernetes, Helm, Terraform, Ansible, puis AWS, Azure, Google Cloud, OVHcloud, Scaleway |
| 8 | SPDX, VEX, licences, traçabilité, CRA, suivi et historique |

Le périmètre complet (backends JVM et autres, frontend, cloud, infrastructure, DevOps, cybersécurité, conformité,
modernisation, supervision) est celui du prompt maître, conservé sans réduction.

## 12. Contre-audit de `18f40d1` : corrections

Chaque défaut a d'abord été reproduit, en unitaire et sur les vrais JAR de `18f40d1` ; les tests ajoutés échouaient sur ce
commit.

| Défaut | Reproduction sur `18f40d1` | Correction | Preuve |
|---|---|---|---|
| 1. Relance sans mission | JAR standard + `--profile consultation` sur un port occupé : commandes proposées `… --server PORT` et `… --server 0`, sans profil ; même chose après `init --offline` en `java-patch` | `Launch.command` passe par `Capabilities.relaunchArguments` : `--profile MISSION` ajouté quand la mission est plus étroite que la distribution ; commandes standard inchangées | P3 ; profile-smoke 4b : commandes proposées **exécutées réellement**, session relancée en `consultation` (option ou `LEGACYGUARD_PROFILE`) et en `java-patch` |
| 2. Ordre des arguments | `--profile consultation --version` : serveur démarré (code 124 au délai) ; `--version --profile inconnu` : code 0 ; `--capabilities --profile=consultation` : mission standard | profil sélectionné avant `--version` ; `--profile=NOM` accepté ; vide, répété, ou `--profile…` mal formé : erreur | P1, P2 ; profile-smoke 4a sur les trois JAR, chaque appel borné par un délai |
| 3. Empaquetage | `package.sh qa --profile=consultation` : JAR standard ; `--profile invalid --profile standard` : accepté | arguments vérifiés avant toute écriture (option inconnue, argument en trop, profil répété, vide ou inconnu : code 1) ; profil réellement produit vérifié après construction (`--capabilities` du JAR et présence du connecteur), sortie supprimée sinon ; « Distribution vérifiée : … » affiché | profile-smoke 4c : 10 syntaxes refusées sans modifier aucun dossier de sortie ; `--profile=consultation` produit la distribution consultation |
| 4. Ergonomie | consultation : « Importez le dossier du projet… », « connus après import du projet », « Examiner le patch · importer le dossier du projet » | sans génération de patch (décision du serveur) : ni formulaire ni instruction d'import, renvoi aux blocs à copier ; distribution et mission affichées à côté du rôle quand elles diffèrent du standard | 2 tests web |

Avant / après sur les JAR :

| Commande | `18f40d1` | Après |
|---|---|---|
| `--profile consultation --version` | serveur démarré | `LegacyGuard …`, code 0 |
| `--version --profile inconnu` | code 0 | code 1, « Profil inconnu » |
| `--capabilities --profile=consultation` (standard) | mission standard | mission consultation |
| `--profile consultation --server PORT_OCCUPÉ` (standard) | relance `--server 0` (mission perdue) | relance `--profile consultation --server 0` |
| `package.sh qa --profile=consultation` | JAR standard | `build/dist-consultation/legacyguard-qa-consultation.jar`, distribution vérifiée |
| `package.sh qa --profile invalid --profile standard` | accepté (standard) | refusé, code 1, aucun dossier touché |
