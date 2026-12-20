# LegacyGuard v2.3.0 — Prioriser les mises à jour Java

**Quelles dépendances corriger en premier, vers quelles versions et dans quels fichiers ?** LegacyGuard analyse les dépendances d’un projet Maven ou Gradle et présente jusqu’à cinq actions prioritaires. Chaque action indique la version installée et la cible proposée. Les autres actions restent accessibles dans le rapport.

Pour Spring Boot, LegacyGuard étudie aussi la mise à jour du parent et des propriétés qui pilotent plusieurs dépendances. Il peut générer un patch à relire. Il ne l’applique pas automatiquement.

[Version 2.3.0 et téléchargements](https://github.com/Prince-Davy/new-project/releases/tag/v2.3.0) · [JAR](https://github.com/Prince-Davy/new-project/releases/download/v2.3.0/legacyguard-2.3.0.jar) · [Empreinte SHA-256](https://github.com/Prince-Davy/new-project/releases/download/v2.3.0/legacyguard-2.3.0.jar.sha256)

## Démarrage rapide

Utilisez Java 21 ou une version ultérieure. Comparez l’empreinte du JAR téléchargé à celle du fichier `.sha256` publié avec la même version. Utilisez uniquement des projets de confiance dont l’analyse en ligne est autorisée.

### Analyser un projet

Depuis la racine du projet, lancez la commande correspondant à votre système. Adaptez le chemin du JAR si nécessaire.

**Windows PowerShell**

```powershell
$jar = "$HOME\Downloads\legacyguard-2.3.0.jar"
Get-FileHash $jar -Algorithm SHA256
```

Après vérification de l’empreinte, exécutez les deux commandes suivantes dans la même fenêtre.

```powershell
java -jar $jar --version
java -jar $jar init
```

**Linux et macOS**

```bash
jar="$HOME/Downloads/legacyguard-2.3.0.jar"
shasum -a 256 "$jar"  # ou sha256sum "$jar" sous Linux
```

Après vérification de l’empreinte, exécutez les deux commandes suivantes dans le même terminal.

```bash
java -jar "$jar" --version
java -jar "$jar" init
```

La commande `init` lance Maven ou Gradle pour produire un inventaire CycloneDX (SBOM), effectue l’analyse en ligne et enregistre le rapport localement. Elle peut écrire ou remplacer `legacyguard.patch` à la racine du projet. Conservez une copie de tout ancien patch utile avant de lancer la commande. Si aucun patch n’est généré, ne réutilisez pas un ancien fichier.

### Consulter le rapport

Dans le même terminal, démarrez l’interface sur un port libre.

```sh
java -jar "$jar" --server 0
```

Ouvrez l’adresse exacte `http://127.0.0.1:PORT` affichée par le serveur. En une seule commande, `java -jar "$jar" init --open` analyse le projet puis démarre l’interface sur un port libre et l’ouvre dans le navigateur quand le poste le permet (sinon l’adresse est affichée ; `LEGACYGUARD_NO_BROWSER=1` désactive l’ouverture). Sans `--open`, `init` garde ses codes de sortie (0, 3 si l’analyse est incomplète sans rien à corriger, 1 en cas d’erreur). Si un port demandé est déjà pris, LegacyGuard le dit et propose un port libre. Le serveur n’écoute que sur 127.0.0.1, et aucun code d’accès n’apparaît dans l’adresse. Gardez le terminal ouvert. Choisissez le rôle **Validateur** et saisissez le code temporaire correspondant. Ne communiquez pas ces codes. Les rôles sont locaux et ne vérifient aucune identité d’entreprise.

- **Couverture** — Vérifiez combien de composants ont été interrogés. Une analyse incomplète ou hors ligne ne permet pas de conclure à l’absence d’avis. Une analyse complète reste limitée aux versions inventoriées et aux avis connus.
- **Priorités** — Le rapport classe les actions selon l’exploitation observée dans le catalogue CISA KEV, la gravité CVSS, le score EPSS et le nombre d’avis visés.
- **Fichiers** — Pour voir les chemins dans l’interface, ouvrez **Examiner le patch**, sélectionnez le dossier correspondant au rapport, puis choisissez **Corriger avec le bloc compatible**. Si l’analyse est partielle et propose des corrections, l’import se trouve dans **Avancé**. Vous pouvez aussi lire le fichier `legacyguard.patch` produit par cette exécution de `init`.

Avant l’import, les estimations sont théoriques. Après génération du patch dans l’interface, le chiffre principal tient compte des modifications effectivement proposées. Une action marquée **Non placé** reste à traiter manuellement. Relisez le diff, testez les changements sur une branche dédiée, puis régénérez l’inventaire et relancez l’analyse pour mesurer le résultat.

### Données et limites

L’interface est réservée à la machine locale. Ne l’exposez pas sur le réseau. Les analyses sont stockées par défaut dans `~/.legacyguard/scans`. Le build peut télécharger des dépendances et exécuter des scripts du projet. Le contrôle en ligne peut transmettre des coordonnées de dépendances et des versions à OSV et Maven Central, et des identifiants CVE à FIRST. Il peut aussi télécharger le catalogue CISA KEV.

Pour inventorier un SBOM existant sans lancer le build ni interroger OSV, utilisez `java -jar "$jar" --scan chemin/vers/bom.json` sans l’option `--online`.

Le rapport ne certifie ni la sécurité du projet, ni l’exploitabilité d’un avis dans votre environnement, ni la compatibilité des versions proposées. Le dépôt n’accorde aucune licence open source.

## Fonctionnement détaillé de `init`

La commande traite plusieurs problèmes de configuration courants.

| Situation | Ce que fait `init` |
|---|---|
| `JAVA_HOME` absent ou pointant vers un dossier supprimé | utilise la Java qui exécute LegacyGuard, pour cette commande |
| Téléchargement de Gradle par le wrapper trop lent (coupure à 10 s) | télécharge l'archive lui-même (délai d'une minute, reprise après coupure, empreinte SHA-256 vérifiée) et la range là où le wrapper la cherche |
| Gradle ancien qui ne tourne pas sur la Java installée (ex. Gradle 7.6 sur Java 21) | cherche un JDK compatible sur le poste (`~/.jdks` d'IntelliJ, SDKMAN, Adoptium, Corretto, Zulu, `/usr/lib/jvm`…) et l'utilise |
| Ancien plugin CycloneDX exigeant group et version | valeurs provisoires pour cette commande seulement |
| Plugin CycloneDX déjà déclaré par le projet | l'utilise tel quel |

Garanties de fiabilité :

- **SBOM toujours régénéré** : les tâches CycloneDX sont forcées à s'exécuter, et seul un SBOM créé ou réécrit pendant cette exécution est analysé (état des fichiers comparé avant et après le build, sans fenêtre de temps) ; un fichier déjà présent, même écrit une seconde avant, est refusé avec un message.
- **Analyse incomplète jamais présentée comme saine** : si des dépendances n'ont pas pu être vérifiées sur OSV (écosystème non pris en charge, coordonnées incomplètes, service indisponible), le résultat le dit, ne parle pas d'« aucune faille connue » et, s'il n'y a rien à corriger, se termine avec le **code de sortie 3** (exploitable en intégration continue). Même règle pour `--patch-pom` et dans l'interface.
- **Estimation du patch réel** : si une correction du bloc n'a pas pu être placée dans les fichiers, ses avis restent comptés et l'estimation est signalée comme ajustée.
- **Bon projet** : `init` et `--patch-pom` refusent d'écrire un patch quand les fichiers ne contiennent pas le projet analysé (`--force` pour passer outre) ; l'interface n'en propose pas le téléchargement.
- **Hors ligne réel** : pour Gradle, `init --offline` passe `--offline` au build et ne télécharge rien (Gradle ou plugin absents du cache : il le dit). Pour Maven, le plugin CycloneDX exige le mode en ligne : `init --offline` s'arrête sans rien lancer (le wrapper Maven ne peut donc rien télécharger) et indique comment générer le SBOM une fois puis l'analyser localement avec `--scan`.
- **Pull request GitHub** : si une partie des dépendances n'a pas été vérifiée, « rien à corriger » est présenté comme non concluant (code de sortie 3 en ligne de commande, bandeau dans l'interface).
- **Historique** : les 500 rapports affichés sont les plus récents selon leur date de création, même après restauration d'archives.

Sinon, il explique la cause en une phrase avec la marche à suivre : téléchargement verrouillé par l'IDE, JDK de la toolchain manquant, proxy d'entreprise, dépôts inaccessibles, dépendances qui ne se résolvent pas, wrapper incomplet, Maven absent. Le journal complet du build est conservé dans `~/.legacyguard/logs/`. Un `legacyguard.patch` d'une exécution précédente est signalé.

### Étape par étape

Générer le SBOM CycloneDX du projet à analyser :

```bash
# Maven (mvnw.cmd ou mvn sous Windows)
./mvnw org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom -DoutputFormat=json     # → target/bom.json
# Gradle : ajouter id("org.cyclonedx.bom") version "3.6.1" dans plugins { }, puis (gradlew.bat sous Windows)
./gradlew cyclonedxBom                                                                      # → build/reports/cyclonedx/bom.json (application.cdx.json avec Spring Boot)
```

Puis, à la racine du projet : `java -jar "$jar" --scan . --online --patch-pom .` retrouve le SBOM le plus récent écrit par le build (Maven, Gradle, Spring Boot) et écrit `legacyguard.patch`, à relire avant toute application. Si l'analyse ne trouve aucun avis correspondant, ou aucune version corrigée applicable, aucun patch n'est écrit et la raison est affichée. Les erreurs prévisibles (fichier introuvable, analyse hors ligne, option invalide) s'affichent en une phrase, code de sortie 1.

Le JAR autonome contient l'application, l'interface web et le SBOM de démonstration ; il se lance depuis n'importe quel dossier. Les analyses et caches sont rangés dans `~/.legacyguard` (ou `LEGACYGUARD_DATA_DIR`), jamais à côté du jar.

Publier une version : `git tag vX.Y.Z && git push origin vX.Y.Z`. Le workflow **Publication** relance les tests (dont `tests/jar-smoke.sh`, qui lance le jar seul depuis un dossier vide), construit le jar avec `./package.sh`, vérifie son empreinte et sa version, puis crée la Release GitHub avec les notes générées.

## Rapport 2.3 : la décision d'abord

En haut de chaque rapport, l'interface répond à « que faire en premier ? », à partir des seules données de l'analyse et, dès que le dossier du projet est importé, du patch réellement produit (aucun chiffre écrit en dur) :

- **Estimation** : avant import, les avis restants des blocs compatible et étendu, présentés comme une **estimation théorique**. Après import, le chiffre principal est celui du **patch réellement produit** ; les estimations théoriques restent affichées à côté, libellées comme telles. « Estimation ajustée » quand une correction n'a pas pu être placée : les corrections absentes et la montée du parent Spring Boot non placée sont nommées, et l'action correspondante est marquée « Non placé ».
- **Actions à examiner** : regroupées par ce qui change ensemble (une propriété Spring Boot et toutes les dépendances qu'elle gouverne, le parent, ou une dépendance), avec versions actuelle et cible, type de montée (corrective, mineure, majeure), et, après import du projet, les fichiers et l'endroit modifié dans chacun.
- **Classement calculé** : exploitation observée (CISA KEV), puis gravité CVSS maximale, score EPSS maximal, nombre d'avis corrigés ; valeurs inconnues après les connues ; à égalité, plus de fichiers, puis le parent, puis l'ordre alphabétique. Les cinq premières actions sont affichées, les autres repliées.
- **États** : projet à corriger, estimation ajustée, aucun avis correspondant (N/N vérifiées), analyse incomplète (jamais présentée comme une validation), hors ligne (nombre d'avis inconnu), projet importé différent de l'analyse (téléchargement désactivé), avis sans correctif automatique.

L'import du dossier du projet et la pull request GitHub sont sous « Examiner le patch ». Pour une analyse incomplète qui propose des correctifs, ils restent disponibles dans « Avancé », avec l'avertissement d'analyse incomplète et le contrôle d'identité du projet. Une réponse de patch n'est affichée que pour le rapport et la demande toujours actifs : ouvrir un autre rapport, ou relancer en mode étendu, rend l'ancienne réponse obsolète. La vérification d'archives de preuves du pipeline (PetClinic, empreinte SHA-256) est repliée dans « Avancé », sous la liste des rapports. Tous les écrans précédents (indicateurs, avis détaillés, correctifs à copier, graphe, preuves Maven) restent disponibles dans « Avancé », et les exports en bas du rapport.

## Priorité CISA KEV dans les analyses OSV (pilote)

Lorsqu'une recherche OSV en ligne retourne une CVE (comme identifiant ou alias d'un avis GHSA), LegacyGuard peut la rapprocher du **catalogue CISA Known Exploited Vulnerabilities**. Le flux JSON CISA public est téléchargé sans transmettre de SBOM, de code ni de nom de dépendance ; le fichier est mis en cache sur ce poste pendant **24 heures** dans `data/kev-catalog-cache.json` (ou à côté du répertoire défini par `LEGACYGUARD_DATA_DIR`). Les CVE listées sont distinguées en tête du rapport et dans le CSV.

**Limites à préserver :** « CISA KEV » signifie qu'une exploitation a été **observée dans la nature** ; cela ne prouve pas une exploitation de l'application analysée ni une attaque actuellement en cours. Un avis GHSA sans alias CVE, une fiche OSV non enrichie, un scan hors ligne, une source CISA indisponible ou un cache expiré ne peuvent pas produire un faux résultat négatif. L'état KEV est indépendant de la couverture et du statut OSV ; les anciens rapports restent non évalués. La priorité KEV ne modifie aucun fichier du projet.

Sources : [catalogue CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [flux officiel](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), [schéma CISA publié](https://github.com/cisagov/kev-data/blob/develop/known_exploited_vulnerabilities_schema.json).

## Probabilité d'exploitation EPSS (FIRST)

Après KEV, LegacyGuard interroge l'API publique **EPSS de FIRST** pour les CVE trouvées par OSV. Seuls les identifiants CVE sont envoyés (aucun SBOM, nom de dépendance ni code), par lots de 100 CVE au plus et de 2 000 caractères au plus pour le paramètre `cve`, comme l'exige l'API. Les scores sont gardés en mémoire 24 heures.

**Ordre de priorité :** CISA KEV, puis EPSS ≥ 10 % (probabilité estimée d'activité d'exploitation sous 30 jours), puis la gravité. Le seuil de 10 % est indicatif. Le rapport, l'écran et le CSV (colonnes « EPSS 30 jours (FIRST) » et « Percentile EPSS ») affichent le score.

**Limites :** EPSS est une estimation sur Internet, pas un score de risque propre à l'application analysée. Une CVE sans score publié est marquée `SANS_SCORE`, jamais « faible ». Si une requête échoue, EPSS est entièrement « non évalué » pour ce scan (aucun résultat partiel). Les anciens rapports restent non évalués.

Source : [API EPSS de FIRST](https://api.first.org/epss), [modèle EPSS](https://www.first.org/epss/).

## Versions cibles de correction

Pour chaque dépendance vulnérable, LegacyGuard calcule une **version cible hors de toutes les plages affectées** des avis OSV connus (événements `introduced`, `fixed` et `last_affected`, branche par branche), au lieu d'un simple seuil tiré des versions « fixed » :

- **Branche actuelle d'abord** : un correctif 5.3.x est préféré à une 6.x ; une montée de version mineure ou **MAJEURE** est signalée explicitement.
- **Versions publiées uniquement** : pendant une analyse en ligne, la liste des versions publiées est lue sur Maven Central (`maven-metadata.xml`, coordonnées groupId/artifactId seulement). OSV cite aussi des versions commerciales (par exemple Spring 5.3.40+) qui ne sont donc jamais proposées.
- **Option « rester sur la version majeure »** : quand seule une montée majeure couvre tout, la meilleure version de la branche actuelle est donnée avec les avis qui resteraient ouverts.
- **Familles** : les modules publiés ensemble (même groupId et même version, par exemple Spring Framework 5.3.7) reçoivent une cible commune ; les autres modules de la famille présents dans le SBOM sont listés.
- **Variantes conservées** : `guava 29.0-jre` reste en `-jre`.

- **Versions cibles contrôlées sur OSV** : pendant l'analyse en ligne, chaque version proposée (cible, cible de famille, option « rester sur la version majeure », versions des blocs prêts à copier, versions apportées par les lignes Spring Boot recommandées, y compris pour les dépendances non vulnérables aujourd'hui) est elle-même interrogée sur OSV, puis les cibles sont recalculées, en 3 tours au plus. Une version qui a ses propres avis n'est donc jamais proposée comme sûre ; les cibles contrôlées portent la mention « contrôlée sur OSV ».

**Limites :** la compatibilité (Java, API, BOM Spring Boot) n'est pas testée. Les nouvelles dépendances transitives qu'apporte une nouvelle version ne sont visibles qu'en relançant l'analyse. Les anciens scans, sans plages OSV, gardent l'ancien seuil marqué « non vérifié ».

## Monter Spring Boot plutôt que chaque dépendance

Quand le SBOM contient Spring Boot, LegacyGuard lit (en ligne) le BOM `spring-boot-dependencies` de la **dernière version de chaque ligne** à partir de la version installée (2.5.x, 2.6.x, 2.7.x, 3.0.x…), ainsi que les BOM qu'il importe (Spring Framework, Jackson, Kotlin…). Pour chaque ligne, il applique les versions gérées aux dépendances vulnérables et compte, avec les plages OSV, les **avis corrigés et restants**.

- Le tableau signale la **meilleure option sans changement de version majeure** et la **première version qui corrige tout ce que gère Spring Boot** ; les dépendances **hors BOM** (à mettre à jour séparément) sont listées.
- La ligne de synthèse apparaît dans « Les prochaines décisions », le rapport HTML et l'écran.
- Les POM publiés étant immuables, ils sont gardés en cache dans `data/maven-pom-cache` (ou à côté de `LEGACYGUARD_DATA_DIR`).
- Lecture sans parseur XML (pas de DTD ni d'entités) ; une propriété non résolue n'est jamais devinée.

**Limites :** une version fixée explicitement dans votre `pom.xml` n'est pas remplacée par le BOM ; la compatibilité n'est pas testée (Spring Boot 3+ : Java 17 minimum et migration javax → jakarta).

## Correctifs prêts à copier (Maven et Gradle)

Dans « Pistes de remédiation », deux blocs prêts à coller, avec bouton **Copier** :

- **Bloc compatible (recommandé)** : pas de montée de version majeure ; parent Spring Boot monté dans la même version majeure (ex. 2.5.0 → 2.7.18) au lieu de surcharger ses modules ; dépendances gérées par Spring Boot gardées sur la ligne que gère cette version (micrometer 1.9.x, jackson 2.13.x…) ; seuils incompatibles connus non franchis (logback 1.3+, SLF4J 2) ; dernier correctif de la ligne la plus proche.
- **Bloc étendu (à tester)** : mêmes garde-fous, sans la limite des lignes Spring Boot.

Chaque bloc existe en `<dependencyManagement>` Maven, en propriétés Spring Boot (`<tomcat.version>`, `<spring-framework.version>`… uniquement quand une seule valeur publiée convient), en `dependencyManagement` du plugin Spring et en contraintes Gradle. Les modules de la même famille présents dans le SBOM suivent (tomcat-embed-el avec tomcat-embed-core). Ce qui ne peut pas entrer dans un bloc est listé avec la cible complète et la raison. Une **estimation** du nombre d'avis après application est affichée.

Les **dépendances directes déclarées avec une version** dans `<dependencies>` (où la version l'emporte sur `<dependencyManagement>`) font l'objet d'une section dédiée : la ligne exacte à modifier.

**Validé sur une vraie application Spring Boot 2.5** (instructions du bloc appliquées, application recompilée, démarrée, puis réanalysée) : bloc compatible 170 → 77 avis (estimation 76), bloc étendu 170 → 50 (estimation 49), failles CISA KEV 3 → 0 dans les deux cas. L'écart d'un avis vient d'une dépendance transitive apparue avec la nouvelle version de Spring Boot.

**Limites :** l'estimation repose sur les avis OSV des versions installées et des versions cibles ; les nouvelles dépendances transitives ne sont visibles qu'en relançant l'analyse. Une dépendance déjà déclarée dans votre `dependencyManagement` doit être modifiée à cet endroit. Compiler, tester et relancer l'analyse.

## Nouvelles dépendances et effets de bord des versions proposées

Monter une version peut faire entrer de nouvelles dépendances (commons-compress 1.26 apporte commons-io et commons-codec) ou déplacer la version d'artefacts déjà présents (une propriété `jackson-bom.version` monte tous les modules Jackson ; un nouveau pilote PostgreSQL impose un autre checker-qual). Pendant l'analyse en ligne, LegacyGuard lit les POM publiés de chaque version proposée (blocs compatible et étendu, ligne Spring Boot recommandée) et reproduit la résolution Maven :

- parents et `dependencyManagement` hérités, BOM importés, propriétés (celles de l'enfant priment) ;
- portées `compile`/`runtime` seulement, dépendances optionnelles et portée gérée par le parent (`test`) respectées ;
- exclusions déclarées sur le chemin retenu par Maven (le plus court, puis le premier déclaré), d'après le graphe du SBOM ;
- versions imposées par la ligne Spring Boot et par les propriétés du bloc, puis par le bloc lui-même ;
- deux niveaux de profondeur.

Chaque nouvelle dépendance et chaque version déplacée est vérifiée sur OSV ; l'estimation de chaque bloc compte leurs avis et donne la liste des identifiants restants (`predictedAdvisoryIds`). L'écran, le rapport HTML, la ligne de commande et la description de la pull request les affichent ; une liste incomplète (POM illisible) est signalée.

Contrôle sur builds réels (nouvelle analyse du projet compilé après correction) : CRM Spring Boot 2.5 → 77 avis distincts estimés / 77 réels (bloc compatible), 50 / 50 (étendu) ; ERP multi-modules → 71 / 71 et 44 / 44, avec exactement les mêmes identifiants d'avis. Avant cette analyse, l'estimation manquait `spring-security-crypto`, les modules Jackson et checker-qual.

## Corriger directement un projet Maven (pom.xml unique ou multi-modules)

Les projets Gradle sont traités par la section suivante.

Après une analyse en ligne, importez le **dossier du projet** (tous ses `pom.xml`, modules compris) ou un seul `pom.xml` (écran « Corriger directement votre projet Maven », rôle REVIEWER ou ADMIN), ou passez par la ligne de commande :

```bash
# un seul pom.xml : écrit pom.legacyguard.xml à côté
./run.sh --scan bom.cdx.json --online --patch-pom pom.xml [--mode compatible|extended]
# projet multi-modules : lit tous les pom.xml et écrit legacyguard.patch à la racine
./run.sh --scan bom.cdx.json --online --patch-pom chemin/du/projet [--mode compatible|extended] [--out FICHIER]
cd chemin/du/projet && git apply legacyguard.patch
```

Les parents sont reliés comme le fait Maven (`<relativePath>`, `../pom.xml` par défaut, puis coordonnées du parent). Chaque version est modifiée **dans le fichier qui la gouverne** :

| Cas rencontré | Correction |
| --- | --- |
| parent `spring-boot-starter-parent` ou BOM `spring-boot-dependencies` importé | montée de version là où il est déclaré (chaque chaîne d'héritage) |
| version d'un module en `${propriété}` | la propriété est modifiée dans le pom qui la définit (module, parent intermédiaire ou racine) |
| propriété héritée d'un parent externe | redéfinie en tête de la chaîne d'héritage |
| version littérale dans un module | remplacée sur place |
| entrée existante de `<dependencyManagement>` | remplacée, dans le pom qui la porte |
| version gérée par Spring Boot (`logback.version`, `tomcat.version`…) | propriété posée en tête de chaîne ; un module qui la redéfinit est corrigé aussi |
| dépendance transitive non gérée | nouvelle entrée de `<dependencyManagement>` en tête de chaîne, qui référence la propriété du projet quand elle existe |

Garanties : commentaires, mise en forme, fins de ligne (LF ou CRLF) et sections `<build>` conservés ; aucune rétrogradation ; aucune montée majeure en mode compatible ; un agrégateur dont les modules n'héritent pas est laissé intact ; `<!DOCTYPE>` et entités refusés ; chemins absolus, `..` et fichiers autres que les fichiers de build refusés ; 300 fichiers et 16 Mo maximum ; fichiers traités en mémoire, jamais enregistrés. Le résultat donne les modules et leurs parents, chaque modification avec son fichier, un diff par fichier, un patch combiné compatible `git apply`, les alertes (propriété partagée, modules ou parent non fournis, Java < 17) et l'estimation des avis distincts restants.

API : `POST /api/v1/scans/{id}/project-patch?mode=compatible|extended`, corps `application/json` `{"files":[{"path":"api/pom.xml","content":"…"}]}` ; `POST /api/v1/scans/{id}/pom-patch` pour un fichier seul (`application/xml`). En-tête CSRF requis.

Épreuve réelle (projet ERP Spring Boot 2.6, 6 `pom.xml` sur trois niveaux) : patch appliqué par `git apply`, projet compilé et module batch exécuté ; nouvelle analyse 161 → 72 avis en mode compatible (71 avis distincts, estimation 71) et 161 → 45 en mode étendu ; failles KEV 5 → 0.

Le corpus de référence vérifie la règle R14 sur les `pom.xml` de `benchmarks/poms/` et la règle R15 sur le projet multi-modules de `benchmarks/projects/` : aucune version déclarée dans un module ne reste sous la cible, `<build>` intact partout.

## Corriger directement un projet Gradle (Groovy ou Kotlin DSL, catalogue de versions)

Même écran, même commande, même API : importez le **dossier du projet** ou passez-le à `--patch-pom`. Sans `pom.xml` à la racine, LegacyGuard lit `build.gradle(.kts)`, `settings.gradle(.kts)`, `gradle.properties` et `gradle/*.versions.toml` (le wrapper, `build/` et `.gradle/` sont ignorés) :

```bash
./run.sh --scan build/reports/bom.json --online --patch-pom . [--mode compatible|extended]
git apply legacyguard.patch && ./gradlew build
```

Chaque version est modifiée **là où elle est écrite** :

- plugin Spring Boot : `id("org.springframework.boot") version "…"`, ou la version du plugin dans le catalogue ;
- version littérale : `"g:a:1.2"`, notation `group: …, name: …, version: …`, ou entrée `[libraries]` du catalogue (sa clé `[versions]` quand elle passe par `version.ref`) ;
- variable : `"g:a:${commonsVersion}"`, `${property("x")}`, `libs.versions.x.get()`… est changée là où elle est définie (`ext`, `extra`, `val`, `gradle.properties` du module ou de la racine) ;
- dépendance transitive gérée par Spring Boot avec le plugin `io.spring.dependency-management` : propriété Spring Boot (`tomcat.version`…) dans `gradle.properties` racine, ou `ext['…']` / `extra["…"]` dans le script ; un module qui redéfinit déjà la propriété est mis à jour aussi ;
- autre dépendance transitive : bloc `dependencyManagement { dependencies { dependency … } }` si le plugin est appliqué, sinon contrainte Gradle `dependencies { constraints { implementation(…) { because(…) } } }`.

Garanties : commentaires, chaînes, mise en forme et fins de ligne conservés ; aucune rétrogradation ; syntaxe Groovy ou Kotlin selon le fichier ; un script dont les accolades ne s'équilibrent pas est refusé plutôt que modifié ; une seconde passe ne change plus rien. Alertes : `buildSrc` / `build-logic` (plugins de convention non modifiés), configuration centralisée `subprojects` / `allprojects`, nom de projet différent de l'analyse, Java < 17 avec Spring Boot 3. La pull request GitHub fonctionne de la même façon sur un dépôt Gradle.

Épreuves réelles (Gradle 8.14) :

| Projet | Mode | Fichiers modifiés | Estimation | Nouvelle analyse | Build |
|---|---|---|---|---|---|
| Kotlin DSL multi-projets, catalogue, Boot 3.0.0 (108 avis distincts) | compatible | 4 sur 6 | 8 | 8, mêmes identifiants | OK |
| | étendu | 4 sur 6 | 6 | 6, mêmes identifiants | OK |
| Groovy mono-projet, Boot 3.1.0 (92 avis distincts) | compatible | 1 | 5 | 5, mêmes identifiants | OK |
| | étendu | 1 | 3 | 3, mêmes identifiants | OK |

Le corpus vérifie la règle R17 sur les deux projets Gradle de `benchmarks/projects/` : scripts équilibrés, aucune rétrogradation, projet reconnu, seconde passe sans effet.

## Maven Central : nouvelles tentatives et cache local

Les listes de versions publiées sont gardées 24 h sur disque (`maven-pom-cache/.metadata`, ou `LEGACYGUARD_MAVEN_CACHE_DIR`), comme les POM publiés, qui sont immuables. Si Maven Central ne répond pas (réseau, limitation de débit) malgré trois tentatives, la dernière liste connue (30 jours au plus) est utilisée et l'analyse le signale dans ses avertissements. La CI du corpus garde ce cache d'une exécution à l'autre ; la règle de performance R2 n'est un écart que si le réseau a répondu sans nouvelle tentative.

## Ouvrir la pull request de correction directement sur GitHub

Depuis l'écran (« Ouvrir directement une pull request GitHub », rôle REVIEWER ou ADMIN) ou en ligne de commande :

```bash
export LEGACYGUARD_GITHUB_TOKEN=github_pat_…   # jamais en argument (historique du shell, liste des processus)
./run.sh --scan bom.cdx.json --online --github-pr acme/erp [--branch main] [--mode compatible|extended] [--ready]
```

Déroulé : lecture des fichiers de build de la branche de base au commit exact (`pom.xml`, ou scripts, propriétés et catalogue Gradle ; sans `target/`, `build/`, `node_modules/`…), filtre du réacteur Maven (pom racine et `<modules>`, profils compris : les jeux d'essai `src/test/resources/**/pom.xml` ne sont jamais modifiés), correction multi-modules, puis un arbre, un commit **au-dessus du commit lu**, une **nouvelle branche** `legacyguard/<mode>-<analyse>` (jamais écrasée : suffixe `-2`, `-3`… si elle existe) et une pull request en brouillon par défaut. La description liste chaque modification avec son fichier, l'estimation des avis restants, les points d'attention et la marche à suivre avant fusion.

Sécurité : rien n'est poussé sur la branche de base ; le jeton (à granularité fine, limité au dépôt, droits *Contents* et *Pull requests* en écriture) sert à cette seule requête, n'est ni enregistré, ni journalisé, ni renvoyé, et n'est envoyé qu'à l'API GitHub configurée (`api.github.com`, ou `LEGACYGUARD_GITHUB_API` pour GitHub Enterprise, en https). Refus explicites, sans rien écrire : dépôt qui ne contient pas le projet analysé (aucun `pom.xml` avec l'artifactId du SBOM, ou aucun projet Gradle de ce nom), `pom.xml` non UTF-8 (pour ne pas l'altérer), arbre trop volumineux pour l'API, jeton refusé ou droits insuffisants. Si les versions sont déjà au niveau du bloc, aucune branche n'est créée.

API : `POST /api/v1/scans/{id}/github-pr`, corps JSON `{"repository":"acme/erp","baseBranch":"","mode":"compatible","token":"…","draft":true}`, en-tête CSRF requis.

## Préparation du pilote B2B — corrections de lisibilité et d'exhaustivité

À la suite de l'audit indépendant du produit : correction de quatre blocages de démonstration **sans ajouter de fonctionnalité produit**. Détailler jusqu'à 400 avis distincts dans une enveloppe réseau bornée, compter les avis déjà trouvés dans les scans partiels, afficher les prochaines décisions en premier et distinguer un **seuil documentaire OSV** d'une version réellement vérifiée. Le code est encore un prototype local ; ne pas le présenter comme conforme CRA.

[Plan de validation du pilote, offre d'audit au forfait et exigences contractuelles](docs/PILOT_READINESS.md).

## V1.7.0 — Qualifier les avis OSV avec leur score de base CVSS v3

- Analyse des vecteurs complets **CVSS v3.0 et v3.1** selon les formules FIRST : score de base (/10) et classe de sévérité. Les sources CVSS spécifiques à un package Maven sont prises en compte lorsque leur association est non ambiguë.
- Gravité et provenance du calcul visibles dans l'application, les rapports HTML et les exports CSV. Les vecteurs CVSS v4, incomplets ou non attribuables restent non interprétés.
- Un compteur supplémentaire **avis non qualifiés / retirés / non enrichis** évite d'assimiler l'absence de sévérité haute à l'absence de problème.
- **Aucune modification rétroactive des priorités stockées** des anciens rapports. Les vecteurs CVSS v3 déjà conservés peuvent être évalués pour affichage, mais cela ne remplace pas un nouveau contrôle OSV.

Les niveaux P0–P3 ne représentent **ni une probabilité d'exploitation, ni un risque métier** ; un CVSS est une gravité intrinsèque et les versions candidates doivent toujours être validées humainement.

[Guide V1.7, méthode de calcul et limites](docs/OSV_CVSS_V17.md).

## V1.6.1 — Éviter la confusion entre SBOM et arbre Maven

Le champ **Arbre résolu (JSON Maven requis)** attend un arbre brut `dependency:tree` dont la racine contient `groupId` et `artifactId`. Ne pas y sélectionner un SBOM CycloneDX (avec `bomFormat` et `components`), un POM XML, ni une requête API enveloppée dans `dependencyTree`.

Le navigateur bloque ces erreurs avant l'envoi au serveur et indique comment sélectionner le bon fichier. Le serveur fournit également une erreur 400 explicite pour les appels directs. L'importation incorrecte n'écrase aucun diagnostic Maven existant.

**Test rapide :** nouvelle analyse avec `samples/graph-demo-sbom.json`, puis sur le rapport `graph-demo` choisir `samples/maven-demo-tree.json` dans **Arbre résolu** et `samples/maven-demo-effective-pom.xml` dans **POM effectif**.

## V1.6.0 — Vérifier l'identité des fichiers Maven importés

- Une importation dont le nom de projet du rapport CycloneDX diffère de l'`artifactId` racine Maven est **bloquée par défaut côté serveur**. Pour un cas multi-module légitime, la confirmation et la justification explicites (12–240 caractères) sont enregistrées.
- Des empreintes SHA-256 du **contenu JSON ressérialisé par LegacyGuard** et du texte du POM fourni (si présent) sont stockées avec le résultat dérivé, de même qu'un SHA Git facultatif **déclaré mais non vérifié**. Cela n'atteste aucune provenance ni révision commune.
- Les anciens diagnostics restent lisibles. Un résultat antérieur avec des noms de projets différents affiche une mise en garde renforcée ; rien n'est effacé ou corrigé sans réimportation volontaire.

[Guide V1.6 et reproduction de l'erreur d'association de projets](docs/MAVEN_EVIDENCE_V16.md).

## V1.5.0 — Concordance Maven ↔ CycloneDX

Le panneau **Diagnostic Maven V0.6 / V1.5** compare les dépendances résolues dans un arbre `dependency:tree` fourni par l'utilisateur avec les composants du SBOM de la même application. Il affiche les **correspondances exactes**, les dépendances absentes du SBOM, les versions divergentes et les entrées présentes seulement dans le SBOM, avec des actions de vérification. Les composants explicitement non-Maven sont exclus de ce nouveau rapprochement.

Ce résultat **ne prouve pas** que les deux fichiers viennent du même commit, profil, module ou scope. Les statuts V1.5 décrivent uniquement des différences observées entre les artefacts fournis : aucune certification de sécurité ou de conformité n'est délivrée. L'aperçu conserve au maximum 120 anomalies, dont 60 visibles dans le navigateur, et les totaux portent sur toutes les entrées comparées. Les anciens diagnostics restent lisibles.

[Guide et démonstration V1.5](docs/MAVEN_EVIDENCE_V15.md).

## V1.4.0 — Pourquoi chaque dépendance n'a-t-elle pas été contrôlée ?

Pour les **nouveaux** scans, le tableau de bord détaille les dépendances non interrogées dans **Dépendances non interrogées · Diagnostic V1.4** : index SBOM, coordonnées, version, motif technique et action recommandée. L'export **Dépendances non interrogées CSV** contient toutes les lignes ; l'écran et le rapport HTML se limitent à 100 lignes pour éviter de bloquer le navigateur.

Motifs distingués : coordonnées Maven incomplètes, version manquante, écosystème non pris en charge par la vérification Maven, limite de 1 000 requêtes, échec de requête, réponse OSV invalide, pagination inachevée, batch non tenté après erreur et contrôle hors ligne non demandé. Une réponse de recherche OSV complète est comptée **par dépendance** ; une réponse interrompue n'est jamais assimilée à un contrôle complet.

**Sécurité et limites :** une dépendance non interrogée n'est pas déclarée vulnérable ; une requête réussie ne valide ni le code, ni les vulnérabilités non répertoriées, ni la fiabilité du SBOM. Les défaillances d'enrichissement d'avis peuvent rendre le scan `PARTIAL` même lorsque toutes les requêtes ont été achevées. Les rapports V1.3 et antérieurs conservent leurs données : si les motifs individuels n'ont pas été enregistrés, l'interface et l'export les affichent **indisponibles**, jamais inventés.

[Guide V1.4 et tests reproductibles](docs/OSV_GAPS_V14.md).

## V1.3.0 — Couverture des contrôles OSV

- Chaque nouveau rapport enregistre le nombre de composants de son **inventaire SBOM** et le nombre ayant reçu une réponse complète de recherche OSV. Une couverture de 5/5 n'est **pas** un certificat de sécurité ni une garantie que l'inventaire est exhaustif.
- Les composants non interrogés, erreurs d'interrogation, métadonnées de vulnérabilité incomplètes ou vérifications volontairement désactivées restent explicitement distingués du statut `CHECKED`.
- Les écrans et rapports HTML imprimables affichent la mesure de couverture et les limites correspondantes. Les anciens scans sans compteurs affichent « mesure indisponible » plutôt qu'un chiffre inventé. **Aucun rescan d'un rapport historique n'est effectué automatiquement.**
- Le modèle de sauvegarde local reste rétrocompatible. Tests Java et frontend couvrent scans complets, partiels, hors ligne et archives antérieures.

## V1.2.1 — Finition des rapports

Le tableau **Analyses récentes** et le **Détail du rapport** sont maintenant empilés sur toute la largeur, évitant la longue colonne étroite avec du vide à gauche. Les paragraphes techniques ont un espacement et une taille de texte plus lisibles.

Les statuts `DECLARED_GRAPH`, `TREE_AND_EFFECTIVE_POM`, `MISSING_FROM_SBOM`, `VERSION_MISMATCH` et les différences `dependencyManagement` sont présentés sous forme de libellés français dans l'interface et dans les exceptions Maven. Les **codes techniques originaux, rapports et exports ne sont pas modifiés**. Les avertissements historiques connus sont traduits à l'affichage, les textes inconnus sont conservés sans interprétation.

La présentation d'un même rapport remplace son contenu ; une capture longue peut répéter la barre latérale fixe lors de l'assemblage sans qu'il existe plusieurs rapports DOM. Voir les tests de non-régression dans `web/app.test.cjs` et `web/maven-evidence.test.cjs`.

## V1.2 — Tableau de bord en français, rôles lisibles et sessions expirables

- **Présentation** : le nom du rôle est maintenant sur une ligne distincte du badge LOCAL, menus et intitulés principaux harmonisés en français. La version d'application est **1.2.0**, tandis que les anciens modules gardent leur numéro technique.
- **Historique préservé** : les nouveaux avertissements et recommandations sont enregistrés en français ; les messages connus des rapports anciens sont traduits **uniquement à l'écran**, sans réécriture des JSON persistés. Les messages tiers ou inconnus restent inchangés.
- **Sessions durcies** : timeout serveur après **30 minutes d'inactivité** ou **8 heures maximum**, indépendamment de l'activité ; cookies en mémoire, en-têtes Cookie/CSRF dupliqués rejetés, rechargement sur expiration 401, déconnexion confirmée par le serveur. Les codes sont renouvelés à chaque démarrage.
- **Portée** : application locale uniquement ; aucun SSO, signature d'artefacts, code client arbitraire ou worker cloud privé.

[Guide et critères de test V1.2](docs/UX_SECURITY_V12.md).

## V1.1 — Session locale, droits et démonstration de worker VM public

La V1.1 ajoute une **connexion locale obligatoire** : le terminal de démarrage affiche trois **codes temporaires différents** (lecteur, validateur, administrateur). Entrez le code correspondant dans le navigateur. Les sessions restent en mémoire, utilisent un cookie HttpOnly/SameSite Strict et un jeton CSRF pour les modifications. **Les rôles sont contrôlés par l'API** : lecteur = consultation, validateur = consultation et revue des preuves/OSV, administrateur = gestion des scans et import Maven. Cliquer **Quitter** révoque la session.

**Attention :** codes éphémères affichés sur un ordinateur local ≠ authentification d'entreprise, SSO, preuve d'identité ou approbation par une tierce personne. Les codes changent à chaque redémarrage. Ne jamais exposer le port 8080 publiquement.

Un workflow supplémentaire, **Pinned public VM worker demo V1.1**, sépare l'**admission** (aucun build) de l'**exécution sur un runner GitHub-hébergé distinct** (six tests Maven sur un commit PetClinic public fixé par SHA). Aucun dépôt client, URL arbitraire, secret de déploiement ou commande libre n'est accepté. Ce n'est pas une VM client durcie ; le réseau sortant du runner n'est pas filtré et aucune approbation humaine indépendante n'est configurée.

Le tableau de bord affiche aussi un bilan de preuves plus lisible et les vérifications humaines à effectuer. Voir [le guide V1.1](docs/LOCAL_ACCESS_VM_V11.md).

## V1.0 — Première intégration du pipeline dans le tableau de bord

La section **Examiner les preuves du pipeline** permet d'importer **localement** un ZIP `petclinic-v09-audit-bundle` produit sur GitHub Actions et le **SHA-256 de son manifeste obtenu séparément du ZIP** dans les logs du job producteur. LegacyGuard vérifie les empreintes des fichiers, la provenance *déclarée* du projet PetClinic public épinglé, le patch Maven 5.3.8→5.3.9, les deux SBOM, les comptes de tests Surefire recalculés et le verdict Docker. **Aucun code téléchargé n'est exécuté ; aucune preuve n'est enregistrée.**

Un résultat `EVIDENCE_CONSISTENT_UNATTESTED` signifie uniquement que les pièces sont cohérentes avec l'empreinte **saisie par l'utilisateur**. Cela **ne prouve pas** la provenance cryptographiquement signée, l'absence de vulnérabilités, la compatibilité en production, une approbation par une tierce personne ou une autorisation d'exécuter des projets clients.

**Démo réelle** : [workflow public V0.9 réussi](https://github.com/Prince-Davy/new-project/actions/runs/50057068293) → artefact `petclinic-v09-audit-bundle` → empreinte externe du manifeste disponible dans les logs de l'étape *Seal allowlisted public evidence*. Voir [guide V1.0](docs/EVIDENCE_REVIEW_V10.md).

L'application demeure **locale, sans authentification ni multi-tenant**, et **n'est pas un produit SaaS prêt pour des clients**.

## Windows (PowerShell 5.1+)

Required: JDK **21 or newer**, `java` and `javac` on PATH. No Maven, Node or Docker installation is necessary to run the application.

```powershell
cd "$HOME\legacyguard"
git status                         # check local changes before updating
git pull --ff-only origin main
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

Open <http://127.0.0.1:8080>. Use **Charger la démo** for an offline sample or **Nouvelle analyse** to import a CycloneDX JSON file. When the OSV option is selected, Maven group/artifact/version coordinates are sent to the public OSV service; no source code is sent. **Rescan a SBOM online to obtain the new detailed metadata** — historical reports cannot be enriched retroactively without a new query.

To stop: `Ctrl+C` in the terminal running LegacyGuard. For a different port: `powershell -ExecutionPolicy Bypass -File .\run.ps1 -Port 9090`.

## Linux / macOS and validation

```bash
bash ./run.sh
bash ./test.sh
```

`test.sh` compiles Java 21 sources and runs pure Java/HTTP contract/integration tests. If Node 22+ is present, it checks JavaScript syntax and runs the frontend tests. The CI on GitHub runs these checks automatically.

## How to get a real SBOM

From the root of a **trusted, authorized Maven repository** (not an employer's private project):

```powershell
.\mvnw.cmd org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom "-DoutputFormat=json"
```

Import its `target/bom.json` file in the interface. Limit: 2 MiB / 10,000 component entries. Maven and its plugins **execute build code**, so generating an SBOM from an untrusted repository requires a sandbox. LegacyGuard itself **only reads** uploaded JSON.

## Nouveautés V0.9 — Vérification indépendante des preuves (deux runners GitHub)

La V0.9 ajoute **un second job GitHub Actions exécuté sur un runner distinct**, après les builds et les tests V0.8. Ce job ne lance ni Maven ni Docker : il contrôle les empreintes SHA-256 des fichiers de preuves, la provenance du projet public épinglé, le patch POM autorisé, les versions dans les deux SBOM, les véritables comptes de tests Surefire et le verdict du replay Docker. Toute divergence bloque la validation finale.

- `workflow_dispatch` demande la phrase explicite `APPROVE_PINNED_PUBLIC_PETCLINIC`. Cette confirmation ne constitue pas une revue indépendante ; les déclenchements `push` restent limités au même projet public figé.
- Deux artefacts supplémentaires : `petclinic-v09-audit-bundle` et `petclinic-v09-independent-verification`.
- **Aucun code client, aucune PR automatique, aucune autorisation de dépôt arbitraire**. Les empreintes SHA-256 ne sont pas des signatures cryptographiques ; les deux runners ont du réseau au niveau système pendant leurs étapes GitHub.
- **L'interface locale reste en V0.6.0.** V0.7–V0.9 enrichissent les workflows de validation, pas le tableau de bord.

[Lire les contrôles et les limites V0.9](docs/INDEPENDENT_EVIDENCE_V09.md).

## Nouveautés V0.8 — Revalidation Docker hors ligne (GitHub Actions uniquement)

La V0.8 complète la preuve de mise à jour V0.7 par un **second test Maven dans un conteneur Docker sans réseau**, limité à la copie candidate d'une révision publique et épinglée de Spring PetClinic.

- Le conteneur utilise `--network=none`, `mvn -o`, un système de fichiers racine en lecture seule, un processus non-root, zéro capacité supplémentaire, `no-new-privileges` et des quotas CPU/mémoire/PIDs.
- Les dépendances Maven ont été récupérées au préalable sur le runner GitHub hôte depuis le **projet public connu** : ne jamais réutiliser cette phase avec du code client non fiable.
- Le verdict `OFFLINE_CONSTRAINED_REPLAY_PASS` nécessite la réussite effective de la revalidation dans Docker. Un échec ou un timeout bloque la validation finale, tout en conservant les preuves.
- Le contrôle d'inventaire exige qu'une seule coordonnée de dépendance ait changé ; toute autre variation provoque un échec.
- **Un conteneur Docker n'est pas une VM isolée du noyau hôte.** Ce n'est pas un moteur de build SaaS prêt pour du code tiers.

[Contraintes de sécurité et utilisation V0.8](docs/SANDBOX_V08.md). L'application locale conserve la version d'interface **0.6.0** ; il n'y a pas de nouvel écran en V0.8.

## Nouveautés V0.7 — Pipeline de validation de mise à jour (GitHub Actions uniquement)

**V0.7 est une preuve technique séparée de l'interface locale V0.6**, qui ne change pas pour l'instant.

- Workflow `Pinned PetClinic remediation validation V0.7` : compare une ancienne révision officielle et épinglée de Spring PetClinic en deux copies indépendantes sur un runner GitHub-hosted temporaire.
- Patch strictement contrôlé de `org.webjars.npm:bootstrap` `5.3.8` → `5.3.9` **dans une copie uniquement** ; compilation et tests de chaque copie ; deux SBOM réels ; rapport JSON des différences et des tests.
- Contrôle OSV borné à ces deux coordonnées de versions publiques ; en cas d'erreur, `INCONCLUSIVE` (sans prétendre que le candidat est sûr).
- Échec de la validation si tests ou inventaires attendus manquent ; artefacts enregistrés même en cas d'échec.
- **Aucun code client, aucune PR automatique, aucun déploiement.** Maven exécute du code uniquement dans le runner GitHub pour ce commit public connu, et non dans le serveur LegacyGuard. Les projets non fiables nécessitent une isolation renforcée avant tout pilote.

[Procédure et limites V0.7](docs/REMEDIATION_VALIDATION_V07.md). Pour lancer un test, aller dans **GitHub > Actions > Pinned PetClinic remediation validation V0.7 > Run workflow**.

## Nouveautés V0.6 — Diagnostic Maven à partir des artefacts du build

Après avoir importé un SBOM CycloneDX, ouvrez le rapport et utilisez **Diagnostic Maven V0.6** : sélectionnez le JSON produit par Maven Dependency Plugin `dependency:tree` (`outputType=json`) et, facultativement, le XML produit par Maven Help Plugin `effective-pom`. LegacyGuard lit les fichiers sans exécuter Maven, rapproche les versions réellement résolues dans l'arbre de celles du SBOM et signale les écarts avec `dependencyManagement`. Les preuves dérivées sont enregistrées localement avec le rapport ; le **POM XML brut n'est pas conservé**.

- API : `GET` et `POST /api/v1/scans/{id}/maven-evidence`.
- Comparaisons : versions identiques ou divergentes, entrées résolues absentes du SBOM, entrées du SBOM absentes de l'arbre, chemins directs/transitifs et indications de versions gérées.
- Sécurité : limites de taille, XML DTD/entities rejetées, pas de réseau XML, aucune exécution de code du projet.
- **Limite :** les artefacts fournis doivent provenir du même projet, du même module, des mêmes profils et scopes. Le POM effectif ne prouve pas l'origine d'une version dans un BOM ; aucune compatibilité de correctif n'est démontrée.

**Démo immédiate sans Maven :** importez `samples/graph-demo-sbom.json` en mode hors ligne, puis dans le rapport V0.6 sélectionnez `samples/maven-demo-tree.json` et, facultativement, `samples/maven-demo-effective-pom.xml`. L'exemple illustre volontairement un écart de version et une dépendance absente du SBOM ; ces fichiers sont des **simulations**, pas la sortie d'un vrai build.\n\nVoir [docs/MAVEN_EVIDENCE_V06.md](docs/MAVEN_EVIDENCE_V06.md) pour les commandes exactes et l'interprétation.

## Nouveautés V0.5 — Graphe Maven déclaré et impact des remédiations

LegacyGuard lit les relations `dependencies` / `bom-ref` d'un fichier CycloneDX pour afficher les dépendances **directes déclarées**, **transitives déclarées**, chemins depuis l'application, références inconnues et coordonnées présentes en plusieurs versions. Il expose un **impact indicatif** dans chaque fiche de remédiation. Les scans enregistrés conservent le graphe après redémarrage. Importez `samples/graph-demo-sbom.json` pour tester cette fonction hors ligne.

**Important :** ce graphe provient du SBOM, pas d'une nouvelle résolution Maven. **L'origine des versions gérées par un BOM/parent POM reste inconnue**, et plusieurs versions dans un inventaire ne prouvent pas un conflit au runtime. Aucun correctif n'est appliqué, et aucune compatibilité n'est validée. Les rapports V0.4 importés avant cette mise à jour n'ont pas de graphe : régénérer et réimporter un SBOM complet.

- API : `GET /api/v1/scans/{id}/dependencies`
- Export complet : `GET /api/v1/scans/{id}/dependencies.csv`
- Interface : « Graphe Maven V0.5 », détection des versions multiples et chemins exemples.
- Rapport HTML : résumé du graphe avec limites de couverture affichées.
- Validation locale : `bash ./test.sh` ; test PetClinic épinglé dans GitHub Actions.

Consultez [docs/DEPENDENCY_GRAPH_V05.md](docs/DEPENDENCY_GRAPH_V05.md) pour le protocole et les limites.

## Nouveautés V0.4 — Contrôle OSV ciblé des candidats

Depuis une fiche de remédiation sur le tableau de bord, cliquez **Contrôler cette version sur OSV** pour interroger à nouveau une version candidate précise. Un POST JSON local à `/api/v1/scans/{id}/verify-candidate` déclenche une requête OSV `querybatch` **uniquement pour le package Maven et la version figurant déjà dans la fiche**. Cette opération est facultative, sans persistance des résultats et sans écriture sur le projet.

Trois réponses distinctes :
- `OSV_MATCHES_FOUND` : un ou plusieurs avis OSV correspondent encore à la version cible (y compris les nouveaux avis).
- `NO_OSV_MATCHES` : aucun avis OSV n'a été retourné à cette date pour **cette seule coordonnée**. **Ne prouve pas** que le projet soit corrigé, sûr ou compatible.
- `INCONCLUSIVE` : scan initial incomplet, coordonnées Maven absentes, interruption, erreur ou couverture OSV partielle.

L'API refuse les versions non proposées par la fiche, limite le corps JSON à 2 Kio et n'interroge qu'un composant par clic. La version n'est ni téléchargée ni compilée : pas de résolution des dépendances transitives, BOM, Maven metadata, artefacts publiés ou tests de non-régression. Aucune pull request ni modification du code n'est générée. Consultez [docs/REMEDIATION_V04.md](docs/REMEDIATION_V04.md) pour le protocole et les limites.

## Nouveautés V0.3 — Remediation Engine

- Fiches de remédiation **groupées par coordonnées Maven et version installée** ; indicateurs de métadonnées OSV manquantes.
- Versions candidates issues des événements `fixed` OSV, filtrées pour éviter les rétrogradations et les préversions évidentes ; classement heuristique de changements patch/mineur/majeur (PAS une garantie de compatibilité).
- API JSON dédiée `/api/v1/scans/{id}/remediations`, export CSV `/api/v1/scans/{id}/remediations.csv`, section du rapport HTML et vue web.
- Checklist de validation (exposition, graphe Maven, versions cibles, tests, rescan, revue humaine), **aucune modification automatique**.
- Historique V0.1/V0.2 compatible ; tests régressifs pour candidats, informations incomplètes, avis retirés, exports et injections HTML.

Consultez [docs/REMEDIATION_V03.md](docs/REMEDIATION_V03.md) pour les limites détaillées. Aucune version n'est "safe", corrigée ou approuvée par le simple fait d'apparaître ici.

## Features implemented in 0.2

- Dependency inventory, Java/Spring Boot discovery and reproducible local scans.
- Opt-in OSV `POST /v1/querybatch` with **pagination**, bounded batches, size/time limits, partial-status warnings.
- OSV `GET /v1/vulns/{id}` per returned advisory (capped at 60 unique advisories per scan), CVE aliases, source summary, **declared** severity, CVSS vector as raw source text, candidate `fixed` versions from matching **Maven ECOSYSTEM** ranges.
- Triage labels P0–P3 **only when the source explicitly declares a known severity**; otherwise `REVIEW`. These are **not CVSS-based severity scores, EPSS, reachability analysis or exploit confirmations**.
- Structured Java/Spring migration checklist with preconditions and tests, **not** automated refactoring.
- Complete advisory view grouped by affected component, with text/severity filters and source links.
- Checked-scan comparison for a single project; missing matches **do not prove remediation**.
- Local HTML report, browser Print → PDF, CSV export with spreadsheet-formula injection mitigation.
- Local JSON persistence, safe migration of existing 0.1 scans, no CDN, no tracking, no login.

## REST endpoints

| Method | Route | Description |
|---|---|---|
| `GET` | `/api/v1/health` | Local health |
| `GET` | `/api/v1/scans` | Reports in chronological order |
| `POST` | `/api/v1/scans?online=false` | CycloneDX JSON SBOM body, optional OSV lookup |
| `GET` | `/api/v1/scans/{id}` | Full JSON scan + migration plan |
| `GET` | `/api/v1/scans/{id}/report` | Printable HTML report |
| `GET` | `/api/v1/scans/{id}/vulnerabilities.csv` | Spreadsheet-safe CSV findings |
| `GET` | `/api/v1/scans/{id}/compare` | Delta with previous checked scan of same project when available |
| `GET` | `/api/v1/scans/{id}/remediations` | JSON remediation worksheet (unverified) |
| `GET` | `/api/v1/scans/{id}/remediations.csv` | CSV remediation worksheet (unverified) |
| `POST` | `/api/v1/scans/{id}/verify-candidate` | Opt-in OSV re-query of one worksheet candidate (`component`, `currentVersion`, `candidateVersion`) |
| `DELETE` | `/api/v1/scans/{id}` | Delete local report |

CLI: `bash ./run.sh --scan samples/demo-sbom.json [--online]` prints JSON to standard output.

## Interpretation and limitations

- `CHECKED`: all **queryable** Maven coordinates were checked and detailed data was obtained for returned records. Other SBOM components may remain outside coverage (listed in warnings).
- `PARTIAL`: one or more OSV query/detail tasks were incomplete or no package coordinates could be checked. Never treat missing findings as green.
- `NOT_CHECKED`: offline import; zero findings does **not** mean absence of vulnerabilities.
- `Signal /100` is the old **count-based capped** diagnostic indicator, **not** severity or CVSS. Prefer the actual findings and their declared metadata.
- `fixedVersions` are **candidates listed by an OSV advisory**, not independently safe versions or a guarantee of backward compatibility. Check all advisories affecting the chosen version, dependency graph, tests and runtime context before upgrading.
- Source severity may be absent. A CVSS *vector string* is stored for reference but not transformed into a numeric CVSS score or guessed classification.

Read [SECURITY.md](docs/SECURITY.md), [PRODUCT.md](docs/PRODUCT.md), [ROADMAP.md](docs/ROADMAP.md), [ARCHITECTURE.md](docs/ARCHITECTURE.md).

Official OSV API references: [querybatch](https://google.github.io/osv.dev/post-v1-querybatch/), [vulnerability detail](https://google.github.io/osv.dev/get-v1-vulns/).

**Employment/IP:** before prospecting as a freelancer, verify employer restrictions and ownership. Only import code and SBOMs you have the right to analyze. Product name is provisional pending trademark review. No open-source license is granted in this repository.

## Dashboard counting semantics (v0.2.1)

- **Applications distinctes:** distinct normalized SBOM project names, not scan/report count. Identical names from unrelated organizations could collide; organization/project identifiers are needed for SaaS.
- **Composants inventoriés:** sum of the **most recent** scan component count for each project name. This is not a globally deduplicated number of library artifacts.
- **Avis OSV distincts:** historical checked-scan findings, deduplicated by project name, affected component and advisory ID across repeated scans; **not** an active current-risk count. Partial and offline scans are not counted.
- **Scans OSV vérifiés:** count of historical checks, including repeated scans of one project.
- **Rapports enregistrés:** count of all saved scan reports.

Source reporting is insufficient to identify unique deployment instances; a future asset registry must distinguish organizations, deployments, and application versions.