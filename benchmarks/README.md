# Corpus de référence

Neuf SBOM CycloneDX **réels**, générés avec `cyclonedx-maven-plugin` 2.7.11 et `cyclonedx-gradle-plugin` 1.8.2 à partir de projets types :

| Fichier | Profil |
|---|---|
| `boot-2.3-crm` | Spring Boot 2.3 (web, JPA, sécurité, Thymeleaf) |
| `boot-2.5-legacy-crm` | Spring Boot 2.5 (web, JPA, sécurité, actuator, PostgreSQL, POI, Guava) |
| `boot-2.7-platform-large` | Spring Boot 2.7, 161 dépendances (webflux, Mongo, Redis, Kafka, Batch, AMQP…) |
| `boot-2.6-erp-multimodule` | Spring Boot 2.6, **multi-modules** (6 `pom.xml` sur trois niveaux, parent intermédiaire, Tomcat figé dans un module, log4j 2.14.1) ; pom.xml dans `projects/` |
| `boot-3.2-api` | Spring Boot 3.2 (API REST, springdoc) |
| `gradle-8-kts-multiproject` | Projet **Gradle 8 Kotlin DSL** multi-projets, Spring Boot 3.0, catalogue `libs.versions.toml`, `gradle.properties`, propriété Boot redéfinie dans un module ; scripts dans `projects/` |
| `gradle-boot-3.1-service` | Projet **Gradle** Groovy, Spring Boot 3.1 ; scripts dans `projects/` |
| `plain-java-batch` | Java **sans framework** (log4j 2.14.1, jackson 2.9.8, commons-collections 3.2.1…) |
| `quarkus-2.7-service` | **Quarkus** 2.7 (pas de Spring) |

`benchmarks/run.sh` analyse chaque SBOM **en ligne** (OSV, CISA KEV, EPSS, Maven Central) et vérifie les règles : couverture, performance, cibles publiées et hors des plages affectées, montées majeures signalées, pas de pré-version, variantes conservées, familles cohérentes, KEV dans les décisions, plan Spring Boot, déterminisme, encodage UTF-8 en ligne de commande, blocs prêts à copier (pas de montée majeure ni de module Spring Boot, versions publiées, XML Maven valide), contrôle OSV de chaque version proposée, correction des `pom.xml` de `benchmarks/poms/` (XML valide, ni rétrogradation ni montée majeure, `<build>` intact), correction du projet multi-modules de `benchmarks/projects/` (aucune version de module sous la cible), correction des projets Gradle (scripts équilibrés, ni rétrogradation, seconde passe sans effet), nouvelles dépendances étudiées et comptées dans l'estimation.

Le workflow `Corpus de référence` le lance sur chaque PR qui touche au code, chaque lundi et à la demande. Pour ajouter un projet : déposer son SBOM CycloneDX JSON ici sous le nom `<profil>.cdx.json`.
