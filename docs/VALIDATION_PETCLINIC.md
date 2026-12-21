# Validation sur une vraie application Java : Spring PetClinic

Cette procédure valide **l'import CycloneDX** de LegacyGuard sur un projet open source réel et reproductible.

## Source de référence

- Projet : https://github.com/spring-projects/spring-petclinic
- Révision épinglée (CI) : `3be767b4d6ebde5e331302c546d31a3e6884737c`
- Le workflow `.github/workflows/petclinic-smoke.yml` télécharge ce commit dans un runner GitHub isolé.
- Le SBOM est créé à l'aide du plugin CycloneDX Maven 2.9.3.
- Le scanner LegacyGuard importe le SBOM **hors ligne** et vérifie que les composants sont reconnus.

Le test **ne démontre pas** l'absence de vulnérabilité : OSV n'est pas interrogé automatiquement par ce workflow. L'analyse en ligne reste un contrôle distinct, dépendant des données OSV disponibles le jour du scan.

## Test automatisé

Ouvrir **Actions > Real-world PetClinic smoke test** puis sélectionner **Run workflow**. Le test démarre aussi sur les modifications du moteur Java ou de son workflow.

Une exécution réussie fournit les artefacts :
- `petclinic-source/target/bom.json` : inventaire logiciel réel ;
- `petclinic-scan.json` : résultat d'import LegacyGuard.

Le téléchargement de ces artefacts est disponible dans la page de l'exécution GitHub Actions pendant 7 jours.

## Reproduire sur Windows PowerShell (facultatif)

Utiliser du code open source de confiance ; **Maven exécute des plugins**, donc ne pas lancer les commandes sur des repositories inconnus ou professionnels sans autorisation.

```powershell
cd $HOME
git clone https://github.com/spring-projects/spring-petclinic.git petclinic-reference
cd petclinic-reference

# Pour reproduire exactement la version testée sur GitHub :
git checkout 3be767b4d6ebde5e331302c546d31a3e6884737c

.\mvnw.cmd -B org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom "-DoutputFormat=json"
Test-Path .\target\bom.json
```

Dans LegacyGuard (http://127.0.0.1:8080), cliquer **Nouvelle analyse** et importer `$HOME\petclinic-reference\target\bom.json`.

Pour tester OSV, cocher l'option de vérification en ligne. Les noms et versions des composants Maven sont alors transmis à OSV.dev. Un score ou un nombre d'avis ne constitue ni une preuve de vulnérabilité exploitable ni une certification de sécurité.

## Critères d'acceptation

- Le fichier SBOM existe et est conforme au JSON attendu par LegacyGuard.
- L'import ne provoque aucune exception.
- Le résultat contient au moins 10 composants et un nom d'application.
- Le statut est `NOT_CHECKED` pour ce test hors ligne (important : aucun contrôle de vulnérabilités n'a été exécuté).
- Toute régression d'import fait échouer la CI.

Si ce test échoue, vérifier d'abord la compatibilité des versions Maven/CycloneDX et le format du SBOM avant de modifier le moteur.

## Migration Spring Boot 2.6.3 → 2.7.18 (commit `28ea39c`, depuis 2.3.2)

Le workflow `.github/workflows/petclinic-compat.yml` rejoue la correction sur `spring-projects/spring-petclinic`
`28ea39cb0c501d638f8fdc04d6fbd9653453ea98` (Spring Boot 2.6.3, Java 8), dans les modes compatible et étendu, avec
`tests/petclinic-compat.sh`. Chaque état du patch est contrôlé séparément :

1. **Généré** : `init` écrit `legacyguard.patch` (pom.xml seul) avec ses points de compatibilité ;
2. **Compilé** : le patch seul compile (`mvn -DskipTests package`) ;
3. **Testé** : le patch seul est testé et son résultat est enregistré tel quel. Il échoue, comme annoncé par les points
   « à vérifier ». Les trois recommandations de LegacyGuard sont ensuite appliquées par le test (jamais par LegacyGuard) :
   40 tests exécutés, aucun échec, 1 test désactivé en amont ;
4. **Réanalysé** : une nouvelle analyse du projet patché donne exactement l'estimation.

| Mode | Avis avant | Patch seul : compilation | Patch seul : tests | Avec les recommandations | Estimé / mesuré après |
|---|---|---|---|---|---|
| compatible | 142 | réussie (échouait en 2.3.1) | 12 erreurs sur 40 | 40 exécutés, 0 échec, 1 désactivé | 69 / 69 |
| étendu | 142 | réussie (échouait en 2.3.1) | 12 erreurs sur 40 | 40 exécutés, 0 échec, 1 désactivé | 43 / 43 |

Mesures du 21/12/2026 (données OSV de ce jour). Le test compare l'estimation et la mesure du même jour, pas des
nombres figés.

Ce que fait le patch et ce qu'il laisse à l'équipe :

- **Appliqué** : `mysql:mysql-connector-java` sans version devient `com.mysql:mysql-connector-j`. À partir de
  Spring Boot 2.7.8, la version n'est gérée que sous ces coordonnées. Une version explicite n'est jamais modifiée : elle
  est seulement signalée.
- **À vérifier** : les propriétés `spring.datasource.schema`, `.data` et `.initialization-mode`, retirées en 2.7, sont
  listées avec fichier, ligne et nom de remplacement (`spring.sql.init.*`).
- **À vérifier** : le passage de H2 1.4.200 à 2.1.214. Les lignes `INTEGER IDENTITY` des scripts H2 sont listées, et les
  scripts HSQLDB, MySQL et PostgreSQL ignorés. Pour chaque table qui reçoit des identifiants explicites, LegacyGuard
  calcule la commande `ALTER TABLE … ALTER COLUMN id RESTART WITH n`. Il ne réécrit aucun script SQL.

Limites : les points « à vérifier » reposent sur une lecture des fichiers (`application*.properties|yml` à la racine
de `src/main/resources`, scripts `.sql` dessous : 100 fichiers et 512 Ko par fichier au plus) et ne remplacent pas les
tests. Ne sont pas couverts : les variables d'environnement, les profils externes, les bases fichier H2 existantes
(export `SCRIPT` puis `RUNSCRIPT`) et les mots réservés de H2 2.x. L'état du patch indique toujours
« compilation non vérifiée, tests non vérifiés, nouvelle analyse à faire ». LegacyGuard n'exécute ni la compilation
ni les tests.
