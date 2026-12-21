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

- **Appliqué** : `mysql:mysql-connector-java` sans version devient `com.mysql:mysql-connector-j`, uniquement dans une
  déclaration de dépendance d'un module dont les versions viennent du Spring Boot mis à jour. Maven : héritage du parent
  ou import du BOM `spring-boot-dependencies` (version littérale ou propriété). Gradle : plugins Spring Boot et `io.spring.dependency-management`, ou import du BOM. À partir de
  Spring Boot 2.7.8, la version n'est gérée que sous ces nouvelles coordonnées. Les autres cas gardent leur texte et
  sont signalés : version explicite, catalogue de versions, affectation ou autre mention, module hors de cette gestion.
- **À vérifier** : les propriétés `spring.datasource.schema`, `.data`, `.initialization-mode`… retirées en 2.7.
  LegacyGuard les repère par leur chemin complet : clés pointées, imbrication YAML, plusieurs documents, forme relâchée.
  Chacune est listée avec fichier, ligne et nom de remplacement (`spring.sql.init.*`). Une forme qu'il ne sait pas lire
  avec certitude (mapping en ligne, ancre YAML) est signalée sans remplacement inventé. Les valeurs ne sont jamais
  affichées.
- **À vérifier** : le passage de H2 1.4.200 à 2.1.214.
  - Les lignes `INTEGER IDENTITY` des scripts H2 sont listées ; les scripts HSQLDB, MySQL et PostgreSQL sont ignorés.
    Les scripts sont lus instruction par instruction, commentaires et chaînes compris.
  - La commande `ALTER TABLE … RESTART WITH n` n'est donnée que si le maximum est certain pour les données de ces
    scripts. Il faut pour cela : tous les scripts SQL lus, des valeurs littérales, la borne du type respectée, le même
    nom de table partout et aucun identifiant généré mêlé aux identifiants explicites.
  - Un nom de table qui ne diffère que par son schéma (`person`, `PUBLIC.person`, `app.person`) rend le maximum
    incertain : aucun schéma n'est supposé.
  - Un `NULL` inséré dans une colonne d'identité est signalé : H2 2.x le refuse (SQLState 23502) ; écrire `DEFAULT`.
  - Ces règles ont été vérifiées en exécutant les recommandations dans H2 2.1.214.
  - Sinon, LegacyGuard indique la requête `SELECT MAX(id)` à lancer.
  - Aucun script SQL n'est réécrit.

Lecture des ressources : les fichiers `application*.properties|yml` à la racine de `src/main/resources` et les `.sql`
qu'elle contient sont lus en lecture seule.

- Ordre de lecture : fichiers application, puis scripts SQL, chacun par chemin.
- Limites : 100 fichiers, 512 Ko par fichier et 8 Mo en tout.
- Cette règle vaut pour la ligne de commande, l'interface et GitHub.
- Ce qui n'est pas lu (limites, fichier illisible, fichier non envoyé par le navigateur) est compté séparément pour les
  fichiers application et les scripts SQL, puis affiché. Cela n'empêche jamais le patch des fichiers de build.
- Les fichiers de build sont tous lus ; au-delà de leurs propres limites (300 fichiers, 2 Mo par fichier, 16 Mo en
  tout), la correction est refusée explicitement.

Limites : les points « à vérifier » ne remplacent pas les tests. Ne sont pas couverts :

- les variables d'environnement et les profils externes ;
- les scripts SQL hors de `src/main/resources` ;
- les bases fichier H2 existantes (export `SCRIPT` puis `RUNSCRIPT`) ;
- les mots réservés de H2 2.x.

L'état du patch indique toujours « compilation non vérifiée, tests non vérifiés, nouvelle analyse à faire », y compris
pour un `pom.xml` isolé. LegacyGuard n'exécute ni la compilation ni les tests.
