package com.legacyguard;

import com.legacyguard.ProjectPatcher.PomFile;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;

/**
 * Spring Boot migration checks on spring-projects/spring-petclinic 28ea39c (Spring Boot 2.6.3, saved analysis and files
 * of that commit): MySQL coordinates moved in the patch, spring.datasource.* initialization and H2 2.x reported with
 * their lines and never rewritten, and a patch state that claims nothing beyond "generated". No network.
 */
public final class CompatibilityTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    static final Path FIXTURE = Path.of("tests/fixtures/petclinic-28ea39c");
    static final List<String> RESOURCES = List.of("src/main/resources/application.properties",
            "src/main/resources/application-mysql.properties", "src/main/resources/application-postgres.properties",
            "src/main/resources/db/h2/schema.sql", "src/main/resources/db/h2/data.sql", "src/main/resources/db/hsqldb/schema.sql");

    static ScanModel.Scan scan() throws IOException {
        try (InputStream in = new GZIPInputStream(Files.newInputStream(FIXTURE.resolve("scan.json.gz")))) {
            return ScanModel.Scan.fromMap(Json.object(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8))));
        }
    }

    static PomFile file(String path) throws IOException {
        return new PomFile(path, Files.readString(FIXTURE.resolve(path), StandardCharsets.UTF_8));
    }

    static List<PomFile> project(boolean resources) throws IOException {
        List<PomFile> files = new ArrayList<>(List.of(file("pom.xml")));
        if (resources) for (String r : RESOURCES) files.add(file(r));
        return files;
    }

    @SuppressWarnings("unchecked")
    static Map<String,Object> note(Map<String,Object> result, String id) {
        for (Object n : (List<Object>) result.get("compatibility"))
            if (id.equals(((Map<String,Object>) n).get("id"))) return (Map<String,Object>) n;
        return null;
    }

    @SuppressWarnings("unchecked")
    static List<String> locations(Map<String,Object> note) { return (List<String>) note.get("locations"); }

    @SuppressWarnings("unchecked")
    static String patchedPom(Map<String,Object> result) {
        for (Object f : (List<Object>) result.get("files"))
            if ("pom.xml".equals(((Map<String,Object>) f).get("path"))) return String.valueOf(((Map<String,Object>) f).get("patchedPom"));
        throw new AssertionError("pom.xml absent du résultat");
    }

    public static void main(String[] args) throws Exception {
        var scan = scan();
        ok("2.6.3".equals(scan.springBootVersion()), "analyse PetClinic : Spring Boot 2.6.3");

        // 1. MySQL: the versionless declaration follows Spring Boot 2.7.18 (2.7.8+ manages com.mysql:mysql-connector-j only).
        for (String mode : List.of("compatible", "extended")) {
            var r = ProjectPatcher.patch(project(true), scan, mode);
            String pom = patchedPom(r);
            ok(pom.contains("<groupId>com.mysql</groupId>") && pom.contains("<artifactId>mysql-connector-j</artifactId>")
                    && !pom.contains("mysql-connector-java"), mode + " : coordonnées MySQL déplacées");
            ok(pom.contains("<version>2.7.18</version>"), mode + " : parent Spring Boot 2.7.18");
            ok(List.of("pom.xml").equals(r.get("mysqlRelocated")), mode + " : relocalisation dans pom.xml");
            ok(Boolean.TRUE.equals(note(r, "MYSQL_COORDINATES").get("applied")), mode + " : note MySQL appliquée");
            ok(String.valueOf(r.get("patch")).contains("+      <artifactId>mysql-connector-j</artifactId>"), mode + " : relocalisation dans le diff");
            // Resources are read, never patched.
            ok(((List<?>) r.get("files")).stream().allMatch(f -> String.valueOf(((Map<?,?>) f).get("path")).equals("pom.xml")),
                    mode + " : seul pom.xml figure dans les fichiers du patch");
            ok(!String.valueOf(r.get("patch")).contains("application.properties") && !String.valueOf(r.get("patch")).contains(".sql"),
                    mode + " : aucune ressource modifiée");
            // The change list stays the advisory fixes: the relocation is not counted as one.
            ok(((List<?>) r.get("changes")).stream().noneMatch(c -> String.valueOf(((Map<?,?>) c).get("coordinate")).contains("mysql")),
                    mode + " : relocalisation hors liste des corrections");

            // 2. spring.datasource.* initialization: every declaration with file and line, renamed by the team.
            var sql = note(r, "SQL_INIT_PROPERTIES");
            ok(sql != null && Boolean.FALSE.equals(sql.get("applied")), mode + " : propriétés sql.init à vérifier");
            ok(locations(sql).containsAll(List.of("src/main/resources/application.properties:3", "src/main/resources/application.properties:4",
                    "src/main/resources/application-mysql.properties:7", "src/main/resources/application-postgres.properties:6"))
                    && locations(sql).size() == 4, mode + " : lignes sql.init " + locations(sql));
            ok(String.valueOf(sql.get("detail")).contains("spring.datasource.schema → spring.sql.init.schema-locations")
                    && String.valueOf(sql.get("detail")).contains("spring.datasource.data → spring.sql.init.data-locations")
                    && String.valueOf(sql.get("detail")).contains("spring.datasource.initialization-mode → spring.sql.init.mode"),
                    mode + " : renommages exacts");

            // 3. H2 1.4.200 → 2.1.214: IDENTITY lines of the H2 scripts only, restart statements for explicit ids, no rewrite.
            var h2 = note(r, "H2_V2");
            ok(h2 != null && Boolean.FALSE.equals(h2.get("applied")), mode + " : H2 2.x à vérifier");
            ok(String.valueOf(h2.get("title")).contains("1.4.200 → 2.1.214"), mode + " : versions H2 " + h2.get("title"));
            ok(locations(h2).equals(List.of("src/main/resources/db/h2/schema.sql:11", "src/main/resources/db/h2/schema.sql:18",
                    "src/main/resources/db/h2/schema.sql:31", "src/main/resources/db/h2/schema.sql:37",
                    "src/main/resources/db/h2/schema.sql:47", "src/main/resources/db/h2/schema.sql:58")), mode + " : lignes H2 " + locations(h2));
            String detail = String.valueOf(h2.get("detail"));
            for (String restart : List.of("ALTER TABLE vets ALTER COLUMN id RESTART WITH 7;", "ALTER TABLE specialties ALTER COLUMN id RESTART WITH 4;",
                    "ALTER TABLE types ALTER COLUMN id RESTART WITH 7;", "ALTER TABLE owners ALTER COLUMN id RESTART WITH 11;",
                    "ALTER TABLE pets ALTER COLUMN id RESTART WITH 14;", "ALTER TABLE visits ALTER COLUMN id RESTART WITH 5;"))
                ok(detail.contains(restart), mode + " : " + restart);
            ok(detail.contains("GENERATED BY DEFAULT AS IDENTITY") && detail.contains("ne modifie aucun script SQL"), mode + " : recommandation H2");

            // 4. State: generated, nothing else claimed.
            var v = Json.object(r.get("verification"));
            ok(Boolean.TRUE.equals(v.get("generated")) && "NOT_VERIFIED".equals(v.get("compiled")) && "NOT_VERIFIED".equals(v.get("tested"))
                    && "NOT_VERIFIED".equals(v.get("reanalysed")), mode + " : état du patch " + v);
            var lines = Main.verificationLines(r, false, false, "REANALYSE");
            ok(lines.get(0).equals("État du patch : généré. Compilation : non vérifiée. Tests : non vérifiés. Nouvelle analyse : non faite."),
                    mode + " : ligne d'état " + lines.get(0));
            ok(lines.get(1).contains("2 point(s) de compatibilité") && lines.get(1).contains("pas démontrée"), mode + " : points à traiter");
            ok(((List<?>) r.get("notes")).stream().anyMatch(n -> String.valueOf(n).startsWith("[à vérifier] H2 1.4.200")), mode + " : note H2 dans les notes");
            String body = GitHubPullRequest.body(scan, r, List.of(), mode);
            ok(body.contains("- [x] Généré par LegacyGuard") && body.contains("- [ ] Compilation vérifiée") && body.contains("- [ ] Tests vérifiés")
                    && body.contains("- [ ] Nouvelle analyse effectuée") && body.contains("2 point(s) de compatibilité à traiter"), mode + " : description de PR");
            ok(String.valueOf(r.get("predictedAdvisoriesAfter")).equals(mode.equals("extended") ? "43" : "69"),
                    mode + " : estimation " + r.get("predictedAdvisoriesAfter"));
        }

        // Without the resources: never silent.
        var bare = ProjectPatcher.patch(project(false), scan, "extended");
        ok(note(bare, "SQL_INIT_PROPERTIES") == null && note(bare, "SQL_INIT_PROPERTIES_UNCHECKED") != null, "sans ressources : sql.init à contrôler");
        ok(String.valueOf(note(bare, "H2_V2").get("detail")).contains("Aucun script SQL lu"), "sans ressources : H2 signalé quand même");
        ok(Boolean.TRUE.equals(note(bare, "MYSQL_COORDINATES").get("applied")), "sans ressources : MySQL déplacé");

        // An explicit MySQL version is the team's choice: reported, never changed.
        String pom = Files.readString(FIXTURE.resolve("pom.xml"), StandardCharsets.UTF_8)
                .replace("<artifactId>mysql-connector-java</artifactId>", "<artifactId>mysql-connector-java</artifactId>\n      <version>8.0.28</version>");
        var explicit = ProjectPatcher.patch(List.of(new PomFile("pom.xml", pom)), scan, "extended");
        ok(patchedPom(explicit).contains("<artifactId>mysql-connector-java</artifactId>"), "version explicite : coordonnées conservées");
        ok(note(explicit, "MYSQL_COORDINATES_EXPLICIT") != null && note(explicit, "MYSQL_COORDINATES") == null, "version explicite : signalée");

        // Thresholds.
        ok(Compatibility.crosses("2.6.3", "2.7.18", Compatibility.MYSQL_RELOCATED_IN), "2.6.3 → 2.7.18 franchit 2.7.8");
        ok(!Compatibility.crosses("2.6.3", "2.7.7", Compatibility.MYSQL_RELOCATED_IN), "2.6.3 → 2.7.7 ne franchit pas 2.7.8");
        ok(!Compatibility.crosses("2.7.8", "2.7.18", Compatibility.MYSQL_RELOCATED_IN), "déjà en 2.7.8");
        ok(!Compatibility.crosses("", "", Compatibility.MYSQL_RELOCATED_IN), "aucune montée Spring Boot");

        // Which files are read.
        ok(Compatibility.isResourceFile("src/main/resources/application.properties") && Compatibility.isResourceFile("api/src/main/resources/application-prod.yml")
                && Compatibility.isResourceFile("src/main/resources/db/migration/V1__init.sql"), "ressources lues");
        ok(!Compatibility.isResourceFile("src/main/resources/config/application.properties") && !Compatibility.isResourceFile("src/test/resources/application.properties")
                && !Compatibility.isResourceFile("src/main/resources/messages.properties") && !Compatibility.isResourceFile("schema.sql"), "ressources ignorées");
        ok(Compatibility.otherDatabase("src/main/resources/db/hsqldb/schema.sql") && Compatibility.otherDatabase("src/main/resources/schema-mysql.sql")
                && !Compatibility.otherDatabase("src/main/resources/db/h2/schema.sql") && !Compatibility.otherDatabase("src/main/resources/schema.sql"), "scripts d'autres bases");

        // Identity restarts: column lists, several rows, IF NOT EXISTS; an identity column not declared first is not guessed.
        var report = Compatibility.h2(List.of(new PomFile("src/main/resources/schema.sql", """
                CREATE TABLE IF NOT EXISTS owners (
                  id INTEGER IDENTITY PRIMARY KEY,
                  name VARCHAR(30)
                );
                CREATE TABLE tags (
                  label VARCHAR(30),
                  id INTEGER IDENTITY
                );
                """), new PomFile("src/main/resources/data.sql", """
                INSERT INTO owners (id, name) VALUES (3, 'a'), (12, 'b');
                INSERT INTO owners VALUES (7, 'c');
                INSERT INTO owners (name) VALUES ('d');
                INSERT INTO tags VALUES ('x', 40);
                """)), true);
        ok(report.restarts().equals(List.of("après src/main/resources/data.sql : ALTER TABLE owners ALTER COLUMN id RESTART WITH 13; "
                + "ALTER TABLE tags ALTER COLUMN id RESTART WITH 41;")), "redémarrages " + report.restarts());
        ok(report.identityLines().equals(List.of("src/main/resources/schema.sql:2", "src/main/resources/schema.sql:7")), "lignes IDENTITY " + report.identityLines());
        ok(report.toCheck().isEmpty(), "rien d'incertain " + report.toCheck());

        // Many SQL scripts (migrations): never a reason to refuse the patch; what was not read is said.
        List<PomFile> many = new ArrayList<>(project(true));
        for (int i = 0; i < ProjectPatcher.MAX_RESOURCES + 20; i++) many.add(new PomFile("src/main/resources/db/migration/V" + i + "__x.sql", "SELECT 1;"));
        var capped = ProjectPatcher.patch(many, scan, "extended");
        ok(((List<?>) capped.get("notes")).stream().anyMatch(n -> String.valueOf(n).contains("script(s) SQL non lu(s)")), "ressources plafonnées : signalé");
        try {
            ProjectPatcher.patch(List.of(new PomFile("src/main/resources/application.properties", "x=1")), scan, "extended");
            throw new AssertionError("des ressources seules ne sont pas un projet");
        } catch (IllegalArgumentException expected) {
            ok(expected.getMessage().contains("pom.xml"), "ressources seules : " + expected.getMessage());
        }

        // Gradle: the same relocation on a string literal, the plugin moved by the same patch.
        var gradle = ProjectPatcher.patch(List.of(
                new PomFile("settings.gradle", "rootProject.name = 'spring-petclinic'\n"),
                new PomFile("build.gradle", """
                        plugins {
                            id 'java'
                            id 'org.springframework.boot' version '2.6.3'
                            id 'io.spring.dependency-management' version '1.0.11.RELEASE'
                        }
                        dependencies {
                            implementation 'org.springframework.boot:spring-boot-starter-web'
                            runtimeOnly 'mysql:mysql-connector-java'
                            runtimeOnly "com.h2database:h2"
                        }
                        """)), scan, "extended");
        String gradlePatch = String.valueOf(gradle.get("patch"));
        ok(gradlePatch.contains("+    id 'org.springframework.boot' version '2.7.18'"), "Gradle : plugin 2.7.18 " + gradlePatch);
        ok(gradlePatch.contains("+    runtimeOnly 'com.mysql:mysql-connector-j'"), "Gradle : coordonnées MySQL déplacées");
        ok(List.of("build.gradle").equals(gradle.get("mysqlRelocated")), "Gradle : relocalisation dans build.gradle");
        ok(Boolean.TRUE.equals(Json.object(gradle.get("verification")).get("generated"))
                && "NOT_VERIFIED".equals(Json.object(gradle.get("verification")).get("compiled")), "Gradle : état du patch");
        ok(Main.verificationLines(gradle, true, false, "x").get(2).contains("./gradlew build -x test ; puis ./gradlew build"), "Gradle : commandes");

        System.out.println("CompatibilityTests OK");
    }
}
