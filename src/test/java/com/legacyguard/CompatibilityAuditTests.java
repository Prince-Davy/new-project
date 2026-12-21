package com.legacyguard;

import com.legacyguard.ProjectPatcher.PomFile;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Counter-audit of PR 45 (commit ac85dd3): each defect reproduced on the audited version, then fixed.
 *   1. resources and build files: limits, order, visible omissions, CLI, API, GitHub (the interface: web/decision.test.cjs);
 *   2. H2: identity restarts only when the provided data make them certain;
 *   3. Gradle and Maven: the MySQL coordinates move only in dependency declarations under the upgraded Spring Boot;
 *   4. YAML: the full key path, never a neighbouring key;
 *   5. single pom.xml: verification and compatibility kept.
 * Every case prints its result, then the run fails if any case failed. No network.
 */
public final class CompatibilityAuditTests {
    private static final List<String> failures = new ArrayList<>();

    private static void check(String name, boolean value, Object detail) {
        System.out.println((value ? "OK     " : "ÉCHEC  ") + name + (value ? "" : " — " + detail));
        if (!value) failures.add(name);
    }

    private static void run(String name, ThrowingRunnable r) {
        try { r.run(); }
        catch (Throwable t) { check(name, false, t.getClass().getSimpleName() + " : " + t.getMessage()); }
    }

    interface ThrowingRunnable { void run() throws Exception; }

    static ScanModel.Scan scan;

    static String pom() throws Exception { return Files.readString(CompatibilityTests.FIXTURE.resolve("pom.xml"), StandardCharsets.UTF_8); }

    @SuppressWarnings("unchecked")
    static Map<String,Object> note(Map<String,Object> r, String id) {
        for (Object n : (List<Object>) r.getOrDefault("compatibility", List.of()))
            if (id.equals(((Map<String,Object>) n).get("id"))) return (Map<String,Object>) n;
        return null;
    }

    /** The file as the patch leaves it (the original text when unchanged). */
    static String patched(Map<String,Object> r, String path) throws Exception {
        for (Object f : Json.arrayOrEmpty(r.get("files"))) {
            var m = Json.object(f);
            if (path.equals(m.get("path"))) return Boolean.TRUE.equals(m.get("changed")) ? Json.string(m.get("patchedPom")) : "unchanged:<groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId>";
        }
        return "";
    }

    /** The PetClinic pom with its Spring Boot parent replaced by an imported spring-boot-dependencies BOM. */
    static String bomPom(boolean property) throws Exception {
        String pom = pom().replaceFirst("(?s)\\s*<parent>.*?</parent>", "");
        String version = property ? "${boot.version}" : "2.6.3";
        pom = pom.replace("</properties>", (property ? "  <boot.version>2.6.3</boot.version>\n  " : "") + "</properties>\n\n  <dependencyManagement>\n    <dependencies>\n"
                + "      <dependency>\n        <groupId>org.springframework.boot</groupId>\n        <artifactId>spring-boot-dependencies</artifactId>\n"
                + "          <version>" + version + "</version>\n        <type>pom</type>\n        <scope>import</scope>\n      </dependency>\n"
                + "    </dependencies>\n  </dependencyManagement>");
        return pom;
    }

    static String text(Map<String,Object> r) { return Json.stringify(r.get("notes")) + Json.stringify(r.get("compatibility")); }

    /** {"application": {"read","omitted"}, "sql": {"read","omitted"}} of a patch result, as "a/b s/t", or "absent". */
    static String coverage(Map<String,Object> r) {
        if (!(r.get("resourceCoverage") instanceof Map<?,?> c)) return "absent";
        var a = Json.object(c.get("application")); var s = Json.object(c.get("sql"));
        return a.get("read") + "/" + a.get("omitted") + " " + s.get("read") + "/" + s.get("omitted");
    }

    static Map<String,Object> h2(String... files) throws Exception {
        List<PomFile> list = new ArrayList<>(List.of(new PomFile("pom.xml", pom())));
        for (int i = 0; i < files.length; i += 2) list.add(new PomFile(files[i], files[i + 1]));
        return ProjectPatcher.patch(list, scan, "extended");
    }

    static String h2Detail(Map<String,Object> r) {
        var n = note(r, "H2_V2");
        return n == null ? "" : String.valueOf(n.get("detail"));
    }

    static Map<String,Object> gradle(String dependencies) {
        return ProjectPatcher.patch(List.of(
                new PomFile("settings.gradle", "rootProject.name = 'spring-petclinic'\n"),
                new PomFile("build.gradle", """
                        plugins {
                            id 'java'
                            id 'org.springframework.boot' version '2.6.3'
                            id 'io.spring.dependency-management' version '1.0.11.RELEASE'
                        }
                        dependencies {
                            implementation 'org.springframework.boot:spring-boot-starter-web'
                        %s
                        }
                        """.formatted(dependencies))), scan, "extended");
    }

    public static void main(String[] args) throws Exception {
        scan = CompatibilityTests.scan();

        // ---------------------------------------------------------------- 1. resources and build files
        Path dir = Files.createTempDirectory("lg-audit-");
        Files.writeString(dir.resolve("pom.xml"), pom());
        Path db = Files.createDirectories(dir.resolve("src/main/resources/db"));
        for (int i = 0; i < 300; i++) Files.writeString(db.resolve(String.format("V%03d__init.sql", i)), "SELECT " + i + ";\n");
        run("1a CLI : 1 pom.xml + 300 SQL acceptés, 100 lus, 200 omis comptés", () -> {
            var files = PatchCommand.projectPoms(dir);
            var r = ProjectPatcher.patch(files, scan, "extended");
            check("1a CLI : 1 pom.xml + 300 SQL acceptés, 100 lus, 200 omis comptés", "0/0 100/200".equals(coverage(r))
                    && ((List<?>) r.get("notes")).stream().anyMatch(n -> String.valueOf(n).contains("200 script(s) SQL non lu(s)")), coverage(r));
        });
        run("1b CLI : ressource > 2 Mio omise, patch de build conservé", () -> {
            Path big = Files.createTempDirectory("lg-audit-big-");
            Files.writeString(big.resolve("pom.xml"), pom());
            Files.createDirectories(big.resolve("src/main/resources"));
            Files.writeString(big.resolve("src/main/resources/data.sql"), "-- x\n".repeat(600_000));
            Files.write(big.resolve("src/main/resources/latin1.sql"), new byte[] {'S', 'E', 'L', (byte) 0xE9, ';'});
            Files.writeString(big.resolve("src/main/resources/application.properties"), "spring.datasource.data=classpath:data.sql\n");
            var r = ProjectPatcher.patch(PatchCommand.projectPoms(big), scan, "extended");
            check("1b CLI : ressource > 2 Mio omise, patch de build conservé", !String.valueOf(r.get("patch")).isEmpty() && "1/0 0/2".equals(coverage(r))
                    && note(r, "SQL_INIT_PROPERTIES") != null, coverage(r));
        });
        run("1c CLI : fichier de build > 2 Mio refusé explicitement", () -> {
            Path big = Files.createTempDirectory("lg-audit-bigpom-");
            Files.writeString(big.resolve("pom.xml"), pom().replace("</project>", "<!--" + "x".repeat(2_200_000) + "--></project>"));
            try { PatchCommand.projectPoms(big); check("1c CLI : fichier de build > 2 Mio refusé explicitement", false, "accepté"); }
            catch (IllegalArgumentException ex) { check("1c CLI : fichier de build > 2 Mio refusé explicitement", ex.getMessage().contains("pom.xml") && ex.getMessage().contains("2 Mo"), ex.getMessage()); }
        });
        run("1d moteur : 300 fichiers de build + 100 ressources acceptés", () -> {
            List<PomFile> files = new ArrayList<>();
            StringBuilder modules = new StringBuilder();
            for (int i = 0; i < 299; i++) {
                modules.append("<module>m").append(i).append("</module>");
                files.add(new PomFile("m" + i + "/pom.xml", "<project><modelVersion>4.0.0</modelVersion><parent><groupId>org.springframework.samples</groupId>"
                        + "<artifactId>spring-petclinic</artifactId><version>2.6.0</version></parent><artifactId>m" + i + "</artifactId></project>"));
            }
            files.add(0, new PomFile("pom.xml", pom().replace("</properties>", "</properties><modules>" + modules + "</modules>")));
            for (int i = 0; i < 100; i++) files.add(new PomFile("src/main/resources/db/s" + i + ".sql", "SELECT 1;"));
            var r = ProjectPatcher.patch(files, scan, "extended");
            check("1d moteur : 300 fichiers de build + 100 ressources acceptés", "0/0 100/0".equals(coverage(r)), coverage(r));
        });
        run("1e moteur : 301 fichiers de build refusés explicitement", () -> {
            List<PomFile> files = new ArrayList<>(List.of(new PomFile("pom.xml", pom())));
            for (int i = 0; i < 300; i++) files.add(new PomFile("m" + i + "/pom.xml", "<project><artifactId>m" + i + "</artifactId></project>"));
            try { ProjectPatcher.patch(files, scan, "extended"); check("1e moteur : 301 fichiers de build refusés explicitement", false, "accepté"); }
            catch (IllegalArgumentException ex) { check("1e moteur : 301 fichiers de build refusés explicitement", ex.getMessage().contains("fichiers de build"), ex.getMessage()); }
        });
        run("1f moteur : ordre des ressources déterministe (application d'abord)", () -> {
            List<PomFile> a = new ArrayList<>(List.of(new PomFile("pom.xml", pom())));
            for (int i = 0; i < 120; i++) a.add(new PomFile("src/main/resources/db/z" + i + ".sql", "SELECT 1;"));
            a.add(new PomFile("src/main/resources/application.properties", "spring.datasource.schema=classpath:x.sql\n"));
            List<PomFile> b = new ArrayList<>(a);
            java.util.Collections.reverse(b);
            var ra = ProjectPatcher.patch(a, scan, "extended");
            var rb = ProjectPatcher.patch(b, scan, "extended");
            check("1f moteur : ordre des ressources déterministe (application d'abord)", note(ra, "SQL_INIT_PROPERTIES") != null
                    && text(ra).equals(text(rb)) && "1/0 99/21".equals(coverage(ra)), coverage(ra) + " / " + coverage(rb));
        });

        var store = Files.createTempDirectory("lg-audit-api-");
        new ScanStore(store).save(scan);
        try (ApiServer server = new ApiServer(0, Path.of("."), store, new ScanEngine())) {
            server.start();
            var client = HttpClient.newHttpClient();
            URI project = URI.create("http://127.0.0.1:" + server.port() + "/api/v1/scans/" + scan.id() + "/project-patch?mode=extended");
            URI single = URI.create("http://127.0.0.1:" + server.port() + "/api/v1/scans/" + scan.id() + "/pom-patch?mode=extended");
            run("1g API : 300 SQL avant le pom.xml, aucune troncature silencieuse", () -> {
                List<Object> payload = new ArrayList<>();
                for (int i = 0; i < 300; i++) payload.add(Map.of("path", "src/main/resources/db/s" + i + ".sql", "content", "SELECT 1;"));
                payload.add(Map.of("path", "pom.xml", "content", pom()));
                var response = client.send(AuthTestClient.builder(server, project).header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(Json.stringify(Map.of("files", payload)))).build(), HttpResponse.BodyHandlers.ofString());
                var r = response.statusCode() == 200 ? Json.object(Json.parse(response.body())) : Map.<String,Object>of();
                check("1g API : 300 SQL avant le pom.xml, aucune troncature silencieuse", response.statusCode() == 200 && "0/0 100/200".equals(coverage(r)),
                        response.statusCode() + " " + coverage(r) + " " + response.body().substring(0, Math.min(160, response.body().length())));
            });
            run("1h API : omissions déclarées par l'interface reprises dans le résultat", () -> {
                String body = Json.stringify(Map.of("files", List.of(Map.of("path", "pom.xml", "content", pom())),
                        "omitted", Map.of("application", 1, "sql", 7)));
                var response = client.send(AuthTestClient.builder(server, project).header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
                var r = response.statusCode() == 200 ? Json.object(Json.parse(response.body())) : Map.<String,Object>of();
                check("1h API : omissions déclarées par l'interface reprises dans le résultat", "0/1 0/7".equals(coverage(r)), coverage(r));
            });
            run("1i API : requête proche du plafond de 24 Mio acceptée, ressources excédentaires omises", () -> {
                List<Object> payload = new ArrayList<>(List.of(Map.of("path", "pom.xml", "content", pom())));
                String chunk = "-- " + "x".repeat(500 * 1024 - 10) + "\n";
                for (int i = 0; i < 48; i++) payload.add(Map.of("path", "src/main/resources/db/big" + i + ".sql", "content", chunk));
                String body = Json.stringify(Map.of("files", payload));
                int size = body.getBytes(StandardCharsets.UTF_8).length;
                var response = client.send(AuthTestClient.builder(server, project).header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
                var r = response.statusCode() == 200 ? Json.object(Json.parse(response.body())) : Map.<String,Object>of();
                check("1i API : requête proche du plafond de 24 Mio acceptée, ressources excédentaires omises", size > 23 * 1024 * 1024
                        && response.statusCode() == 200 && coverage(r).startsWith("0/0 ") && !coverage(r).endsWith("/0"), size + " o, " + response.statusCode() + " " + coverage(r));
            });
            run("5c API pom.xml isolé : état et points de compatibilité conservés", () -> {
                var response = client.send(AuthTestClient.builder(server, single).header("Content-Type", "application/xml")
                        .POST(HttpRequest.BodyPublishers.ofString(pom())).build(), HttpResponse.BodyHandlers.ofString());
                var r = Json.object(Json.parse(response.body()));
                check("5c API pom.xml isolé : état et points de compatibilité conservés", r.get("verification") instanceof Map<?,?>
                        && note(r, "MYSQL_COORDINATES") != null, response.body().substring(0, 120));
            });
        }

        run("1j GitHub : 1 pom.xml + 300 SQL, omissions comptées, ordre déterministe", () -> {
            try (var fake = new GitHubPullRequestTests.FakeGitHub()) {
                fake.files.clear(); fake.modes.clear();
                fake.files.put("pom.xml", pom());
                fake.files.put("src/main/resources/application.properties", "spring.datasource.data=classpath:data.sql\n");
                for (int i = 0; i < 300; i++) fake.files.put("src/main/resources/db/s" + i + ".sql", "SELECT 1;");
                var result = new GitHubPullRequest(fake.api()).open(scan, new GitHubPullRequest.Request("acme/erp", "", "extended", GitHubPullRequestTests.TOKEN, true));
                long blobs = fake.requests.stream().filter(x -> x.contains("/git/blobs/")).count();
                String body = Json.string(fake.postedPull == null ? null : fake.postedPull.get("body"));
                check("1j GitHub : 1 pom.xml + 300 SQL, omissions comptées, ordre déterministe", blobs == 101 && body.contains("201 script(s) SQL non lu(s)")
                        && body.contains("application.properties:1"), blobs + " blobs ; " + Json.stringify(result.get("notes")));
            }
        });

        // ---------------------------------------------------------------- 2. H2
        run("2a H2 : INSERT multiligne, RESTART WITH 4 et jamais 2", () -> {
            var d = h2Detail(h2("src/main/resources/db/h2/schema.sql", """
                    CREATE TABLE person (id INTEGER IDENTITY PRIMARY KEY);
                    INSERT INTO person VALUES (1);
                    INSERT INTO person VALUES
                    (2), (3);
                    """));
            check("2a H2 : INSERT multiligne, RESTART WITH 4 et jamais 2", d.contains("ALTER TABLE person ALTER COLUMN id RESTART WITH 4;") && !d.contains("RESTART WITH 2"), d);
        });
        run("2b H2 : commentaires ignorés", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", """
                    CREATE TABLE t (id INTEGER IDENTITY PRIMARY KEY, label VARCHAR(20)); -- INSERT INTO t VALUES (90, 'x');
                    /* INSERT INTO t VALUES (99, 'y'); */
                    INSERT INTO t VALUES (5, 'a; -- not a comment');
                    -- INSERT INTO t VALUES (70, 'z');
                    """));
            check("2b H2 : commentaires ignorés", d.contains("ALTER TABLE t ALTER COLUMN id RESTART WITH 6;"), d);
        });
        run("2c H2 : colonnes réordonnées et colonne d'identité non première", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", """
                    CREATE TABLE tag (
                      label VARCHAR(20),
                      id INTEGER IDENTITY,
                      PRIMARY KEY (id)
                    );
                    INSERT INTO tag (label, id) VALUES ('a', 7);
                    INSERT INTO tag VALUES ('b', 12);
                    """));
            check("2c H2 : colonnes réordonnées et colonne d'identité non première", d.contains("ALTER TABLE tag ALTER COLUMN id RESTART WITH 13;"), d);
        });
        run("2d H2 : valeur non littérale, aucune commande chiffrée", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", """
                    CREATE TABLE t (id INTEGER IDENTITY PRIMARY KEY, n INT);
                    INSERT INTO t VALUES (3, 1);
                    INSERT INTO t VALUES (SELECT MAX(id) + 1 FROM t, 2);
                    """));
            check("2d H2 : valeur non littérale, aucune commande chiffrée", !d.contains("RESTART WITH 4") && d.contains("SELECT MAX(id) FROM t"), d);
        });
        run("2e H2 : tables homonymes dans deux modules, maximum par module", () -> {
            var d = h2Detail(h2("a/src/main/resources/schema.sql", "CREATE TABLE item (id INTEGER IDENTITY PRIMARY KEY);\nINSERT INTO item VALUES (2);\n",
                    "b/src/main/resources/schema.sql", "CREATE TABLE item (id INTEGER IDENTITY PRIMARY KEY);\nINSERT INTO item VALUES (40);\n"));
            check("2e H2 : tables homonymes dans deux modules, maximum par module", d.contains("RESTART WITH 3") && d.contains("RESTART WITH 41")
                    && d.contains("a/src/main/resources") && d.contains("b/src/main/resources"), d);
        });
        run("2f H2 : borne INTEGER dépassée, aucune commande chiffrée", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", "CREATE TABLE t (id INTEGER IDENTITY PRIMARY KEY);\nINSERT INTO t VALUES (2147483647);\n"));
            check("2f H2 : borne INTEGER dépassée, aucune commande chiffrée", !d.contains("RESTART WITH 2147483648") && d.contains("SELECT MAX(id) FROM t"), d);
        });
        run("2g H2 : scripts SQL omis, maximum présenté comme partiel", () -> {
            List<PomFile> files = new ArrayList<>(List.of(new PomFile("pom.xml", pom()),
                    new PomFile("src/main/resources/db/h2/schema.sql", "CREATE TABLE t (id INTEGER IDENTITY PRIMARY KEY);\nINSERT INTO t VALUES (3);\n")));
            for (int i = 0; i < 120; i++) files.add(new PomFile("src/main/resources/db/h2/z" + i + ".sql", "SELECT 1;"));
            var d = h2Detail(ProjectPatcher.patch(files, scan, "extended"));
            check("2g H2 : scripts SQL omis, maximum présenté comme partiel", !d.contains("RESTART WITH 4;") && d.contains("SELECT MAX(id) FROM t"), d);
        });
        run("2h H2 : scripts d'autres bases exclus, PetClinic inchangé", () -> {
            List<PomFile> files = new ArrayList<>(List.of(new PomFile("pom.xml", pom())));
            for (String p : CompatibilityTests.RESOURCES) files.add(CompatibilityTests.file(p));
            var d = h2Detail(ProjectPatcher.patch(files, scan, "extended"));
            var where = String.valueOf(note(ProjectPatcher.patch(files, scan, "extended"), "H2_V2").get("locations"));
            check("2h H2 : scripts d'autres bases exclus, PetClinic inchangé", d.contains("ALTER TABLE visits ALTER COLUMN id RESTART WITH 5;")
                    && d.contains("ALTER TABLE pets ALTER COLUMN id RESTART WITH 14;") && !where.contains("hsqldb"), d);
        });

        // ---------------------------------------------------------------- 3. Gradle and Maven
        run("3a Gradle : affectation def keep = '…' jamais modifiée", () -> {
            var r = gradle("    def keep = 'mysql:mysql-connector-java'");
            check("3a Gradle : affectation def keep = '…' jamais modifiée", !String.valueOf(r.get("patch")).contains("mysql-connector-j'")
                    && note(r, "MYSQL_COORDINATES_REVIEW") != null, r.get("patch"));
        });
        run("3b Gradle : version explicite signalée comme explicite, pas transitive", () -> {
            var r = gradle("    runtimeOnly 'mysql:mysql-connector-java:8.0.28'");
            check("3b Gradle : version explicite signalée comme explicite, pas transitive", !String.valueOf(r.get("patch")).contains("mysql-connector-j:")
                    && note(r, "MYSQL_COORDINATES_EXPLICIT") != null && note(r, "MYSQL_COORDINATES_TRANSITIVE") == null, text(r));
        });
        run("3c Gradle : déclaration réelle déplacée", () -> {
            var r = gradle("    runtimeOnly 'mysql:mysql-connector-java'");
            check("3c Gradle : déclaration réelle déplacée", String.valueOf(r.get("patch")).contains("+    runtimeOnly 'com.mysql:mysql-connector-j'"), r.get("patch"));
        });
        run("3d Gradle : commentaire jamais modifié", () -> {
            var r = gradle("    // runtimeOnly 'mysql:mysql-connector-java'\n    runtimeOnly 'mysql:mysql-connector-java'");
            String p = String.valueOf(r.get("patch"));
            check("3d Gradle : commentaire jamais modifié", p.contains("+    runtimeOnly 'com.mysql:mysql-connector-j'") && !p.contains("-    // runtimeOnly"), p);
        });
        run("3e Gradle Kotlin DSL : déclaration déplacée, val conservé", () -> {
            var r = ProjectPatcher.patch(List.of(
                    new PomFile("settings.gradle.kts", "rootProject.name = \"spring-petclinic\"\n"),
                    new PomFile("build.gradle.kts", """
                            plugins {
                                java
                                id("org.springframework.boot") version "2.6.3"
                                id("io.spring.dependency-management") version "1.0.11.RELEASE"
                            }
                            val driver = "mysql:mysql-connector-java"
                            dependencies {
                                runtimeOnly("mysql:mysql-connector-java")
                            }
                            """)), scan, "extended");
            String p = String.valueOf(r.get("patch"));
            check("3e Gradle Kotlin DSL : déclaration déplacée, val conservé", p.contains("+    runtimeOnly(\"com.mysql:mysql-connector-j\")")
                    && !p.contains("+val driver"), p);
        });
        run("3f Gradle multi-module : module sans gestion Spring Boot non modifié", () -> {
            var r = ProjectPatcher.patch(List.of(
                    new PomFile("settings.gradle", "rootProject.name = 'spring-petclinic'\ninclude 'web', 'tools'\n"),
                    new PomFile("build.gradle", "plugins {\n    id 'org.springframework.boot' version '2.6.3' apply false\n}\n"),
                    new PomFile("web/build.gradle", "plugins {\n    id 'org.springframework.boot'\n    id 'io.spring.dependency-management' version '1.0.11.RELEASE'\n}\n"
                            + "dependencies {\n    runtimeOnly 'mysql:mysql-connector-java'\n}\n"),
                    new PomFile("tools/build.gradle", "plugins {\n    id 'java'\n}\ndependencies {\n    runtimeOnly 'mysql:mysql-connector-java'\n}\n")), scan, "extended");
            String p = String.valueOf(r.get("patch"));
            // tools/build.gradle may receive version constraints (unchanged behaviour); its MySQL line is never changed.
            check("3f Gradle multi-module : module sans gestion Spring Boot non modifié", List.of("web/build.gradle").equals(r.get("mysqlRelocated"))
                    && p.split("\\+    runtimeOnly 'com.mysql:mysql-connector-j'", -1).length == 2 && !p.contains("-    runtimeOnly 'mysql:mysql-connector-java'\n+    constraints")
                    && String.valueOf(note(r, "MYSQL_COORDINATES_REVIEW").get("locations")).equals("[tools/build.gradle:5]"), p);
        });
        run("3g Maven : module hors gestion Spring Boot non modifié", () -> {
            String tool = "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>tool</artifactId><version>1</version>"
                    + "<dependencies><dependency><groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId></dependency></dependencies></project>";
            // A module of the reactor that does not inherit the Spring Boot parent: its versions are not managed by it.
            var r = ProjectPatcher.patch(List.of(new PomFile("pom.xml", pom().replace("</properties>", "</properties><modules><module>tool</module></modules>")),
                    new PomFile("tool/pom.xml", tool)), scan, "extended");
            String p = String.valueOf(r.get("patch"));
            var review = note(r, "MYSQL_COORDINATES_REVIEW");
            check("3g Maven : module hors gestion Spring Boot non modifié", p.contains("+      <artifactId>mysql-connector-j</artifactId>")
                    && List.of("pom.xml").equals(r.get("mysqlRelocated")) && patched(r, "tool/pom.xml").contains("<groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId>")
                    && review != null && String.valueOf(review.get("locations")).equals("[tool/pom.xml:1]"), Json.stringify(r.get("mysqlRelocated")) + " " + Json.stringify(review));
        });

        // ---------------------------------------------------------------- 4. YAML
        run("4a YAML : company.data et company.platform non signalés", () -> {
            var r = h2("src/main/resources/application.yml", "company:\n  data: local\n  platform: foo\n");
            check("4a YAML : company.data et company.platform non signalés", note(r, "SQL_INIT_PROPERTIES") == null, text(r));
        });
        run("4b YAML : vrai bloc spring.datasource signalé, voisin ignoré, valeurs jamais affichées", () -> {
            var r = h2("src/main/resources/application.yml", """
                    # spring.datasource.data: ignoré
                    spring:
                      datasource:
                        schema-password: s3cr3t-value   # commentaire
                        data: classpath:data.sql
                      jpa:
                        data: nope
                    company:
                      platform: foo
                    ---
                    spring.datasource:
                      initialization-mode: always
                    ---
                    spring.datasource.platform: h2
                    """);
            var n = note(r, "SQL_INIT_PROPERTIES");
            String where = n == null ? "" : String.valueOf(n.get("locations"));
            check("4b YAML : vrai bloc spring.datasource signalé, voisin ignoré, valeurs jamais affichées",
                    where.equals("[src/main/resources/application.yml:4, src/main/resources/application.yml:5, src/main/resources/application.yml:12, src/main/resources/application.yml:14]")
                            && !text(r).contains("s3cr3t") && !text(r).contains("classpath:data.sql"), where);
        });
        run("4c YAML : mapping en ligne signalé comme lecture incertaine, sans remplacement inventé", () -> {
            var r = h2("src/main/resources/application.yml", "spring:\n  datasource: {data: classpath:data.sql}\n");
            var n = note(r, "SQL_INIT_UNCERTAIN");
            check("4c YAML : mapping en ligne signalé comme lecture incertaine, sans remplacement inventé", n != null
                    && String.valueOf(n.get("locations")).contains("application.yml:2") && note(r, "SQL_INIT_PROPERTIES") == null && !text(r).contains("classpath:data.sql"), text(r));
        });
        run("4d properties : clé voisine et forme relâchée", () -> {
            var r = h2("src/main/resources/application.properties", "spring.datasource.data-locations-x=1\nspring.datasource.initializationMode=always\ncompany.data=x\n");
            var n = note(r, "SQL_INIT_PROPERTIES");
            check("4d properties : clé voisine et forme relâchée", n != null && String.valueOf(n.get("locations")).equals("[src/main/resources/application.properties:2]"), text(r));
        });

        // ---------------------------------------------------------------- 5. single pom.xml
        run("5a PomPatcher : verification et compatibility conservés", () -> {
            var r = PomPatcher.patch(pom(), scan, "extended");
            var v = r.get("verification") instanceof Map<?,?> m ? m : Map.of();
            check("5a PomPatcher : verification et compatibility conservés", Boolean.TRUE.equals(v.get("generated")) && "NOT_VERIFIED".equals(v.get("compiled"))
                    && note(r, "MYSQL_COORDINATES") != null && List.of("pom.xml").equals(r.get("mysqlRelocated")), Json.stringify(r.keySet()));
        });
        run("5b PomPatcher : generated faux quand rien n'est modifié", () -> {
            String done = pom().replace("<version>2.6.3</version>", "<version>2.7.18</version>");
            var r = PomPatcher.patch(done, scan, "extended");
            var v = r.get("verification") instanceof Map<?,?> m ? m : Map.of();
            boolean changed = !String.valueOf(r.get("diff")).isEmpty();
            check("5b PomPatcher : generated faux quand rien n'est modifié", Boolean.valueOf(changed).equals(v.get("generated")), changed + " " + v);
        });
        run("5d CLI --patch-pom pom.xml : état du patch affiché", () -> {
            Path p = Files.createTempDirectory("lg-audit-pom-").resolve("pom.xml");
            Files.writeString(p, pom());
            var buffer = new java.io.ByteArrayOutputStream();
            var previous = System.out;
            try {
                System.setOut(new java.io.PrintStream(buffer, true, StandardCharsets.UTF_8));
                PatchCommand.class.getDeclaredMethod("patchPom", Path.class, ScanModel.Scan.class, String.class, Path.class, boolean.class)
                        .invoke(null, p, scan, "extended", null, false);
            } finally { System.setOut(previous); }
            String out = buffer.toString(StandardCharsets.UTF_8);
            check("5d CLI --patch-pom pom.xml : état du patch affiché", out.contains("État du patch : généré. Compilation : non vérifiée.")
                    && out.contains("[appliqué dans le patch] Pilote MySQL"), out.length() > 300 ? out.substring(out.length() - 300) : out);
        });

        // ---------------------------------------------------------------- 6. Maven: imported Spring Boot BOM (f366af6)
        for (String mode : List.of("compatible", "extended")) {
            var parent = ProjectPatcher.patch(List.of(new PomFile("pom.xml", pom())), scan, mode);
            for (String variant : List.of("littérale", "${boot.version}")) {
                String name = "6 BOM importé, version " + variant + ", mode " + mode + " : MySQL déplacé, montée placée, estimation identique au parent";
                run(name, () -> {
                    var r = ProjectPatcher.patch(List.of(new PomFile("pom.xml", bomPom(variant.startsWith("$")))), scan, mode);
                    String p = String.valueOf(r.get("patch"));
                    boolean bomMoved = variant.startsWith("$") ? p.contains("+    <boot.version>2.7.18</boot.version>") : p.contains("+          <version>2.7.18</version>");
                    check(name, bomMoved && p.contains("+      <groupId>com.mysql</groupId>") && p.contains("+      <artifactId>mysql-connector-j</artifactId>")
                                    && List.of("pom.xml").equals(r.get("mysqlRelocated")) && note(r, "MYSQL_COORDINATES") != null
                                    && !text(r).contains("n'a pas pu être placée") && note(r, "SQL_INIT_PROPERTIES_UNCHECKED") != null
                                    && String.valueOf(r.get("predictedAdvisoriesAfter")).equals(String.valueOf(parent.get("predictedAdvisoriesAfter")))
                                    && String.valueOf(r.get("estimateAdjusted")).equals(String.valueOf(parent.get("estimateAdjusted"))),
                            r.get("predictedAdvisoriesAfter") + " (parent " + parent.get("predictedAdvisoriesAfter") + ") ajustée=" + r.get("estimateAdjusted")
                                    + " relocated=" + r.get("mysqlRelocated") + " " + (bomMoved ? "" : "BOM non modifié ") + Json.stringify(r.get("notes")).substring(0, 200));
                });
            }
        }
        run("6c BOM importé : seul le module qui l'importe est géré", () -> {
            String a = "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>a</artifactId><version>1</version>"
                    + "<dependencyManagement><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-dependencies</artifactId>"
                    + "<version>2.6.3</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>"
                    + "<dependencies><dependency><groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId></dependency></dependencies></project>";
            String b = "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>b</artifactId><version>1</version>"
                    + "<dependencies><dependency><groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId></dependency></dependencies></project>";
            String root = "<project><modelVersion>4.0.0</modelVersion><groupId>org.springframework.samples</groupId><artifactId>spring-petclinic</artifactId>"
                    + "<version>1</version><packaging>pom</packaging><modules><module>a</module><module>b</module></modules></project>";
            var r = ProjectPatcher.patch(List.of(new PomFile("pom.xml", root), new PomFile("a/pom.xml", a), new PomFile("b/pom.xml", b)), scan, "extended");
            var review = note(r, "MYSQL_COORDINATES_REVIEW");
            check("6c BOM importé : seul le module qui l'importe est géré", List.of("a/pom.xml").equals(r.get("mysqlRelocated"))
                    && patched(r, "a/pom.xml").contains("<groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId>")
                    && patched(r, "b/pom.xml").contains("<groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId>")
                    && review != null && String.valueOf(review.get("locations")).equals("[b/pom.xml:1]"), r.get("mysqlRelocated") + " " + Json.stringify(review));
        });

        // ---------------------------------------------------------------- 7. H2: numbers only when certain (f366af6)
        run("7a H2 : person et PUBLIC.person mélangés, aucune commande chiffrée", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", """
                    CREATE TABLE person (id INTEGER IDENTITY PRIMARY KEY);
                    INSERT INTO person VALUES (1);
                    INSERT INTO PUBLIC.person VALUES (2);
                    """));
            check("7a H2 : person et PUBLIC.person mélangés, aucune commande chiffrée", !d.contains("RESTART WITH 2;") && !d.contains("RESTART WITH 3;")
                    && d.contains("SELECT MAX(id) FROM person"), d);
        });
        run("7b H2 : identifiants générés puis explicites, aucune commande chiffrée", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", """
                    CREATE TABLE person (id INTEGER IDENTITY PRIMARY KEY);
                    INSERT INTO person DEFAULT VALUES;
                    INSERT INTO person DEFAULT VALUES;
                    INSERT INTO person VALUES (0);
                    """));
            check("7b H2 : identifiants générés puis explicites, aucune commande chiffrée", !d.contains("RESTART WITH 1;") && d.contains("SELECT MAX(id) FROM person"), d);
        });
        run("7c H2 : NULL ou colonne omise mêlés à des identifiants explicites, aucune commande chiffrée", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", """
                    CREATE TABLE person (id INTEGER IDENTITY PRIMARY KEY, name VARCHAR(9));
                    INSERT INTO person (name) VALUES ('a');
                    INSERT INTO person VALUES (NULL, 'b');
                    INSERT INTO person VALUES (10, 'c');
                    """));
            check("7c H2 : NULL ou colonne omise mêlés à des identifiants explicites, aucune commande chiffrée", !d.contains("RESTART WITH 11;")
                    && d.contains("SELECT MAX(id) FROM person") && d.contains("NULL inséré dans la colonne d'identité (src/main/resources/schema.sql:3), refusé par H2 2.x : écrivez DEFAULT"), d);
        });
        run("7d H2 : même nom qualifié partout, commande chiffrée conservée", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", """
                    CREATE TABLE PUBLIC.person (id INTEGER IDENTITY PRIMARY KEY);
                    INSERT INTO PUBLIC.person VALUES (1);
                    INSERT INTO public.PERSON VALUES (2);
                    """));
            check("7d H2 : même nom qualifié partout, commande chiffrée conservée", d.contains("ALTER TABLE PUBLIC.person ALTER COLUMN id RESTART WITH 3;"), d);
        });
        run("7e H2 : table créée dans un autre schéma que l'insertion, aucune commande chiffrée", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", """
                    CREATE TABLE app.person (id INTEGER IDENTITY PRIMARY KEY);
                    INSERT INTO app.person VALUES (4);
                    INSERT INTO person VALUES (9);
                    """));
            check("7e H2 : table créée dans un autre schéma que l'insertion, aucune commande chiffrée", !d.contains("RESTART WITH 5;") && !d.contains("RESTART WITH 10;")
                    && d.contains("SELECT MAX(id) FROM app.person"), d);
        });
        run("7f H2 : cas témoin, identifiants 1 et 2", () -> {
            var d = h2Detail(h2("src/main/resources/schema.sql", "CREATE TABLE person (id INTEGER IDENTITY PRIMARY KEY);\nINSERT INTO person VALUES (1);\nINSERT INTO person VALUES (2);\n"));
            check("7f H2 : cas témoin, identifiants 1 et 2", d.contains("ALTER TABLE person ALTER COLUMN id RESTART WITH 3;"), d);
        });

        if (!failures.isEmpty()) throw new AssertionError(failures.size() + " cas en échec : " + failures);
        System.out.println("CompatibilityAuditTests OK");
    }
}
