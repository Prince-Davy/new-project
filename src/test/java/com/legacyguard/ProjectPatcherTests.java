package com.legacyguard;

import com.legacyguard.ProjectPatcher.PomFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Multi-module projects: each version changed in the pom that governs it. No network. */
public final class ProjectPatcherTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    static final String ROOT = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <parent>
                    <groupId>org.springframework.boot</groupId>
                    <artifactId>spring-boot-starter-parent</artifactId>
                    <version>2.5.0</version>
                    <relativePath/>
                </parent>
                <groupId>com.example</groupId>
                <artifactId>parent</artifactId>
                <version>1.0.0</version>
                <packaging>pom</packaging>
                <modules>
                    <module>api</module>
                    <module>core</module>
                    <module>batch</module>
                    <module>tools</module>
                </modules>
                <properties>
                    <java.version>11</java.version>
                    <el.version>9.0.46</el.version>
                </properties>
            </project>
            """;
    static final String API = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <parent>
                    <groupId>com.example</groupId>
                    <artifactId>parent</artifactId>
                    <version>1.0.0</version>
                </parent>
                <artifactId>api</artifactId>
                <properties>
                    <logback.version>1.2.3</logback.version>
                </properties>
                <dependencies>
                    <dependency>
                        <groupId>org.springframework.boot</groupId>
                        <artifactId>spring-boot-starter-web</artifactId>
                    </dependency>
                </dependencies>
            </project>
            """;
    static final String CORE = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <parent>
                    <groupId>com.example</groupId>
                    <artifactId>parent</artifactId>
                    <version>1.0.0</version>
                </parent>
                <artifactId>core</artifactId>
                <dependencies>
                    <dependency>
                        <groupId>org.apache.tomcat.embed</groupId>
                        <artifactId>tomcat-embed-el</artifactId>
                        <version>${el.version}</version>
                    </dependency>
                </dependencies>
            </project>
            """;
    static final String BATCH = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <parent>
                    <groupId>com.example</groupId>
                    <artifactId>parent</artifactId>
                    <version>1.0.0</version>
                    <relativePath>../pom.xml</relativePath>
                </parent>
                <artifactId>batch</artifactId>
                <packaging>pom</packaging>
                <modules>
                    <module>worker</module>
                </modules>
            </project>
            """;
    static final String WORKER = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <parent>
                    <groupId>com.example</groupId>
                    <artifactId>batch</artifactId>
                    <version>1.0.0</version>
                </parent>
                <artifactId>worker</artifactId>
                <dependencies>
                    <dependency>
                        <groupId>ch.qos.logback</groupId>
                        <artifactId>logback-core</artifactId>
                        <version>1.2.3</version>
                    </dependency>
                </dependencies>
            </project>
            """;
    /** A module of the reactor that inherits Spring Boot directly: a second inheritance chain. */
    static final String TOOLS = """
            <?xml version="1.0" encoding="UTF-8"?>
            <project>
                <modelVersion>4.0.0</modelVersion>
                <parent>
                    <groupId>org.springframework.boot</groupId>
                    <artifactId>spring-boot-starter-parent</artifactId>
                    <version>2.5.0</version>
                    <relativePath/>
                </parent>
                <groupId>com.example</groupId>
                <artifactId>tools</artifactId>
                <version>1.0.0</version>
            </project>
            """;

    static List<PomFile> project() {
        return List.of(new PomFile("pom.xml", ROOT), new PomFile("api/pom.xml", API), new PomFile("core/pom.xml", CORE),
                new PomFile("batch/pom.xml", BATCH), new PomFile("batch/worker/pom.xml", WORKER), new PomFile("tools/pom.xml", TOOLS));
    }

    @SuppressWarnings("unchecked")
    private static Map<String,String> patched(Map<String,Object> result) {
        Map<String,String> out = new java.util.LinkedHashMap<>();
        for (Object raw : (List<Object>) result.get("files")) {
            var f = Json.object(raw);
            if (Boolean.TRUE.equals(f.get("changed"))) out.put(Json.string(f.get("path")), Json.string(f.get("patchedPom")));
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static void multiModule() throws Exception {
        var result = ProjectPatcher.patch(project(), OverrideSnippetsTests.sample(), "compatible");
        var files = patched(result);
        String root = files.get("pom.xml"), api = files.get("api/pom.xml"), worker = files.get("batch/worker/pom.xml"),
                tools = files.get("tools/pom.xml");
        ok(root != null && api != null && worker != null && tools != null, "changed files: " + files.keySet());
        ok(!files.containsKey("core/pom.xml") && !files.containsKey("batch/pom.xml"),
                "modules whose versions live elsewhere are not touched: " + files.keySet());
        ok(root.contains("<version>2.7.18</version>\n        <relativePath/>"), "root raises the Spring Boot parent");
        ok(root.contains("<el.version>9.0.125</el.version>"), "a module's ${el.version} is changed where the root defines it");
        ok(root.contains("<logback.version>1.2.13</logback.version>") && root.contains("<tomcat.version>9.0.125</tomcat.version>"),
                "Spring Boot properties set once, at the top of the chain");
        ok(api.contains("<logback.version>1.2.13</logback.version>") && !api.contains("1.2.3"),
                "a module overriding a Spring Boot property is updated too, otherwise it would keep 1.2.3");
        ok(worker.contains("<version>1.2.13</version>") && !worker.contains("1.2.3"), "a literal version deep in the tree is changed in place");
        ok(tools.contains("<version>2.7.18</version>") && tools.contains("<logback.version>1.2.13</logback.version>")
                        && tools.contains("<artifactId>tomcat-embed-el</artifactId>"),
                "a second chain inheriting Spring Boot directly gets its own parent, properties and management");
        ok(root.contains("<artifactId>tomcat-embed-el</artifactId>\n                <version>${el.version}</version>"),
                "transitive use in other modules: the root manages the artifact too, through the property it already defines");
        for (String text : files.values()) PomModel.parse(text);

        var changes = (List<Map<String,Object>>) result.get("changes");
        ok(changes.stream().allMatch(c -> !Json.string(c.get("file")).isEmpty()), "every change names its file");
        ok(changes.stream().anyMatch(c -> "PROJECT_PROPERTY".equals(c.get("how")) && "pom.xml".equals(c.get("file"))
                && "org.apache.tomcat.embed:tomcat-embed-el".equals(c.get("coordinate"))), "property change reported on the root: " + changes);
        var modules = (List<Map<String,Object>>) result.get("modules");
        ok(modules.stream().anyMatch(m -> "batch/worker/pom.xml".equals(m.get("path")) && "batch/pom.xml".equals(m.get("parent"))),
                "nested parent linked through the default ../pom.xml: " + modules);
        ok("11".equals(result.get("javaVersion")), "Java read through the parent: " + result.get("javaVersion"));
        ok(((List<?>) result.get("notes")).stream().noneMatch(n -> n.toString().contains("non fourni")), "complete project: no missing-file note");

        String patch = (String) result.get("patch");
        ok(patch.contains("diff --git a/api/pom.xml b/api/pom.xml") && !patch.contains("core/pom.xml"), "combined patch, changed files only");
        gitApply(project(), patch, files);

        var extended = ProjectPatcher.patch(project(), OverrideSnippetsTests.sample(), "extended");
        ok(patched(extended).get("pom.xml").contains("<jackson-bom.version>2.15.0</jackson-bom.version>"), "extended mode adds its own entries");
    }

    /** The combined patch applies with git onto the original files and gives exactly the patched files. */
    static void gitApply(List<PomFile> originals, String patch, Map<String,String> expected) throws Exception {
        Path dir = Files.createTempDirectory("lg-patch");
        try {
            for (PomFile f : originals) {
                Path file = dir.resolve(f.path());
                Files.createDirectories(file.getParent());
                Files.writeString(file, f.text(), StandardCharsets.UTF_8);
            }
            Files.writeString(dir.resolve("legacyguard.patch"), patch, StandardCharsets.UTF_8);
            Process p;
            try {
                p = new ProcessBuilder("git", "apply", "--whitespace=nowarn", "legacyguard.patch").directory(dir.toFile())
                        .redirectErrorStream(true).start();
            } catch (java.io.IOException noGit) {
                System.out.println("SKIP: git absent, patch application not checked");
                return;
            }
            String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            ok(p.waitFor(30, TimeUnit.SECONDS) && p.exitValue() == 0, "git apply refused the patch: " + output + "\n" + patch);
            for (var e : expected.entrySet())
                ok(Files.readString(dir.resolve(e.getKey()), StandardCharsets.UTF_8).equals(e.getValue()), "git apply result differs for " + e.getKey());
        } finally {
            try (var walk = Files.walk(dir)) { walk.sorted(java.util.Comparator.reverseOrder()).forEach(x -> x.toFile().delete()); }
        }
    }

    private static void partialUploads() {
        var onlyRoot = ProjectPatcher.patch(List.of(new PomFile("pom.xml", ROOT)), OverrideSnippetsTests.sample(), "compatible");
        ok(((List<?>) onlyRoot.get("notes")).stream().anyMatch(n -> n.toString().startsWith("Modules déclarés mais non fournis (api/pom.xml")),
                "modules listed but not provided are named: " + onlyRoot.get("notes"));
        var onlyCore = ProjectPatcher.patch(List.of(new PomFile("core/pom.xml", CORE)), OverrideSnippetsTests.sample(), "compatible");
        ok(((List<?>) onlyCore.get("notes")).stream().anyMatch(n -> n.toString().contains("parent com.example:parent attendu en pom.xml")),
                "a missing local parent is named: " + onlyCore.get("notes"));
    }

    @SuppressWarnings("unchecked")
    private static void reactorOnly() {
        List<PomFile> files = new ArrayList<>(project());
        String fixture = WORKER.replace("<artifactId>worker</artifactId>", "<artifactId>fixture</artifactId>");
        files.add(new PomFile("batch/worker/src/test/resources/projects/basic/pom.xml", fixture));
        files.add(new PomFile("sandbox/pom.xml", WORKER.replace("<artifactId>worker</artifactId>", "<artifactId>sandbox</artifactId>")));
        var result = ProjectPatcher.patch(files, OverrideSnippetsTests.sample(), "compatible");
        var changed = patched(result).keySet();
        ok(!changed.contains("batch/worker/src/test/resources/projects/basic/pom.xml") && !changed.contains("sandbox/pom.xml"),
                "test fixtures and poms outside the reactor are never modified: " + changed);
        ok(changed.contains("batch/worker/pom.xml"), "reactor modules still patched");
        ok(((List<Object>) result.get("files")).size() == 6, "ignored poms are not listed as project files");
        ok(((List<?>) result.get("notes")).stream().anyMatch(n -> n.toString().startsWith("2 pom.xml hors du projet Maven ignoré(s)")),
                "ignored poms are reported: " + result.get("notes"));
        String profiled = ROOT.replace("<module>tools</module>\n    </modules>", "</modules>\n    <profiles><profile><id>tools</id><modules><module>tools</module></modules></profile></profiles>");
        List<PomFile> withProfile = new ArrayList<>(project());
        ok(!profiled.equals(ROOT) && !profiled.contains("<module>tools</module>\n    </modules>"), "the profile variant moves tools into a profile");
        withProfile.set(0, new PomFile("pom.xml", profiled));
        ok(patched(ProjectPatcher.patch(withProfile, OverrideSnippetsTests.sample(), "compatible")).containsKey("tools/pom.xml"),
                "modules declared in a profile belong to the reactor");
        var noRoot = ProjectPatcher.patch(List.of(new PomFile("service-a/pom.xml", TOOLS),
                new PomFile("service-a/src/it/demo/pom.xml", TOOLS)), OverrideSnippetsTests.sample(), "compatible");
        ok(patched(noRoot).keySet().equals(java.util.Set.of("service-a/pom.xml")), "without a root pom, src/ fixtures stay untouched");
    }

    private static void inheritedProperty() {
        String pom = TOOLS.replace("</project>", """
                    <dependencies>
                        <dependency>
                            <groupId>ch.qos.logback</groupId>
                            <artifactId>logback-core</artifactId>
                            <version>${logback.version}</version>
                        </dependency>
                    </dependencies>
                </project>
                """);
        var result = PomPatcher.patch(pom, OverrideSnippetsTests.sample(), "compatible");
        String patched = (String) result.get("patchedPom");
        ok(patched.contains("<logback.version>1.2.13</logback.version>") && patched.contains("<version>${logback.version}</version>"),
                "a property inherited from an external parent is redefined in the project, the reference kept");
        ok(patched.indexOf("<logback.version>") == patched.lastIndexOf("<logback.version>"), "defined once");
    }

    private static void aggregatorOnly() {
        String aggregator = """
                <project>
                  <modelVersion>4.0.0</modelVersion>
                  <groupId>com.example</groupId><artifactId>all</artifactId><version>1</version>
                  <packaging>pom</packaging>
                  <modules><module>tools</module></modules>
                </project>
                """;
        var result = ProjectPatcher.patch(List.of(new PomFile("pom.xml", aggregator), new PomFile("tools/pom.xml", TOOLS)),
                OverrideSnippetsTests.sample(), "compatible");
        var files = patched(result);
        ok(!files.containsKey("pom.xml") && files.containsKey("tools/pom.xml"),
                "an aggregator its modules do not inherit from is left alone: " + files.keySet());
    }

    private static void formats() throws Exception {
        String crlf = TOOLS.replace("\n", "\r\n");
        var result = ProjectPatcher.patch(List.of(new PomFile("pom.xml", crlf)), OverrideSnippetsTests.sample(), "compatible");
        String patched = patched(result).get("pom.xml");
        ok(patched.replace("\r\n", "").indexOf('\n') < 0, "CRLF files stay CRLF, including inserted lines");
        String noEol = TOOLS.stripTrailing();
        var second = ProjectPatcher.patch(List.of(new PomFile("pom.xml", noEol)), OverrideSnippetsTests.sample(), "compatible");
        ok(!patched(second).get("pom.xml").endsWith("\n"), "a file without a final newline keeps it that way");
        String diff = UnifiedDiff.of("pom.xml", "a\nb", "a\nc");
        ok(diff.equals("--- a/pom.xml\n+++ b/pom.xml\n@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c\n\\ No newline at end of file\n"),
                "missing final newline marked as git does:\n" + diff);
        ok(UnifiedDiff.of("pom.xml", "a\nb\n", "a\nb\n").isEmpty(), "identical files: no diff");
        gitApply(List.of(new PomFile("pom.xml", crlf)), (String) result.get("patch"), Map.of("pom.xml", patched));
        gitApply(List.of(new PomFile("pom.xml", noEol)), (String) second.get("patch"), patched(second));
    }

    private static void rejected(List<PomFile> files, String expected) {
        try {
            ProjectPatcher.patch(files, OverrideSnippetsTests.sample(), "compatible");
            throw new AssertionError("accepted: " + files.get(files.size() - 1).path());
        } catch (IllegalArgumentException ex) {
            ok(ex.getMessage().contains(expected), "message « " + ex.getMessage() + " » should contain « " + expected + " »");
        }
    }

    private static void safety() {
        for (String path : List.of("../pom.xml", "/etc/pom.xml", "C:/projet/pom.xml", "api/../../pom.xml", "api//pom.xml"))
            rejected(List.of(new PomFile(path, TOOLS)), "Chemin");
        rejected(List.of(new PomFile("api/settings.xml", TOOLS)), "Seuls les fichiers de build Maven ou Gradle");
        rejected(List.of(new PomFile("pom.xml", TOOLS), new PomFile("./pom.xml", TOOLS)), "deux fois");
        rejected(List.of(new PomFile("api/pom.xml", "<!DOCTYPE x><project/>")), "api/pom.xml : pom.xml refusé");
        rejected(List.of(), "Aucun fichier de build");
        List<PomFile> many = new ArrayList<>();
        for (int i = 0; i <= ProjectPatcher.MAX_FILES; i++) many.add(new PomFile("m" + i + "/pom.xml", TOOLS));
        rejected(many, "Trop de fichiers");
        ok(ProjectPatcher.normalize("api\\worker\\pom.xml").equals("api/worker/pom.xml"), "Windows separators accepted");
        String a = """
                <project><modelVersion>4.0.0</modelVersion>
                  <parent><groupId>x</groupId><artifactId>b</artifactId><version>1</version><relativePath>../b</relativePath></parent>
                  <groupId>x</groupId><artifactId>a</artifactId><version>1</version></project>
                """;
        String b = a.replace("<artifactId>b</artifactId><version>1</version><relativePath>../b</relativePath>",
                "<artifactId>a</artifactId><version>1</version><relativePath>../a</relativePath>").replace("<artifactId>a</artifactId><version>1</version></project>",
                "<artifactId>b</artifactId><version>1</version></project>");
        rejected(List.of(new PomFile("a/pom.xml", a), new PomFile("b/pom.xml", b)), "Héritage circulaire");
    }

    /** Both routes: REVIEWER role, CSRF, content type, size, path checks; nothing is stored. */
    private static void api() throws Exception {
        var scan = OverrideSnippetsTests.sample();
        Path dir = Files.createTempDirectory("legacyguard-project-api-");
        new ScanStore(dir).save(scan);
        try (ApiServer server = new ApiServer(0, Path.of("."), dir, new ScanEngine())) {
            server.start();
            String base = "http://127.0.0.1:" + server.port();
            var client = java.net.http.HttpClient.newHttpClient();
            java.net.URI project = java.net.URI.create(base + "/api/v1/scans/" + scan.id() + "/project-patch?mode=compatible");
            java.net.URI single = java.net.URI.create(base + "/api/v1/scans/" + scan.id() + "/pom-patch?mode=compatible");
            List<Object> payload = new ArrayList<>();
            for (PomFile f : project()) payload.add(Map.of("path", f.path(), "content", f.text()));
            String body = Json.stringify(Map.of("files", payload));
            var send = (java.util.function.BiFunction<java.net.http.HttpRequest, Integer, String>) (request, expected) -> {
                try {
                    var response = client.send(request, java.net.http.HttpResponse.BodyHandlers.ofString());
                    ok(response.statusCode() == expected, request.uri().getPath() + " → " + response.statusCode() + " instead of " + expected + " : " + response.body());
                    return response.body();
                } catch (Exception ex) { throw new RuntimeException(ex); }
            };
            String okBody = send.apply(AuthTestClient.builder(server, project).header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(), 200);
            var result = Json.object(Json.parse(okBody));
            ok(Json.array(result.get("files")).size() == 6 && Json.string(result.get("patch")).contains("diff --git a/batch/worker/pom.xml"),
                    "project route returns every file and the combined patch");
            String singleBody = send.apply(AuthTestClient.builder(server, single).header("Content-Type", "application/xml")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(TOOLS)).build(), 200);
            ok(Json.string(Json.object(Json.parse(singleBody)).get("patchedPom")).contains("<version>2.7.18</version>"), "single pom route still works");
            send.apply(AuthTestClient.builder(server, project).header("Content-Type", "application/xml")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(), 415);
            String traversal = send.apply(AuthTestClient.builder(server, project).header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body.replace("\"api/pom.xml\"", "\"../pom.xml\""))).build(), 400);
            ok(traversal.contains("Chemin"), "unsafe path explained: " + traversal);
            send.apply(AuthTestClient.builder(server, project).header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString("{\"files\":\"x\"}")).build(), 400);
            send.apply(java.net.http.HttpRequest.newBuilder(project).header("Origin", base).header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(), 401);
            // A VIEWER session cannot patch.
            var login = client.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(base + "/api/v1/session"))
                    .header("Origin", base).header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(Json.stringify(Map.of("role", "VIEWER",
                            "code", server.localCodeForTests(LocalAccess.Role.VIEWER))))).build(), java.net.http.HttpResponse.BodyHandlers.ofString());
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0];
            String csrf = Json.string(Json.object(Json.parse(login.body())).get("csrfToken"));
            send.apply(java.net.http.HttpRequest.newBuilder(project).header("Origin", base).header("Cookie", cookie).header("X-CSRF-Token", csrf)
                    .header("Content-Type", "application/json").POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(), 403);
            ok(new ScanStore(dir).list().size() == 1, "patching never stores anything");
            try (var listing = Files.list(dir)) { ok(listing.noneMatch(f -> f.toString().endsWith(".xml")), "no pom written to the data directory"); }
        } finally {
            try (var walk = Files.walk(dir)) { walk.sorted(java.util.Comparator.reverseOrder()).forEach(x -> x.toFile().delete()); }
        }
    }

    /** Engine side of the 2.3 decision view contract: the fixtures the web tests use are exactly what the engine returns. */
    static void engineFixtures() throws Exception {
        var scan = OverrideSnippetsTests.sample();
        Map<String,Object> overrides = OverrideSnippets.forScan(scan);
        long theory = ((Number) Json.object(overrides.get("compatible")).get("predictedAdvisoriesAfter")).longValue();
        for (String name : List.of("boot-parent-unplaced", "env-properties-unplaced")) {
            Map<String,Object> fixture = Json.object(Json.parse(Files.readString(Path.of("tests/fixtures/" + name + ".json"), StandardCharsets.UTF_8)));
            Map<String,Object> out = ProjectPatcher.patch(List.of(new PomFile("pom.xml", Json.string(fixture.get("pom")))), scan, "compatible");
            Map<String,Object> expected = Json.object(fixture.get("patch"));
            ok(Boolean.TRUE.equals(out.get("estimateAdjusted")) && ((Number) out.get("predictedAdvisoriesAfter")).longValue() > theory,
                    name + ": adjusted estimate above the theoretical block");
            for (String key : List.of("predictedAdvisoriesAfter", "estimateAdjusted", "unplacedCorrections", "notes", "changes", "projectMatch", "analysisComplete"))
                ok(Json.stringify(out.get(key)).equals(Json.stringify(expected.get(key))), name + ": fixture field " + key + " matches the engine: " + Json.stringify(out.get(key)));
            ok(Json.stringify(overrides).equals(Json.stringify(fixture.get("overrides"))), name + ": fixture overrides block matches the engine");
        }
        Map<String,Object> boot = Json.object(Json.object(Json.parse(Files.readString(Path.of("tests/fixtures/boot-parent-unplaced.json"), StandardCharsets.UTF_8))).get("patch"));
        ok(((List<?>) boot.get("unplacedCorrections")).isEmpty(), "Spring Boot parent case: no unplaced coordinate, the parent is what is missing");
        Map<String,Object> env = Json.object(Json.object(Json.parse(Files.readString(Path.of("tests/fixtures/env-properties-unplaced.json"), StandardCharsets.UTF_8))).get("patch"));
        ok(((List<?>) env.get("unplacedCorrections")).contains("org.apache.tomcat.embed:tomcat-embed-core")
                && Json.stringify(env.get("changes")).contains("tomcat-embed-el"), "env case: tomcat.version split between a placed and an unplaced component");
    }

    public static void main(String[] args) throws Exception {
        engineFixtures();
        api();
        multiModule();
        partialUploads();
        reactorOnly();
        inheritedProperty();
        aggregatorOnly();
        formats();
        safety();
        System.out.println("PASS: multi-module project patched where each version is governed, git apply, CRLF, unsafe paths refused, API roles and CSRF");
    }
}
