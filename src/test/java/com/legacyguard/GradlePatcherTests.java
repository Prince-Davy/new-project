package com.legacyguard;

import com.legacyguard.ProjectPatcher.PomFile;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Gradle projects (Groovy and Kotlin DSL, version catalog, properties): each version changed where it is written. No network. */
public final class GradlePatcherTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    static final String SETTINGS = """
            rootProject.name = "overrides"
            include("core", "api")
            """;
    static final String CATALOG = """
            [versions]
            springBoot = "2.5.0"
            el = "9.0.46" # EL

            [libraries]
            tomcat-el = { module = "org.apache.tomcat.embed:tomcat-embed-el", version.ref = "el" }
            guava = "com.google.guava:guava:29.0-jre"

            [plugins]
            spring-boot = { id = "org.springframework.boot", version.ref = "springBoot" }
            dm = { id = "io.spring.dependency-management", version = "1.0.11.RELEASE" }
            """;
    static final String ROOT = """
            plugins {
                alias(libs.plugins.spring.boot) apply false
            }
            """;
    static final String PROPERTIES = "org.gradle.jvmargs=-Xmx1g\n";
    static final String CORE = """
            plugins {
                `java-library`
                alias(libs.plugins.spring.boot)
                alias(libs.plugins.dm)
            }

            dependencies {
                implementation(libs.tomcat.el)
                implementation(libs.guava)
                // implementation("ch.qos.logback:logback-core:1.2.3")
                implementation("org.springframework.boot:spring-boot-starter-web")
            }
            """;
    static final String API = """
            plugins {
                java
                alias(libs.plugins.spring.boot)
                alias(libs.plugins.dm)
            }

            extra["logback.version"] = "1.2.3"

            dependencies {
                implementation(project(":core"))
                val note = "dependencies { implementation('x:y:1') }"
            }
            """;

    static List<PomFile> kotlinProject() {
        return List.of(new PomFile("settings.gradle.kts", SETTINGS), new PomFile("gradle/libs.versions.toml", CATALOG),
                new PomFile("build.gradle.kts", ROOT), new PomFile("gradle.properties", PROPERTIES),
                new PomFile("core/build.gradle.kts", CORE), new PomFile("api/build.gradle.kts", API));
    }

    @SuppressWarnings("unchecked")
    private static Map<String,String> patched(Map<String,Object> result) {
        Map<String,String> out = new LinkedHashMap<>();
        for (Object raw : (List<Object>) result.get("files")) {
            var f = (Map<String,Object>) raw;
            if (Boolean.TRUE.equals(f.get("changed"))) out.put((String) f.get("path"), (String) f.get("patchedPom"));
        }
        return out;
    }

    private static List<PomFile> after(List<PomFile> before, Map<String,String> changed) {
        return before.stream().map(f -> new PomFile(f.path(), changed.getOrDefault(f.path(), f.text()))).toList();
    }

    @SuppressWarnings("unchecked")
    private static void kotlinMultiProject() throws Exception {
        var result = ProjectPatcher.patch(kotlinProject(), OverrideSnippetsTests.sample(), "compatible");
        ok("gradle".equals(result.get("buildSystem")), "Gradle engine chosen without a root pom.xml");
        ok(Boolean.TRUE.equals(result.get("projectMatch")), "rootProject.name matches the analysed project");
        var files = patched(result);
        ok(files.keySet().equals(java.util.Set.of("gradle/libs.versions.toml", "gradle.properties", "api/build.gradle.kts")),
                "changed files: " + files.keySet());
        String catalog = files.get("gradle/libs.versions.toml");
        ok(catalog.contains("springBoot = \"2.7.18\"") && catalog.contains("el = \"9.0.125\" # EL"),
                "Spring Boot plugin and library versions raised in the catalog, comment kept:\n" + catalog);
        ok(catalog.contains("guava = \"com.google.guava:guava:29.0-jre\""), "entries outside the block untouched");
        String props = files.get("gradle.properties");
        ok(props.startsWith(PROPERTIES) && props.contains("logback.version=1.2.13") && props.contains("tomcat.version=9.0.125"),
                "Spring Boot properties set once, in the shared gradle.properties:\n" + props);
        String api = files.get("api/build.gradle.kts");
        ok(api.contains("extra[\"logback.version\"] = \"1.2.13\"") && !api.contains("1.2.3\""),
                "a module overriding a Spring Boot property is updated too, otherwise it would keep 1.2.3");
        ok(api.contains("dependencyManagement {\n    dependencies {\n        dependency(\"org.apache.tomcat.embed:tomcat-embed-el:9.0.125\")"),
                "transitive use in another module managed through the dependency-management plugin, Kotlin syntax:\n" + api);
        ok(api.indexOf("dependencyManagement {") < api.indexOf("\ndependencies {"), "added before the real dependencies block, not in a string");
        ok(api.contains("val note = \"dependencies { implementation('x:y:1') }\""), "strings left alone");
        ok(!files.containsKey("core/build.gradle.kts"), "the commented-out logback line is never edited: " + files.get("core/build.gradle.kts"));
        for (String text : files.values()) ok(GradlePatcher.wellFormed(text) || !text.contains("{"), "still balanced");

        var changes = (List<Map<String,Object>>) result.get("changes");
        ok(changes.stream().anyMatch(c -> "CATALOG_VERSION".equals(c.get("how")) && "gradle/libs.versions.toml".equals(c.get("file"))),
                "catalog change reported: " + changes);
        ok(changes.stream().anyMatch(c -> "PARENT".equals(c.get("how")) && "2.7.18".equals(c.get("to"))), "Spring Boot plugin change reported");
        ok(((List<?>) result.get("modules")).size() == 3, "root and two subprojects listed: " + result.get("modules"));
        ProjectPatcherTests.gitApply(kotlinProject(), (String) result.get("patch"), files);

        ok(Json.string(ProjectPatcher.patch(after(kotlinProject(), files), OverrideSnippetsTests.sample(), "compatible").get("patch")).isEmpty(),
                "a second pass changes nothing");
        var extended = patched(ProjectPatcher.patch(kotlinProject(), OverrideSnippetsTests.sample(), "extended"));
        ok(extended.get("gradle.properties").contains("jackson-bom.version=2.15.0"), "extended mode adds its own properties");
    }

    @SuppressWarnings("unchecked")
    private static void groovyCrlf() throws Exception {
        String script = String.join("\r\n",
                "plugins {",
                "  id 'java'",
                "}",
                "/* implementation 'ch.qos.logback:logback-core:1.2.3' */",
                "ext {",
                "  elVersion = '9.0.46'",
                "}",
                "dependencies {",
                "  implementation \"org.apache.tomcat.embed:tomcat-embed-el:${elVersion}\"",
                "  implementation group: 'ch.qos.logback', name: 'logback-core', version: '1.2.3'",
                "  implementation 'com.google.guava:guava:29.0-jre'",
                "}", "");
        var input = List.of(new PomFile("build.gradle", script), new PomFile("settings.gradle", "rootProject.name = 'overrides'\r\n"));
        var result = ProjectPatcher.patch(input, OverrideSnippetsTests.sample(), "compatible");
        var files = patched(result);
        String out = files.get("build.gradle");
        ok(out != null && !out.replace("\r\n", "").contains("\n"), "CRLF line endings kept, added lines included");
        ok(out.contains("  elVersion = '9.0.125'"), "a version held in an ext property is changed where it is defined");
        ok(out.contains("version: '1.2.13'"), "map notation changed in place");
        ok(out.contains("/* implementation 'ch.qos.logback:logback-core:1.2.3' */"), "block comments untouched");
        ok(out.contains("  constraints {\r\n    implementation('org.apache.tomcat.embed:tomcat-embed-core:9.0.125') { because '"),
                "without the dependency-management plugin, a transitive version becomes a Gradle constraint:\n" + out);
        var how = ((List<Map<String,Object>>) result.get("changes")).stream().map(c -> c.get("how")).toList();
        ok(how.containsAll(List.of("PROJECT_PROPERTY", "DECLARED_VERSION", "CONSTRAINT_ADDED")), "change kinds: " + how);
        ProjectPatcherTests.gitApply(input, (String) result.get("patch"), files);
    }

    private static void plainJava() {
        String script = "plugins { id 'java' }\ndependencies {\n  implementation 'com.google.guava:guava:29.0-jre'\n  constraints {\n    implementation 'org.slf4j:slf4j-api:1.7.36'\n  }\n}\n";
        var out = patched(ProjectPatcher.patch(List.of(new PomFile("build.gradle", script)), OverrideSnippetsTests.sample(), "compatible")).get("build.gradle");
        ok(out.contains("  constraints {\n    implementation 'org.slf4j:slf4j-api:1.7.36'\n    implementation('ch.qos.logback:logback-core:1.2.13')"),
                "an existing constraints block is reused:\n" + out);
        ok(out.indexOf("constraints {") == out.lastIndexOf("constraints {"), "no second constraints block");
    }

    private static void identityAndDispatch() {
        String script = "plugins { id 'java' }\ndependencies {\n  implementation 'com.google.guava:guava:29.0-jre'\n}\n";
        var other = ProjectPatcher.patch(List.of(new PomFile("build.gradle", script), new PomFile("settings.gradle", "rootProject.name = 'billing'\n")),
                OverrideSnippetsTests.sample(), "compatible");
        ok(Boolean.FALSE.equals(other.get("projectMatch")) && other.get("notes").toString().contains("« overrides »"),
                "another project is named: " + other.get("notes"));
        var mixed = ProjectPatcher.patch(List.of(new PomFile("pom.xml", ProjectPatcherTests.ROOT), new PomFile("build.gradle", script)),
                OverrideSnippetsTests.sample(), "compatible");
        ok("maven".equals(mixed.get("buildSystem")), "a root pom.xml makes it a Maven build");
        var central = ProjectPatcher.patch(List.of(new PomFile("build.gradle", "subprojects {\n  apply plugin: 'java'\n}\n"),
                new PomFile("buildSrc/build.gradle", "plugins { id 'groovy-gradle-plugin' }\n"), new PomFile("lib/build.gradle", script),
                new PomFile("settings.gradle", "rootProject.name = 'overrides'\ninclude 'lib'\n")), OverrideSnippetsTests.sample(), "compatible");
        var files = patched(central);
        ok(files.keySet().equals(java.util.Set.of("lib/build.gradle")), "buildSrc and the root are left alone: " + files.keySet());
        ok(central.get("notes").toString().contains("buildSrc/build.gradle") && central.get("notes").toString().contains("subprojects/allprojects"),
                "convention plugins and centralised configuration are flagged: " + central.get("notes"));
    }

    private static void rejected(List<PomFile> files, String expected) {
        try {
            ProjectPatcher.patch(files, OverrideSnippetsTests.sample(), "compatible");
            throw new AssertionError("accepted: " + files);
        } catch (IllegalArgumentException ex) {
            ok(ex.getMessage().contains(expected), "message « " + ex.getMessage() + " » should contain « " + expected + " »");
        }
    }

    private static void safety() {
        rejected(List.of(new PomFile("gradle/wrapper/gradle-wrapper.properties", "distributionUrl=x\n")), "Seuls les fichiers de build Maven ou Gradle");
        rejected(List.of(new PomFile("../build.gradle", "x")), "Chemin refusé");
        rejected(List.of(new PomFile("gradle.properties", "x=1\n")), "Aucun pom.xml ni script Gradle");
        rejected(List.of(new PomFile("build.gradle", "plugins { id 'java' }\ndependencies {\n  implementation 'com.google.guava:guava:29.0-jre'\n")),
                "non équilibrées");
        ok(ProjectPatcher.isBuildFile("gradle/libs.versions.toml") && ProjectPatcher.isBuildFile("app/build.gradle.kts")
                && !ProjectPatcher.isBuildFile("libs.versions.toml") && !ProjectPatcher.isBuildFile("app/build.gradle.bak"), "build file names");
        ok(GradlePatcher.wellFormed("a { b(\"}\") /* { */ }") && !GradlePatcher.wellFormed("a { b("), "braces in strings and comments ignored");
    }

    /** Audit fixes: incomplete analysis never reported as clean; estimate of the patch actually produced; wrong project refused. */
    @SuppressWarnings("unchecked")
    private static void auditFixes() throws Exception {
        var map = new java.util.LinkedHashMap<String,Object>(OverrideSnippetsTests.sample().toMap(true));
        map.put("vulnerabilities", List.of());
        map.put("status", "PARTIAL");
        map.put("osvCoverage", Map.of("available", true, "total", 4, "queried", 1));
        var partial = ProjectPatcher.patch(kotlinProject(), ScanModel.Scan.fromMap(map), "compatible");
        String notes = partial.get("notes").toString();
        ok(Boolean.FALSE.equals(partial.get("analysisComplete")) && notes.contains("Analyse incomplète : 3 dépendance(s) sur 4")
                && notes.contains("ne vaut pas validation") && !notes.contains("Aucune faille connue"), "partial analysis never « no known vulnerability »: " + notes);

        // No dependencies block: the transitive overrides cannot be placed, their advisories stay in the estimate.
        String bare = "plugins { id 'java' }\nrepositories { mavenCentral() }\n";
        var unplaced = ProjectPatcher.patch(List.of(new PomFile("build.gradle", bare)), OverrideSnippetsTests.sample(), "compatible");
        var full = OverrideSnippets.forScan(OverrideSnippetsTests.sample());
        long theory = ((Number) Json.object(full.get("compatible")).get("predictedAdvisoriesAfter")).longValue();
        long real = ((Number) unplaced.get("predictedAdvisoriesAfter")).longValue();
        ok(Boolean.TRUE.equals(unplaced.get("estimateAdjusted")) && real > theory && real <= OverrideSnippetsTests.sample().vulnerabilities().stream().map(v -> v.id()).distinct().count(),
                "estimate follows the real patch: theory " + theory + ", real " + real);
        ok(unplaced.get("notes").toString().contains("non placée(s)") || unplaced.get("notes").toString().contains("n'a pas pu être placée"), "reason given: " + unplaced.get("notes"));
        var placed = ProjectPatcher.patch(kotlinProject(), OverrideSnippetsTests.sample(), "compatible");
        ok(!Boolean.TRUE.equals(placed.get("estimateAdjusted")) && ((List<?>) placed.get("unplacedCorrections")).isEmpty(),
                "every correction placed: theory kept " + placed.get("unplacedCorrections"));

        var other = ProjectPatcher.patch(List.of(new PomFile("build.gradle", bare), new PomFile("settings.gradle", "rootProject.name = 'billing'\n")),
                OverrideSnippetsTests.sample(), "compatible");
        try {
            PatchCommand.requireSameProject(other, OverrideSnippetsTests.sample(), false);
            throw new AssertionError("another project's files accepted");
        } catch (IllegalArgumentException ex) {
            ok(ex.getMessage().contains("--force"), ex.getMessage());
        }
        PatchCommand.requireSameProject(other, OverrideSnippetsTests.sample(), true);
        PatchCommand.requireSameProject(placed, OverrideSnippetsTests.sample(), false);
    }

    /** Blocks written on one line (common in small or old scripts): additions go inside the block, never after it. */
    private static void oneLineBlocks() throws Exception {
        String deps = "plugins { id 'java' }\nrepositories { mavenCentral() }\ndependencies { implementation 'com.google.guava:guava:29.0-jre' }\n";
        var input = List.of(new PomFile("build.gradle", deps));
        var result = ProjectPatcher.patch(input, OverrideSnippetsTests.sample(), "compatible");
        String out = patched(result).get("build.gradle");
        ok(out.startsWith("plugins { id 'java' }\nrepositories { mavenCentral() }\ndependencies { implementation 'com.google.guava:guava:29.0-jre'\n    constraints {\n")
                && out.endsWith("    }\n}\n"), "constraints inside a one-line dependencies block:\n" + out);
        ProjectPatcherTests.gitApply(input, (String) result.get("patch"), patched(result));

        String existing = "plugins { id 'java' }\ndependencies {\n  implementation 'com.google.guava:guava:29.0-jre'\n  constraints { implementation 'org.slf4j:slf4j-api:1.7.36' }\n}\n";
        String out2 = patched(ProjectPatcher.patch(List.of(new PomFile("build.gradle", existing)), OverrideSnippetsTests.sample(), "compatible")).get("build.gradle");
        ok(out2.contains("  constraints { implementation 'org.slf4j:slf4j-api:1.7.36'\n    implementation('ch.qos.logback:logback-core:1.2.13')")
                && out2.endsWith("\n}\n}\n"), "added to a one-line constraints block:\n" + out2);

        String managed = "plugins { id 'java'; id 'io.spring.dependency-management' version '1.1.7' }\ndependencyManagement { imports { mavenBom 'x:y:1' } }\n"
                + "dependencies { implementation 'com.google.guava:guava:29.0-jre' }\n";
        String out3 = patched(ProjectPatcher.patch(List.of(new PomFile("build.gradle", managed)), OverrideSnippetsTests.sample(), "compatible")).get("build.gradle");
        ok(out3.contains("dependencyManagement { imports { mavenBom 'x:y:1' }\n    dependencies {\n        dependency 'org.apache.tomcat.embed:tomcat-embed-el:9.0.125'")
                && out3.contains("    }\n}\ndependencies { implementation"), "added inside a one-line dependencyManagement block:\n" + out3);
        for (String text : List.of(out, out2, out3)) ok(GradlePatcher.wellFormed(text) && !text.contains(" \n"), "balanced, no trailing spaces");
    }

    /** A clean analysis is a result (nothing to fix), not an error; an offline one asks for an online analysis. */
    private static void nothingToFix() throws Exception {
        var map = new java.util.LinkedHashMap<String,Object>(OverrideSnippetsTests.sample().toMap(true));
        map.put("vulnerabilities", List.of());
        var clean = ProjectPatcher.patch(kotlinProject(), ScanModel.Scan.fromMap(map), "compatible");
        ok(Boolean.TRUE.equals(clean.get("nothingToFix")) && "".equals(clean.get("patch")) && "gradle".equals(clean.get("buildSystem")),
                "clean project: empty patch, Gradle recognised: " + clean);
        ok(clean.get("notes").toString().contains("Aucune faille connue") && patched(clean).isEmpty(), "reason given, no file changed");
        var maven = PomPatcher.patch(ProjectPatcherTests.ROOT, ScanModel.Scan.fromMap(map), "compatible");
        ok(ProjectPatcherTests.ROOT.equals(maven.get("patchedPom")) && "".equals(maven.get("diff")), "single pom.xml left as is");
        map.put("status", "NOT_CHECKED");
        rejected(kotlinProject(), ScanModel.Scan.fromMap(map), "relancez l'analyse avec --online");
    }

    /** --scan PROJECT_DIR finds the SBOM the build wrote (Spring Boot names it application.cdx.json), the newest first. */
    private static void sbomDiscovery() throws Exception {
        java.nio.file.Path dir = java.nio.file.Files.createTempDirectory("lg-sbom");
        try {
            ok(Main.findSbom(dir).isEmpty(), "nothing found in an empty folder");
            java.nio.file.Path old = dir.resolve("target/bom.json"), boot = dir.resolve("build/reports/cyclonedx/application.cdx.json");
            java.nio.file.Files.createDirectories(old.getParent());
            java.nio.file.Files.createDirectories(boot.getParent());
            java.nio.file.Files.writeString(old, "{}");
            java.nio.file.Files.writeString(boot, "{}");
            java.nio.file.Files.setLastModifiedTime(old, java.nio.file.attribute.FileTime.fromMillis(1_000_000L));
            ok(Main.findSbom(dir).orElseThrow().equals(boot.normalize()), "most recent SBOM chosen: " + Main.findSbom(dir));
        } finally {
            try (var walk = java.nio.file.Files.walk(dir)) { walk.sorted(java.util.Comparator.reverseOrder()).forEach(x -> x.toFile().delete()); }
        }
    }

    private static void rejected(List<PomFile> files, ScanModel.Scan scan, String expected) {
        try {
            ProjectPatcher.patch(files, scan, "compatible");
            throw new AssertionError("accepted");
        } catch (IllegalArgumentException ex) {
            ok(ex.getMessage().contains(expected), "message « " + ex.getMessage() + " » should contain « " + expected + " »");
        }
    }

    public static void main(String[] args) throws Exception {
        oneLineBlocks();
        auditFixes();
        nothingToFix();
        sbomDiscovery();
        kotlinMultiProject();
        groovyCrlf();
        plainJava();
        identityAndDispatch();
        safety();
        System.out.println("PASS: Gradle projects patched in the catalog, properties, scripts and constraints, CRLF, git apply, second pass stable");
    }
}
