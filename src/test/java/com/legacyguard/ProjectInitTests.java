package com.legacyguard;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

/** legacyguard init: build tool choice, Gradle/Java compatibility, wrapper download, diagnosis of real build errors. No network. */
public final class ProjectInitTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static Path temp() throws IOException { return Files.createTempDirectory("lg-init"); }

    private static void delete(Path dir) throws IOException {
        try (var walk = Files.walk(dir)) { walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete()); }
    }

    private static void versions() {
        ok(ProjectInit.gradleVersion("https://services.gradle.org/distributions/gradle-9.9.4-bin.zip").equals("9.9.4"), "Gradle version from the URL");
        ok(ProjectInit.gradleVersion("https://services.gradle.org/distributions/gradle-7.6-all.zip").equals("7.6"), "two-part version, all distribution");
        ok(ProjectInit.gradleVersion("https://services.gradle.org/distributions/gradle-8.0-rc-2-bin.zip").equals("8.0"), "release candidate");
        ok(ProjectInit.gradleVersion("file:///C:/x.zip").isEmpty(), "unknown");
        ok(ProjectInit.cycloneDxPluginVersion("9.9.4").equals("3.6.1") && ProjectInit.cycloneDxPluginVersion("8.4").equals("3.6.1"), "3.x from Gradle 8.4");
        ok(ProjectInit.cycloneDxPluginVersion("8.3").equals("2.4.1") && ProjectInit.cycloneDxPluginVersion("8.0.2").equals("2.4.1"), "2.x for 8.0 to 8.3");
        ok(ProjectInit.cycloneDxPluginVersion("7.6.4").equals("1.10.0") && ProjectInit.cycloneDxPluginVersion("6.9").equals("1.10.0"), "1.x before 8.0");
        ok(ProjectInit.cycloneDxPluginVersion("").equals("3.6.1"), "unknown Gradle: newest line");
        ok(ProjectInit.maxJavaFor("7.6.4") == 19 && ProjectInit.maxJavaFor("8.14.3") == 24 && ProjectInit.maxJavaFor("9.9.4") == 25
                && ProjectInit.maxJavaFor("6.8") == 15 && ProjectInit.maxJavaFor("4.10") == 10 && ProjectInit.maxJavaFor("3.5") == 8, "Gradle/Java matrix");
        ok(ProjectInit.initScript("3.6.1", true).contains("org.cyclonedx.gradle.CyclonedxPlugin") && ProjectInit.initScript("1.10.0", true).contains("org.cyclonedx.gradle.CycloneDxPlugin"),
                "plugin class per line");
        ok(ProjectInit.initScript("1.10.0", true).contains("cyclonedx-gradle-plugin:1.10.0") && ProjectInit.initScript("3.6.1", true).contains("project.group = 'legacyguard.local'"),
                "init script content");
        String rerunOnly = ProjectInit.initScript("3.6.1", false);
        ok(rerunOnly.contains("upToDateWhen { false }") && !rerunOnly.contains("apply plugin") && ProjectInit.initScript("3.6.1", true).contains("upToDateWhen { false }"),
                "SBOM task always rerun, plugin applied only when the project does not declare it");
    }

    private static void toolChoice() throws IOException {
        Path dir = temp();
        try {
            ok(ProjectInit.kind(dir).isEmpty(), "empty folder");
            Files.writeString(dir.resolve("settings.gradle.kts"), "rootProject.name = \"x\"");
            ok(ProjectInit.kind(dir).orElseThrow() == ProjectInit.Kind.GRADLE, "Gradle recognised");
            Files.writeString(dir.resolve("pom.xml"), "<project/>");
            ok(ProjectInit.kind(dir).orElseThrow() == ProjectInit.Kind.MAVEN, "a root pom.xml wins, as for the patch");

            Path mvn = Path.of("/opt/maven/bin/mvn");
            var fromPath = ProjectInit.tool(dir, ProjectInit.Kind.MAVEN, false, name -> name.equals("mvn") ? Optional.of(mvn) : Optional.empty());
            ok(!fromPath.wrapper() && fromPath.executable().equals(mvn), "Maven from the PATH without wrapper");
            Files.writeString(dir.resolve("mvnw.cmd"), "@echo off");
            var wrapper = ProjectInit.tool(dir, ProjectInit.Kind.MAVEN, true, name -> Optional.empty());
            ok(wrapper.wrapper() && wrapper.label().equals("mvnw.cmd"), "Windows wrapper preferred");
            var cmd = ProjectInit.command(wrapper, ProjectInit.mavenArgs(false), true);
            ok(ProjectInit.mavenArgs(true).get(1).equals("-o") && ProjectInit.gradleArgs(null, true).contains("--offline"), "offline flags passed to the build");
            ok(cmd.subList(0, 3).equals(List.of("cmd.exe", "/c", "mvnw.cmd")) && cmd.contains(ProjectInit.MAVEN_PLUGIN) && cmd.contains("-DoutputFormat=json"),
                    "Windows command through cmd.exe, wrapper by its relative name (no path with spaces): " + cmd);
            ok(ProjectInit.command(new ProjectInit.Tool(ProjectInit.Kind.GRADLE, dir.resolve("gradlew"), true, "gradlew"), List.of("cyclonedxBom"), false)
                    .equals(List.of("./gradlew", "cyclonedxBom")), "Unix wrapper");
            ok(ProjectInit.command(fromPath, List.of("-B"), false).equals(List.of("/opt/maven/bin/mvn", "-B")), "tool from the PATH by its full path");
            try {
                ProjectInit.tool(dir, ProjectInit.Kind.GRADLE, false, name -> Optional.empty());
                throw new AssertionError("Gradle missing accepted");
            } catch (IllegalArgumentException ex) {
                ok(ex.getMessage().contains("Gradle introuvable"), ex.getMessage());
            }
            var gradleArgs = ProjectInit.gradleArgs(".gradle/legacyguard-init-1.gradle", false);
            ok(gradleArgs.equals(List.of("--console=plain", "--init-script", ".gradle/legacyguard-init-1.gradle", "cyclonedxBom")), "Gradle arguments: " + gradleArgs);
            ok(ProjectInit.gradleArgs(null, false).equals(List.of("--console=plain", "cyclonedxBom")), "arguments without init script");
            ok(ProjectInit.declaresCycloneDx(List.of(new ProjectPatcher.PomFile("build.gradle.kts", "plugins { id(\"org.cyclonedx.bom\") version \"3.6.1\" }")))
                    && !ProjectInit.declaresCycloneDx(GradlePatcherTests.kotlinProject()), "plugin already declared");
        } finally {
            delete(dir);
        }
    }

    private static void javaChoice() throws IOException {
        Path roots = temp();
        try {
            for (String[] jdk : new String[][] {{"jdk-25", "25.0.1"}, {"temurin-17.0.13", "17.0.13"}, {"corretto-11", "11.0.25"}, {"jdk1.8.0_402", "1.8.0_402"}, {"broken", ""}}) {
                Path home = roots.resolve(".jdks").resolve(jdk[0]);
                Files.createDirectories(home.resolve("bin"));
                Files.writeString(home.resolve("bin/java"), "");
                if (!jdk[1].isEmpty()) Files.writeString(home.resolve("release"), "IMPLEMENTOR=\"x\"\nJAVA_VERSION=\"" + jdk[1] + "\"\n");
            }
            ok(ProjectInit.javaMajor(roots.resolve(".jdks/jdk1.8.0_402")) == 8 && ProjectInit.javaMajor(roots.resolve(".jdks/jdk-25")) == 25
                    && ProjectInit.javaMajor(roots.resolve(".jdks/broken")) == 0, "major versions from release files");
            var rootsList = ProjectInit.jdkRoots(roots.toString(), false, Map.of());
            ok(ProjectInit.findJdk(19, rootsList, false).orElseThrow().getFileName().toString().equals("temurin-17.0.13"),
                    "newest JDK Gradle 7.6 accepts: 17");
            ok(ProjectInit.findJdk(10, rootsList, false).orElseThrow().getFileName().toString().equals("jdk1.8.0_402"), "Java 8 for Gradle 4");
            ok(ProjectInit.findJdk(7, rootsList, false).isEmpty(), "nothing older than 8");
            ok(ProjectInit.jdkRoots("C:\\Users\\a", true, Map.of("ProgramFiles", "C:\\Program Files")).stream()
                    .anyMatch(p -> p.toString().contains("Eclipse Adoptium")), "Windows vendor folders searched");

            List<String> said = new ArrayList<>();
            Path own = roots.resolve(".jdks/jdk-25");
            var env = ProjectInit.environment(Map.of("JAVA_HOME", roots.resolve("missing").toString(), "PATH", "/bin"), own.toString(), false, said::add);
            ok(env.get("JAVA_HOME").equals(own.toString()) && env.get("PATH").equals("/bin") && said.get(0).contains("JAVA_HOME invalide"),
                    "invalid JAVA_HOME replaced for the build only: " + said);
            said.clear();
            var kept = ProjectInit.environment(Map.of("JAVA_HOME", roots.resolve(".jdks/corretto-11").toString()), own.toString(), false, said::add);
            ok(kept.get("JAVA_HOME").endsWith("corretto-11") && said.isEmpty(), "valid JAVA_HOME kept");
            ok(ProjectInit.environment(Map.of(), own.toString(), false, said::add).get("JAVA_HOME").equals(own.toString()) && said.isEmpty(),
                    "missing JAVA_HOME set silently");
        } finally {
            delete(roots);
        }
    }

    private static void diagnosis() {
        Path p = Path.of(".");
        var g = ProjectInit.Kind.GRADLE;
        ok(ProjectInit.diagnose("Exception in thread \"main\" java.lang.RuntimeException: Timeout of 120000 reached waiting for exclusive access to file: C:\\Users\\a\\.gradle\\wrapper\\dists\\gradle-9.9.4-bin\\cz\\gradle-9.9.4-bin.zip", g, p, true)
                .contains("IntelliJ"), "Gradle download locked by the IDE");
        ok(ProjectInit.diagnose("Downloading https://services.gradle.org/distributions/gradle-9.9.4-bin.zip\nAttempt 1/1 failed. Reason: Downloading from https://services.gradle.org/distributions/gradle-9.9.4-bin.zip failed: timeout (10000ms)", g, p, true)
                .contains("trop lent"), "Gradle download too slow");
        String toolchain = ProjectInit.diagnose("> Cannot find a Java installation on your machine (Windows 11 10.0 amd64) matching: {languageVersion=17, vendor=any vendor, implementation=vendor-specific, nativeImageCapable=false}. Toolchain download repositories have not been configured.", g, p, true);
        ok(toolchain.contains("JDK 17") && toolchain.contains("Download JDK"), toolchain);
        String old = ProjectInit.diagnose("> BUG! exception in phase 'semantic analysis' in source unit '_BuildScript_' Unsupported class file major version 65", g, p, false);
        ok(old.contains("trop ancienne") && old.contains("classe Java 21") && old.contains("./gradlew wrapper"), old);
        ok(ProjectInit.diagnose("ERROR: JAVA_HOME is set to an invalid directory: C:\\Users\\a\\.jdks\\ms-25.0.4.1", g, p, true).contains("JAVA_HOME"), "JAVA_HOME");
        ok(ProjectInit.diagnose("sun.security.validator.ValidatorException: PKIX path building failed", g, p, true).contains("proxy"), "TLS interception");
        ok(ProjectInit.diagnose("Plugin [id: 'org.springframework.boot', version: '3.2.0'] was not found in any of the following sources:", g, p, true)
                .contains("portail des plugins"), "plugin portal unreachable");
        ok(ProjectInit.diagnose("[ERROR] Non-resolvable parent POM for com.acme:erp:1.0", ProjectInit.Kind.MAVEN, p, false).contains("mvn verify"), "Maven parent missing");
        ok(ProjectInit.diagnose("Error: Could not find or load main class org.gradle.wrapper.GradleWrapperMain", g, p, false).contains("gradle-wrapper.jar"), "wrapper jar missing");
        ok(ProjectInit.diagnose("Could not resolve org.cyclonedx:cyclonedx-gradle-plugin:3.6.1.\n> No cached version of org.cyclonedx:cyclonedx-gradle-plugin:3.6.1 available for offline mode.", g, p, false)
                .contains("Mode hors ligne"), "offline cache miss");
        ok(ProjectInit.diagnose("BUILD FAILED: something else", g, p, false).isEmpty(), "unknown cause: no invented diagnosis");
    }

    /** The wrapper's own folder (md5 in base 36), then a resumable download that survives a cut and checks the SHA-256. */
    private static void wrapperDownload() throws Exception {
        ok(ProjectInit.distributionHash("https://services.gradle.org/distributions/gradle-9.9.4-bin.zip").equals("cz5288b31tb0e8cpplasp7z5l"),
                "same folder as the Gradle wrapper (seen on a real Windows machine)");
        byte[] zip = new byte[300_000];
        for (int i = 0; i < zip.length; i++) zip[i] = (byte) (i * 31);
        String sha = ProjectInit.sha256(writeTemp(zip));
        AtomicInteger requests = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/distributions/", ex -> {
            int n = requests.incrementAndGet();
            if (ex.getRequestURI().getPath().endsWith("-moved.zip")) {
                ex.getResponseHeaders().add("Location", "/distributions/gradle-9.9-bin.zip");
                ex.sendResponseHeaders(307, -1);
                ex.close();
                return;
            }
            String range = ex.getRequestHeaders().getFirst("Range");
            int from = range == null ? 0 : Integer.parseInt(range.replaceAll("\\D+(\\d+)-.*", "$1"));
            ex.sendResponseHeaders(range == null ? 200 : 206, zip.length - from);
            try (OutputStream o = ex.getResponseBody()) {
                if (n == 2) { o.write(zip, from, 100_000); o.flush(); throw new IOException("cut"); }   // first real transfer cut
                o.write(zip, from, zip.length - from);
            } catch (IOException cut) { /* connection dropped */ }
            ex.close();
        });
        server.start();
        Path project = temp(), home = temp();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/distributions/gradle-9.9-moved.zip";
            Files.createDirectories(project.resolve("gradle/wrapper"));
            Files.writeString(project.resolve("gradle/wrapper/gradle-wrapper.properties"),
                    "distributionBase=GRADLE_USER_HOME\ndistributionPath=wrapper/dists\ndistributionUrl=" + url.replace(":", "\\:")
                            + "\ndistributionSha256Sum=" + sha + "\nzipStoreBase=GRADLE_USER_HOME\nzipStorePath=wrapper/dists\n");
            var dist = ProjectInit.wrapperDistribution(project, home).orElseThrow();
            Path expected = home.resolve("wrapper/dists/gradle-9.9-moved").resolve(ProjectInit.distributionHash(url)).resolve("gradle-9.9-moved.zip");
            ok(dist.zip().equals(expected) && dist.marker().toString().equals(expected + ".ok"), "wrapper paths: " + dist);
            List<String> said = new ArrayList<>();
            ProjectInit.prefetch(dist, said::add);
            ok(java.util.Arrays.equals(Files.readAllBytes(dist.zip()), zip), "complete archive after a cut and a resume");
            ok(said.stream().anyMatch(s -> s.contains("reprise")), "resume reported: " + said);
            ok(requests.get() >= 4, "redirect followed on each attempt: " + requests.get());
            int before = requests.get();
            ProjectInit.prefetch(dist, said::add);
            ok(requests.get() == before, "nothing downloaded when the archive is already there");

            Files.delete(dist.zip());
            var wrong = new ProjectInit.WrapperDistribution(dist.url(), "00".repeat(32), dist.zip(), dist.marker());
            try {
                ProjectInit.prefetch(wrong, s -> {});
                throw new AssertionError("wrong checksum accepted");
            } catch (IOException ex) {
                ok(ex.getMessage().contains("SHA-256") && !Files.exists(dist.zip()), ex.getMessage());
            }
        } finally {
            server.stop(0);
            delete(project);
            delete(home);
        }
    }

    private static Path writeTemp(byte[] bytes) throws IOException {
        Path f = Files.createTempFile("lg-zip", ".bin");
        Files.write(f, bytes);
        f.toFile().deleteOnExit();
        return f;
    }

    /** Whole flow with a stand-in build tool (a wrapper script that writes the SBOM), offline: SBOM found, analysis saved. */
    private static void wholeFlow() throws Exception {
        if (System.getProperty("os.name", "").toLowerCase().startsWith("windows")) return;
        Path project = temp();
        try {
            Files.writeString(project.resolve("settings.gradle"), "rootProject.name = 'shop'\n");
            Files.writeString(project.resolve("build.gradle"), "plugins { id 'java' }\ndependencies { implementation 'com.google.guava:guava:29.0-jre' }\n");
            Path sample = Path.of("samples/demo-sbom.json").toAbsolutePath();
            Path gradlew = project.resolve("gradlew");
            Files.writeString(gradlew, "#!/bin/sh\necho \"args: $*\"\nfor a in \"$@\"; do if [ \"$prev\" = --init-script ]; then test -f \"$a\" || exit 7; fi; prev=\"$a\"; done\nmkdir -p build/reports/cyclonedx\ncp '" + sample + "' build/reports/cyclonedx/bom.json\n");
            gradlew.toFile().setExecutable(true);
            List<String> said = new ArrayList<>();
            ProjectInit.execute(project, "compatible", false, said::add);
            String all = String.join("\n", said);
            ok(all.contains("plugin CycloneDX 3.6.1 ajouté pour cette commande seulement") && all.contains("SBOM : build/reports/cyclonedx/bom.json")
                    && all.contains("failles non recherchées (hors ligne)") && all.contains("relancez sans --offline"), all);
            ok(Files.readString(project.resolve("build.gradle")).startsWith("plugins { id 'java' }"), "project files untouched");
            // The stand-in wrapper exits 7 unless the --init-script file exists: success proves the script is always passed.
            try (var dotGradle = Files.list(project.resolve(".gradle"))) {
                ok(dotGradle.noneMatch(f -> f.getFileName().toString().startsWith("legacyguard-init-")), "init script (relative path, read by the build) removed after the run");
            }

            // A build that succeeds without writing a new SBOM: an existing file is never analysed, whether it dates
            // from 2019 or was written a moment before the build (no time window).
            Path old = project.resolve("build/reports/cyclonedx/bom.json");
            Files.writeString(gradlew, "#!/bin/sh\necho 'BUILD SUCCESSFUL'\n");
            for (long when : new long[] {1_559_347_200_000L, System.currentTimeMillis()}) {
                Files.setLastModifiedTime(old, java.nio.file.attribute.FileTime.fromMillis(when));
                try {
                    ProjectInit.execute(project, "compatible", false, s -> {});
                    throw new AssertionError("existing SBOM accepted (" + when + ")");
                } catch (IllegalStateException ex) {
                    ok(ex.getMessage().contains("n'a pas été réécrit par cette exécution") && ex.getMessage().contains("build/reports/cyclonedx/bom.json"), ex.getMessage());
                }
            }
            var before = ProjectInit.sbomState(project);
            ok(ProjectInit.freshSbom(before, ProjectInit.sbomState(project)).isEmpty(), "unchanged file: not this run's SBOM");
            Files.writeString(old, Files.readString(old).replaceFirst("\\{", "{\"serialNumber\":\"urn:uuid:new\","));
            ok(ProjectInit.freshSbom(before, ProjectInit.sbomState(project)).orElseThrow().equals(old.normalize()), "rewritten file: this run's SBOM");

            Files.writeString(gradlew, "#!/bin/sh\necho 'Exception in thread \"main\" java.lang.RuntimeException: Timeout of 120000 reached waiting for exclusive access to file: x.zip'\nexit 1\n");
            try {
                ProjectInit.execute(project, "compatible", false, s -> {});
                throw new AssertionError("failure accepted");
            } catch (IllegalStateException ex) {
                ok(ex.getMessage().contains("IntelliJ") && ex.getMessage().contains("Journal complet"), ex.getMessage());
            }
        } finally {
            delete(project);
        }
    }

    /** Offline: the wrapper would download Gradle, so init stops before running it. */
    private static void offlineWithoutGradle() throws Exception {
        if (System.getProperty("os.name", "").toLowerCase().startsWith("windows")) return;
        Path project = temp();
        try {
            Files.writeString(project.resolve("settings.gradle"), "rootProject.name = 'shop'\n");
            Files.createDirectories(project.resolve("gradle/wrapper"));
            Files.writeString(project.resolve("gradle/wrapper/gradle-wrapper.properties"),
                    "distributionUrl=https\\://services.gradle.org/distributions/gradle-0.0.1-legacyguard-test-bin.zip\n");
            Path gradlew = project.resolve("gradlew");
            Files.writeString(gradlew, "#!/bin/sh\nexit 9\n");
            gradlew.toFile().setExecutable(true);
            try {
                ProjectInit.execute(project, "compatible", false, s -> {});
                throw new AssertionError("download attempted offline");
            } catch (IllegalStateException ex) {
                ok(ex.getMessage().contains("Mode hors ligne") && ex.getMessage().contains("pas encore installé"), ex.getMessage());
            }
        } finally {
            delete(project);
        }
    }

    /** A project that does not match the analysis, a PARTIAL analysis, Maven offline: init never writes a misleading result. */
    private static void reliability() throws Exception {
        if (System.getProperty("os.name", "").toLowerCase().startsWith("windows")) return;
        Path project = temp();
        try {
            Files.writeString(project.resolve("settings.gradle"), "rootProject.name = 'billing'\n");
            Files.writeString(project.resolve("build.gradle"), "plugins { id 'java' }\ndependencies {\n  implementation 'com.google.guava:guava:29.0-jre'\n}\n");
            Path sample = Path.of("samples/demo-sbom.json").toAbsolutePath();
            Path gradlew = project.resolve("gradlew");
            Files.writeString(gradlew, "#!/bin/sh\nmkdir -p build/reports/cyclonedx\nprintf '{\"serialNumber\":\"urn:uuid:%s\",' \"$$\" > build/reports/cyclonedx/bom.json\n"
                    + "tail -c +2 '" + sample + "' >> build/reports/cyclonedx/bom.json\n");
            gradlew.toFile().setExecutable(true);
            // Analysis of another project (« overrides »): refused before any patch is written, unless --force.
            try {
                ProjectInit.execute(project, "compatible", true, false, s -> {}, (sbom, live) -> OverrideSnippetsTests.sample());
                throw new AssertionError("patch written for another project");
            } catch (IllegalArgumentException ex) {
                ok(ex.getMessage().contains("« overrides »") && ex.getMessage().contains("--force"), ex.getMessage());
            }
            ok(!Files.exists(project.resolve("legacyguard.patch")), "no patch written");
            ok(ProjectInit.execute(project, "compatible", true, true, s -> {}, (sbom, live) -> OverrideSnippetsTests.sample()) == 0
                    && Files.exists(project.resolve("legacyguard.patch")), "--force writes it");
            Files.delete(project.resolve("legacyguard.patch"));

            // PARTIAL analysis without any finding: never « aucune faille connue », exit code 3.
            var map = new java.util.LinkedHashMap<String,Object>(OverrideSnippetsTests.sample().toMap(true));
            map.put("project", "billing");
            map.put("vulnerabilities", List.of());
            map.put("status", "PARTIAL");
            map.put("osvCoverage", Map.of("available", true, "total", 5, "queried", 2));
            List<String> said = new ArrayList<>();
            int code = ProjectInit.execute(project, "compatible", true, false, said::add, (sbom, live) -> ScanModel.Scan.fromMap(map));
            String all = String.join("\n", said);
            ok(code == 3 && !all.toLowerCase().contains("aucune faille connue") && all.contains("analyse incomplète")
                    && all.contains("3 dépendance(s) sur 5") && !Files.exists(project.resolve("legacyguard.patch")), code + "\n" + all);
        } finally {
            delete(project);
        }
        Path maven = temp();
        try {
            Files.writeString(maven.resolve("pom.xml"), "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>\n");
            Path mvnw = maven.resolve("mvnw");
            Files.writeString(mvnw, "#!/bin/sh\ntouch ran\nexit 9\n");
            mvnw.toFile().setExecutable(true);
            try {
                ProjectInit.execute(maven, "compatible", false, s -> {});
                throw new AssertionError("Maven run offline");
            } catch (IllegalStateException ex) {
                ok(ex.getMessage().contains("Mode hors ligne impossible pour un projet Maven")
                        && ex.getMessage().contains(Launch.command("--scan", maven.toAbsolutePath().normalize().resolve("target").resolve("bom.json").toString())), ex.getMessage());
            }
            ok(!Files.exists(maven.resolve("ran")), "nothing launched: the Maven wrapper cannot download anything");
            ok(ProjectInit.diagnose("[ERROR] Failed to execute goal org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom (default-cli) on project mw: Goal requires online mode for execution but Maven is currently offline.",
                    ProjectInit.Kind.MAVEN, maven, false).contains("Mode hors ligne impossible"), "Maven offline diagnosis");
        } finally {
            delete(maven);
        }
    }

    /**
     * 2.3.1: init names the real command of this LegacyGuard (never « legacyguard.jar » nor port 8080), and --open changes
     * only the closing hint: same exit codes (0, and 3 for an incomplete analysis), same patch.
     */
    private static void openOption() throws Exception {
        if (System.getProperty("os.name", "").toLowerCase().startsWith("windows")) return;
        Path project = temp();
        try {
            Files.writeString(project.resolve("settings.gradle"), "rootProject.name = 'overrides'\n");
            Files.writeString(project.resolve("build.gradle"), "plugins { id 'java' }\ndependencies {\n  implementation 'com.google.guava:guava:29.0-jre'\n}\n");
            Path sample = Path.of("samples/demo-sbom.json").toAbsolutePath();
            Path gradlew = project.resolve("gradlew");
            Files.writeString(gradlew, "#!/bin/sh\nmkdir -p build/reports/cyclonedx\nprintf '{\"serialNumber\":\"urn:uuid:%s\",' \"$$\" > build/reports/cyclonedx/bom.json\n"
                    + "tail -c +2 '" + sample + "' >> build/reports/cyclonedx/bom.json\n");
            gradlew.toFile().setExecutable(true);
            var partial = new java.util.LinkedHashMap<String,Object>(OverrideSnippetsTests.sample().toMap(true));
            partial.put("vulnerabilities", List.of());
            partial.put("status", "PARTIAL");
            partial.put("osvCoverage", Map.of("available", true, "total", 5, "queried", 2));
            var incomplete = ScanModel.Scan.fromMap(partial);
            for (boolean open : new boolean[] {false, true}) {
                List<String> said = new ArrayList<>();
                int code = ProjectInit.execute(project, "compatible", true, true, open, said::add, (sbom, live) -> OverrideSnippetsTests.sample());
                String text = String.join("\n", said);
                ok(code == 0 && Files.exists(project.resolve("legacyguard.patch")), "--open=" + open + ": exit 0 and patch written");
                ok(!text.contains("legacyguard.jar") && !text.contains(":8080"), "--open=" + open + ": no hard-coded jar name or port: " + text);
                ok(open ? text.contains("L'interface web s'ouvre à la fin de l'analyse.")
                        : text.contains(Launch.command("--server", "0")) && text.contains("--open"), "--open=" + open + " closing hint: " + text);
                Files.delete(project.resolve("legacyguard.patch"));
                int partialCode = ProjectInit.execute(project, "compatible", true, true, open, s -> {}, (sbom, live) -> incomplete);
                ok(partialCode == 3, "--open=" + open + ": incomplete analysis keeps exit code 3, got " + partialCode);
            }
            // The report saved by this run is the one --open shows; when saving fails there is no id, and nothing is shown.
            var saved = ProjectInit.run(project, "compatible", true, true, true, s -> {}, (sbom, live) -> OverrideSnippetsTests.sample());
            ok(saved.code() == 0 && saved.scanId() != null && Files.isRegularFile(AppInfo.dataDir().resolve(saved.scanId() + ".json")),
                    "saved report id " + saved);
            Path data = AppInfo.dataDir();
            Path moved = data.resolveSibling(data.getFileName() + ".moved");
            Files.move(data, moved);
            Files.writeString(data, "not a folder");
            try {
                List<String> said = new ArrayList<>();
                var failed = ProjectInit.run(project, "compatible", true, true, true, said::add, (sbom, live) -> OverrideSnippetsTests.sample());
                String text = String.join("\n", said);
                ok(failed.scanId() == null && text.contains("analyse non enregistrée"), "save failure: no id " + failed);
                ok(!text.contains("s'ouvre") && !text.contains("Rapport détaillé"), "save failure: no announced interface: " + text);
            } finally {
                Files.delete(data);
                Files.move(moved, data);
            }
            Files.deleteIfExists(project.resolve("legacyguard.patch"));
            // Maven project with neither mvnw nor Maven installed, named from another folder: offline is refused first (never the
            // « Maven introuvable » advice with --online), and online the advice names that project by absolute path, not « . ».
            Path bare = project.resolve("projet maven nu");
            Files.createDirectories(bare);
            Files.writeString(bare.resolve("pom.xml"), "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>nu</artifactId><version>1</version></project>\n");
            try {
                ProjectInit.execute(bare, "compatible", false, s -> {});
                throw new AssertionError("Maven offline accepted");
            } catch (IllegalStateException ex) {
                ok(ex.getMessage().equals(ProjectInit.offlineMaven(bare.toAbsolutePath().normalize())) && !ex.getMessage().contains("--online"),
                        "offline refused before any tool lookup: " + ex.getMessage());
            }
            String absolute = bare.toAbsolutePath().normalize().toString();
            for (boolean windows : new boolean[] {false, true}) {
                try {
                    ProjectInit.tool(bare, ProjectInit.Kind.MAVEN, windows, name -> java.util.Optional.empty());
                    throw new AssertionError("Maven found");
                } catch (IllegalArgumentException ex) {
                    ok(ex.getMessage().contains(Launch.command("--scan", absolute, "--online", "--patch-pom", absolute))
                            && !ex.getMessage().contains("--scan . ") && !ex.getMessage().contains("--patch-pom ."), ex.getMessage());
                }
            }
            // Maven offline: the fallback command names the requested project's own SBOM, by absolute path.
            Path spaced = project.resolve("projet maven");
            ok(ProjectInit.offlineMaven(spaced).contains(Launch.command("--scan", spaced.toAbsolutePath().normalize().resolve("target").resolve("bom.json").toString()))
                    && !ProjectInit.offlineMaven(spaced).contains("--scan target/bom.json"), ProjectInit.offlineMaven(spaced));
        } finally {
            delete(project);
        }
    }

    public static void main(String[] args) throws Exception {
        openOption();
        reliability();
        offlineWithoutGradle();
        versions();
        toolChoice();
        javaChoice();
        diagnosis();
        wrapperDownload();
        wholeFlow();
        System.out.println("PASS: init (Maven/Gradle tool choice, plugin line per Gradle, JDK choice, resumable wrapper download, diagnosis, whole flow)");
    }
}
