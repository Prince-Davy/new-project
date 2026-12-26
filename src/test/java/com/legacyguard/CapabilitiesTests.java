package com.legacyguard;

import com.legacyguard.Capabilities.Capability;
import com.legacyguard.Capabilities.Operation;
import com.legacyguard.Capabilities.Profile;
import com.legacyguard.ProjectPatcher.PomFile;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

/**
 * LegacyGuard 3.0, lot 1: the effective right is distribution ∩ mission ∩ role, decided before any side effect, on the
 * command line, the API and (through the session) the web interface. Each refusal is set against the same operation
 * allowed elsewhere, so that it proves the profile, not a wrong role, an invalid request or another project.
 * No network: OSV, GitHub, the build and the patch generators are local doubles that count their calls.
 */
public final class CapabilitiesTests {
    private static final List<String> failures = new ArrayList<>();

    private static void check(String name, boolean value, Object detail) {
        System.out.println((value ? "OK     " : "ÉCHEC  ") + name + (value ? "" : " — " + detail));
        if (!value) failures.add(name);
    }

    interface Body { void run() throws Exception; }

    private static void run(String name, Body body) {
        try { body.run(); } catch (Throwable t) { check(name, false, t.getClass().getSimpleName() + " : " + t.getMessage()); }
    }

    static final Path CLASSES = Path.of("build/classes").toAbsolutePath();

    public static void main(String[] args) throws Exception {
        rules();
        counterAudit();
        cli();
        init();
        api();
        preferences();
        if (!failures.isEmpty()) throw new AssertionError(failures.size() + " cas en échec : " + failures);
        System.out.println("CapabilitiesTests OK");
    }

    // ------------------------------------------------------------------ 1. the rules

    static Capabilities of(Profile distribution, String mission) {
        return Capabilities.of(distribution, distribution.capabilities(), mission, c -> true);
    }

    static void rules() {
        run("R1 standard sans option : toutes les capacités, comportement 2.3.2", () -> {
            var c = Capabilities.of(Profile.STANDARD, EnumSet.allOf(Capability.class), null, c2 -> true);
            check("R1 standard sans option : toutes les capacités, comportement 2.3.2", c.effective().equals(EnumSet.allOf(Capability.class))
                    && c.distribution() == Profile.STANDARD && c.mission() == Profile.STANDARD, c.summary());
        });
        run("R2 profil inconnu : échec, jamais de repli sur standard", () -> {
            try { of(Profile.STANDARD, "tout"); check("R2 profil inconnu : échec, jamais de repli sur standard", false, "accepté"); }
            catch (IllegalArgumentException ex) {
                check("R2 profil inconnu : échec, jamais de repli sur standard", ex.getMessage().contains("Profil inconnu : tout")
                        && ex.getMessage().contains("standard, consultation, java-patch"), ex.getMessage());
            }
        });
        run("R3 mission plus large que la distribution : refusée", () -> {
            try { of(Profile.CONSULTATION, "standard"); check("R3 mission plus large que la distribution : refusée", false, "accepté"); }
            catch (Capabilities.Refused ex) {
                check("R3 mission plus large que la distribution : refusée", ex.getMessage().contains("« standard »")
                        && ex.getMessage().contains("« consultation »"), ex.getMessage());
            }
        });
        run("R4 mission plus étroite : intersection", () -> {
            var c = of(Profile.STANDARD, "consultation");
            check("R4 mission plus étroite : intersection", c.effective().equals(Profile.CONSULTATION.capabilities())
                    && !c.decide(Operation.PATCH_PROJECT, LocalAccess.Role.ADMIN).allowed()
                    && c.decide(Operation.PATCH_PROJECT, LocalAccess.Role.ADMIN).message().contains("mission"), c.summary());
        });
        run("R5 Administrateur et --force ne réactivent rien ; rôle toujours appliqué", () -> {
            var consult = of(Profile.CONSULTATION, null);
            var java = of(Profile.JAVA_PATCH, null);
            var refused = consult.decide(Operation.PATCH_PROJECT, LocalAccess.Role.ADMIN);
            var viewer = java.decide(Operation.PATCH_PROJECT, LocalAccess.Role.VIEWER);
            var reviewer = java.decide(Operation.PATCH_PROJECT, LocalAccess.Role.REVIEWER);
            var github = java.decide(Operation.GITHUB_PR, LocalAccess.Role.ADMIN);
            check("R5 Administrateur et --force ne réactivent rien ; rôle toujours appliqué", !refused.allowed()
                    && refused.reason() == Capabilities.Reason.UNAVAILABLE && refused.missing().contains(Capability.PATCH_GENERATE)
                    && !viewer.allowed() && viewer.reason() == Capabilities.Reason.ROLE && reviewer.allowed()
                    && !github.allowed() && github.reason() == Capabilities.Reason.UNAVAILABLE,
                    refused + " / " + viewer + " / " + reviewer + " / " + github);
        });
        run("R6 capacité déclarée mais classes absentes : indisponible", () -> {
            var c = Capabilities.of(Profile.STANDARD, EnumSet.allOf(Capability.class), null, cap -> cap != Capability.GITHUB_PR);
            check("R6 capacité déclarée mais classes absentes : indisponible", !c.effective().contains(Capability.GITHUB_PR)
                    && !c.decide(Operation.GITHUB_PR, LocalAccess.Role.ADMIN).allowed()
                    && c.decide(Operation.GITHUB_PR, LocalAccess.Role.ADMIN).message().contains("non installé"), c.summary());
        });
        run("R7 descripteur de distribution : lu, invalide refusé, absent = standard", () -> {
            Path dir = Files.createTempDirectory("lg-dist-");
            var standard = Capabilities.load(dir, Map.of(), null);
            descriptor(dir, "consultation", "REPORT_READ,REPORT_EXPORT,SBOM_INVENTORY,EVIDENCE_REVIEW,PREFERENCES"); // the full list of consultation (PREFERENCES: lot 1C-2)
            var consult = Capabilities.load(dir, Map.of(), null);
            descriptor(dir, "consultation", "REPORT_READ,PATCH_GENERATE");
            var narrowed = Capabilities.load(dir, Map.of(), null);
            descriptor(dir, "inconnue", "REPORT_READ");
            String invalid = "";
            try { Capabilities.load(dir, Map.of(), null); } catch (IllegalStateException ex) { invalid = ex.getMessage(); }
            check("R7 descripteur de distribution : lu, invalide refusé, absent = standard", standard.distribution() == Profile.STANDARD
                    && consult.distribution() == Profile.CONSULTATION && consult.effective().equals(Profile.CONSULTATION.capabilities())
                    && !narrowed.effective().contains(Capability.PATCH_GENERATE) && invalid.contains("Distribution invalide"),
                    standard.summary() + " / " + consult.summary() + " / " + narrowed.summary() + " / " + invalid);
        });
        run("R8 mission par variable d'environnement, option prioritaire", () -> {
            Path dir = Files.createTempDirectory("lg-dist-");
            var env = Capabilities.load(dir, Map.of("LEGACYGUARD_PROFILE", "java-patch"), null);
            var cli = Capabilities.load(dir, Map.of("LEGACYGUARD_PROFILE", "java-patch"), "consultation");
            check("R8 mission par variable d'environnement, option prioritaire", env.mission() == Profile.JAVA_PATCH && cli.mission() == Profile.CONSULTATION,
                    env.summary() + " / " + cli.summary());
        });
        run("R9 modules déclarés : identifiant, capacités, accès, tests ; installé / activé / autorisé", () -> {
            var c = Capabilities.of(Profile.JAVA_PATCH, Profile.JAVA_PATCH.capabilities(), "consultation", cap -> cap != Capability.GITHUB_PR);
            var modules = Json.arrayOrEmpty(c.summary().get("modules"));
            var github = modules.stream().map(Json::object).filter(m -> "connector-github".equals(m.get("id"))).findFirst().orElseThrow();
            var patch = modules.stream().map(Json::object).filter(m -> "java-patch".equals(m.get("id"))).findFirst().orElseThrow();
            check("R9 modules déclarés : identifiant, capacités, accès, tests ; installé / activé / autorisé", modules.size() == 6
                    && Boolean.FALSE.equals(github.get("installed")) && Boolean.FALSE.equals(github.get("enabled"))
                    && Boolean.TRUE.equals(patch.get("installed")) && Boolean.TRUE.equals(patch.get("enabled")) && Boolean.FALSE.equals(patch.get("authorized"))
                    && github.containsKey("network") && patch.containsKey("tests") && patch.containsKey("version"), Json.stringify(modules));
        });
    }

    // ------------------------------------------------------------------ 1b. counter-audit of PR 46 (18f40d1)

    static void counterAudit() {
        var previous = Capabilities.current();
        try {
            run("P1 --profile=valeur accepté, en toute position", () -> {
                String[] a = Capabilities.select(new String[] {"--capabilities", "--profile=consultation"});
                var c = Capabilities.current();
                check("P1 --profile=valeur accepté, en toute position", a.length == 1 && a[0].equals("--capabilities") && c.mission() == Profile.CONSULTATION,
                        String.join(" ", a) + " " + c.mission());
            });
            for (String[] bad : List.of(new String[] {"--profile="}, new String[] {"--profile", "consultation", "--profile=consultation"},
                    new String[] {"--profile", "consultation", "--profile", "consultation"}, new String[] {"--profiles", "consultation"},
                    new String[] {"--profile", ""}, new String[] {"--version", "--profile", "inconnu"}))
                run("P2 sélection de profil invalide refusée : " + String.join(" ", bad), () -> {
                    try { Capabilities.select(bad); check("P2 sélection de profil invalide refusée : " + String.join(" ", bad), false, "acceptée"); }
                    catch (IllegalArgumentException ex) { check("P2 sélection de profil invalide refusée : " + String.join(" ", bad), true, ""); }
                });
            run("P3 commandes de relance : la mission restreinte est conservée, le standard inchangé", () -> {
                Capabilities.setCurrentForTests(of(Profile.STANDARD, "consultation"));
                String restricted = Launch.command("--server", "0");
                Capabilities.setCurrentForTests(of(Profile.STANDARD, null));
                String standard = Launch.command("--server", "0");
                Capabilities.setCurrentForTests(of(Profile.CONSULTATION, null));
                String distribution = Launch.command("--server", "0");
                check("P3 commandes de relance : la mission restreinte est conservée, le standard inchangé",
                        restricted.endsWith(" --profile consultation --server 0") && standard.endsWith(" --server 0") && !standard.contains("--profile")
                                && !distribution.contains("--profile"), restricted + " | " + standard + " | " + distribution);
            });
        } finally {
            Capabilities.setCurrentForTests(previous);
        }
    }

    static void descriptor(Path dir, String distribution, String capabilities) throws Exception {
        Path file = Files.createDirectories(dir.resolve("META-INF/legacyguard")).resolve("distribution.properties");
        Files.writeString(file, "distribution=" + distribution + "\ncapabilities=" + capabilities + "\n");
    }

    /**
     * A distribution folder as package.sh composes it (3.0, lot 1B): its descriptor and only the classes of its modules,
     * so that a separate JVM started on it alone passes the composition check like a real JAR.
     */
    static void distribution(Path dir, String distribution, String capabilities) throws Exception {
        descriptor(dir, distribution, capabilities);
        var kept = new java.util.HashSet<String>();
        for (String id : Capabilities.modulesOf(Profile.named(distribution))) kept.addAll(Capabilities.module(id).classes());
        Path target = Files.createDirectories(dir.resolve("com/legacyguard"));
        try (Stream<Path> classes = Files.list(CLASSES.resolve("com/legacyguard"))) {
            for (Path c : classes.toList()) {
                String name = c.getFileName().toString();
                if (kept.contains(name.replaceAll("[.]class$", "").replaceAll("[$].*", ""))) Files.copy(c, target.resolve(name));
            }
        }
    }

    // ------------------------------------------------------------------ 2. command line (separate JVMs, real descriptor)

    record Ran(int code, String out) {}

    static Ran java(Path descriptorDir, Path cwd, Map<String,String> env, String... args) throws Exception {
        List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", (descriptorDir == null ? CLASSES : descriptorDir).toString(), "com.legacyguard.Main"));
        command.addAll(List.of(args));
        var pb = new ProcessBuilder(command).directory(cwd.toFile()).redirectErrorStream(true);
        pb.environment().remove("JAVA_TOOL_OPTIONS");
        pb.environment().remove("LEGACYGUARD_PROFILE");
        pb.environment().put("LEGACYGUARD_DATA_DIR", cwd.resolve("data").toString());
        pb.environment().put("LEGACYGUARD_NO_BROWSER", "1");
        pb.environment().putAll(env);
        var p = pb.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new Ran(p.waitFor(), out.replaceAll("(?m)^Picked up .*\\R", ""));
    }

    static List<String> tree(Path dir) throws Exception {
        try (Stream<Path> s = Files.walk(dir)) { return s.map(p -> dir.relativize(p).toString()).sorted().toList(); }
    }

    static void cli() throws Exception {
        Path consult = Files.createTempDirectory("lg-consult-"), javaPatch = Files.createTempDirectory("lg-javapatch-");
        distribution(consult, "consultation", "REPORT_READ,REPORT_EXPORT,SBOM_INVENTORY,EVIDENCE_REVIEW");
        distribution(javaPatch, "java-patch", "REPORT_READ,REPORT_EXPORT,SBOM_INVENTORY,EVIDENCE_REVIEW,REPORT_WRITE,REPORT_DELETE,PROJECT_BUILD,ANALYSIS_ONLINE,PATCH_GENERATE");
        Path work = Files.createTempDirectory("lg-cli dir ");
        Path sbom = Path.of("samples/demo-sbom.json").toAbsolutePath();
        Path pom = work.resolve("pom.xml");
        Files.writeString(pom, Files.readString(CompatibilityTests.FIXTURE.resolve("pom.xml")));
        Path missing = work.resolve("absent.json");

        run("C1 consultation : inventaire SBOM hors ligne autorisé, sans écriture", () -> {
            var before = tree(work);
            var r = java(consult, work, Map.of(), "--scan", sbom.toString());
            check("C1 consultation : inventaire SBOM hors ligne autorisé, sans écriture", r.code() == 0 && r.out().contains("\"status\":\"NOT_CHECKED\"")
                    && tree(work).equals(before), r.code() + " " + r.out().substring(0, Math.min(200, r.out().length())));
        });
        run("C2 consultation : analyse en ligne refusée avant lecture et réseau (code 4) ; java-patch passe la décision", () -> {
            var refused = java(consult, work, Map.of(), "--scan", missing.toString(), "--online");
            var allowed = java(javaPatch, work, Map.of(), "--scan", missing.toString(), "--online");
            check("C2 consultation : analyse en ligne refusée avant lecture et réseau (code 4) ; java-patch passe la décision", refused.code() == 4
                    && refused.out().contains("analyse en ligne") && refused.out().contains("« consultation »") && !refused.out().contains("introuvable")
                    && allowed.code() == 1 && allowed.out().contains("introuvable"), refused + " / " + allowed);
        });
        run("C3 consultation : --patch-pom refusé avant toute écriture (pom.legacyguard.xml absent)", () -> {
            var refused = java(consult, work, Map.of(), "--scan", sbom.toString(), "--patch-pom", pom.toString(), "--force");
            check("C3 consultation : --patch-pom refusé avant toute écriture (pom.legacyguard.xml absent)", refused.code() == 4
                    && refused.out().contains("génération de patch") && !Files.exists(work.resolve("pom.legacyguard.xml")) && !refused.out().contains("\"status\""), refused);
        });
        run("C4 --github-pr : refusé en consultation et en java-patch, jamais lancé (jeton présent)", () -> {
            var env = Map.of("LEGACYGUARD_GITHUB_TOKEN", "ghp_" + "x".repeat(36));
            var a = java(consult, work, env, "--scan", missing.toString(), "--github-pr", "acme/erp");
            var b = java(javaPatch, work, env, "--scan", missing.toString(), "--github-pr", "acme/erp");
            var standard = java(null, work, env, "--scan", missing.toString(), "--github-pr", "acme/erp");
            check("C4 --github-pr : refusé en consultation et en java-patch, jamais lancé (jeton présent)", a.code() == 4 && b.code() == 4
                    && b.out().contains("pull request GitHub") && b.out().contains("« java-patch »") && !b.out().contains("ghp_")
                    && standard.code() == 1 && standard.out().contains("introuvable"), a + " / " + b + " / " + standard);
        });
        run("C5 sélection du profil standard sur une distribution consultation : refusée (code 4)", () -> {
            var opt = java(consult, work, Map.of(), "--profile", "standard", "--scan", sbom.toString());
            var env = java(consult, work, Map.of("LEGACYGUARD_PROFILE", "standard"), "--scan", sbom.toString());
            check("C5 sélection du profil standard sur une distribution consultation : refusée (code 4)", opt.code() == 4 && env.code() == 4
                    && opt.out().contains("« standard »") && !opt.out().contains("\"status\""), opt + " / " + env);
        });
        run("C6 profil inconnu : échec (code 1), aucune action", () -> {
            var r = java(null, work, Map.of(), "--profile", "complet", "--scan", sbom.toString());
            var e = java(null, work, Map.of("LEGACYGUARD_PROFILE", ""), "--profile", "--scan", sbom.toString());
            check("C6 profil inconnu : échec (code 1), aucune action", r.code() == 1 && r.out().contains("Profil inconnu : complet")
                    && !r.out().contains("\"status\"") && e.code() == 1, r + " / " + e);
        });
        run("C7 --capabilities : distribution, mission, capacités et modules ; standard inchangé sans option", () -> {
            var c = java(consult, work, Map.of(), "--capabilities");
            var s = java(null, work, Map.of(), "--capabilities");
            var v = java(consult, work, Map.of(), "--version");
            var summary = Json.object(Json.parse(c.out()));
            check("C7 --capabilities : distribution, mission, capacités et modules ; standard inchangé sans option", c.code() == 0
                    && "consultation".equals(summary.get("distribution")) && !String.valueOf(summary.get("effective")).contains("PATCH_GENERATE")
                    && s.out().contains("\"distribution\":\"standard\"") && s.out().contains("GITHUB_PR") && v.code() == 0 && v.out().startsWith("LegacyGuard "), c + " / " + s);
        });
        run("C8 consultation : init refusé avant build, écriture et analyse (code 4) ; aucun fichier créé", () -> {
            Path project = Files.createTempDirectory("lg-init-");
            Files.writeString(project.resolve("pom.xml"), Files.readString(CompatibilityTests.FIXTURE.resolve("pom.xml")));
            Path mvnw = project.resolve("mvnw");
            Files.writeString(mvnw, "#!/bin/sh\ntouch ran\nexit 9\n");
            mvnw.toFile().setExecutable(true);
            var before = tree(project);
            var r = java(consult, project, Map.of(), "init", "--open");
            check("C8 consultation : init refusé avant build, écriture et analyse (code 4) ; aucun fichier créé", r.code() == 4
                    && r.out().contains("lancement du build") && !Files.exists(project.resolve("ran")) && tree(project).equals(before), r + " " + tree(project));
        });
    }

    // ------------------------------------------------------------------ 3. init in process (build double, analysis double)

    static void init() throws Exception {
        Path project = Files.createTempDirectory("lg-init-gradle-");
        Files.writeString(project.resolve("settings.gradle"), "rootProject.name = 'spring-petclinic'\n");
        Files.writeString(project.resolve("build.gradle"), """
                plugins {
                    id 'java'
                    id 'org.springframework.boot' version '2.6.3'
                    id 'io.spring.dependency-management' version '1.0.11.RELEASE'
                }
                dependencies {
                    runtimeOnly 'mysql:mysql-connector-java'
                }
                """);
        Path sample = Path.of("samples/demo-sbom.json").toAbsolutePath();
        Path gradlew = project.resolve("gradlew");
        Files.writeString(gradlew, "#!/bin/sh\ntouch ran\nmkdir -p build/reports/cyclonedx\nprintf '{\"serialNumber\":\"urn:uuid:%s\",' \"$$\" > build/reports/cyclonedx/bom.json\n"
                + "tail -c +2 '" + sample + "' >> build/reports/cyclonedx/bom.json\n");
        gradlew.toFile().setExecutable(true);
        var scan = CompatibilityTests.scan();
        AtomicInteger analyses = new AtomicInteger();
        java.util.function.BiFunction<String,Boolean,ScanModel.Scan> analyse = (sbom, live) -> { analyses.incrementAndGet(); return scan; };
        var previous = Capabilities.current();
        try {
            run("I1 consultation : init refusé, ni build ni analyse ni patch ni rapport", () -> {
                Capabilities.setCurrentForTests(of(Profile.CONSULTATION, null));
                var before = tree(project);
                String message = "";
                try { ProjectInit.execute(project, "extended", true, true, false, s -> {}, analyse); }
                catch (Capabilities.Refused ex) { message = ex.getMessage(); }
                check("I1 consultation : init refusé, ni build ni analyse ni patch ni rapport", message.contains("« consultation »")
                        && analyses.get() == 0 && !Files.exists(project.resolve("ran")) && tree(project).equals(before), message + " " + tree(project));
            });
            run("I2 java-patch : init Gradle de confiance, patch écrit (plugin 2.7.18, MySQL relocalisé)", () -> {
                Capabilities.setCurrentForTests(of(Profile.JAVA_PATCH, null));
                List<String> said = new ArrayList<>();
                int code = ProjectInit.execute(project, "extended", true, true, false, said::add, analyse);
                String patch = Files.exists(project.resolve("legacyguard.patch")) ? Files.readString(project.resolve("legacyguard.patch")) : "";
                check("I2 java-patch : init Gradle de confiance, patch écrit (plugin 2.7.18, MySQL relocalisé)", code == 0 && analyses.get() == 1
                        && Files.exists(project.resolve("ran")) && patch.contains("+    id 'org.springframework.boot' version '2.7.18'")
                        && patch.contains("+    runtimeOnly 'com.mysql:mysql-connector-j'"), code + " " + String.join("\n", said));
            });
        } finally {
            Capabilities.setCurrentForTests(previous);
        }
    }

    // ------------------------------------------------------------------ 4. API (local doubles count every call)

    static final class Counters {
        final AtomicInteger project = new AtomicInteger(), pom = new AtomicInteger(), github = new AtomicInteger(), osv = new AtomicInteger();
    }

    static ApiServer server(Path data, Capabilities capabilities, Counters n, HttpServer osv) throws Exception {
        var engine = new ScanEngine(new SbomParser(), new OsvClient(URI.create("http://127.0.0.1:" + osv.getAddress().getPort() + "/v1/querybatch")));
        var verifier = new CandidateVerifier(new OsvClient(URI.create("http://127.0.0.1:" + osv.getAddress().getPort() + "/v1/querybatch")));
        var s = new ApiServer(0, Path.of("web"), data, engine, verifier, capabilities);
        // Module java-patch itself, wrapped so that every call reaching a generator is counted.
        var real = new PatchCommand();
        s.patchesForTests(new Modules.Patches() {
            @Override public Map<String,Object> pom(String pom, ScanModel.Scan scan, String mode) { n.pom.incrementAndGet(); return real.pom(pom, scan, mode); }
            @Override public Map<String,Object> project(Map<String,Object> body, ScanModel.Scan scan, String mode) { n.project.incrementAndGet(); return real.project(body, scan, mode); }
            @Override public int write(Path target, ScanModel.Scan scan, String mode, Path out, boolean force) { throw new AssertionError("CLI only"); }
        });
        s.githubForTests((scan, repository, base, mode, token, draft) -> { n.github.incrementAndGet(); return Map.of("status", "OPENED", "number", 1); });
        s.start();
        return s;
    }

    record Reply(int status, String body) {}

    static Reply send(ApiServer s, LocalAccess.Role role, String method, String path, String type, String body) throws Exception {
        URI uri = URI.create("http://127.0.0.1:" + s.port() + path);
        var b = AuthTestClient.builder(s, uri, role);
        if (type != null) b.header("Content-Type", type);
        var request = b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body)).build();
        var response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
        return new Reply(response.statusCode(), response.body());
    }

    static void api() throws Exception {
        var scan = CompatibilityTests.scan();
        String pom = Files.readString(CompatibilityTests.FIXTURE.resolve("pom.xml"));
        String projectBody = Json.stringify(Map.of("files", List.of(Map.of("path", "pom.xml", "content", pom))));
        String gradleBody = Json.stringify(Map.of("files", List.of(
                Map.of("path", "settings.gradle", "content", "rootProject.name = 'spring-petclinic'\n"),
                Map.of("path", "build.gradle", "content", "plugins {\n    id 'org.springframework.boot' version '2.6.3'\n    id 'io.spring.dependency-management' version '1.0.11.RELEASE'\n}\n"
                        + "dependencies {\n    runtimeOnly 'mysql:mysql-connector-java'\n}\n"))));
        String sbom = Files.readString(Path.of("samples/demo-sbom.json"));
        String prBody = Json.stringify(Map.of("repository", "acme/erp", "mode", "extended", "token", "ghp_" + "y".repeat(36)));
        String verifyBody = Json.stringify(Map.of("component", "ch.qos.logback:logback-core", "currentVersion", "1.2.10", "candidateVersion", "1.2.13"));
        HttpServer osv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        Counters osvCount = new Counters();
        osv.createContext("/", e -> { osvCount.osv.incrementAndGet(); byte[] b = "{\"results\":[]}".getBytes(); e.sendResponseHeaders(200, b.length); e.getResponseBody().write(b); e.close(); });
        osv.start();
        String base = "/api/v1/scans/" + scan.id();
        try {
            // Consultation: an authenticated administrator, valid requests, a project that normally produces a patch.
            Path data = Files.createTempDirectory("lg-api-consult-").resolve("scans");
            new ScanStore(data).save(scan);
            Counters n = new Counters();
            try (var s = server(data, of(Profile.CONSULTATION, null), n, osv)) {
                var root = data.getParent();
                var before = tree(root);
                record Case(String name, String method, String path, String type, String body) {}
                List<Case> refused = List.of(
                        new Case("project-patch", "POST", base + "/project-patch?mode=extended", "application/json", projectBody),
                        new Case("pom-patch", "POST", base + "/pom-patch?mode=extended", "application/xml", pom),
                        new Case("github-pr", "POST", base + "/github-pr", "application/json", prBody),
                        new Case("verify-candidate", "POST", base + "/verify-candidate", "application/json", verifyBody),
                        new Case("import SBOM", "POST", "/api/v1/scans", "application/json", sbom),
                        new Case("import SBOM en ligne", "POST", "/api/v1/scans?online=true", "application/json", sbom),
                        new Case("import preuves Maven", "POST", base + "/maven-evidence", "application/json", "{}"),
                        new Case("suppression", "DELETE", base, null, null));
                for (Case c : refused)
                    run("A1 consultation, Administrateur : " + c.name() + " refusé (403 capacité)", () -> {
                        var r = send(s, LocalAccess.Role.ADMIN, c.method(), c.path(), c.type(), c.body());
                        check("A1 consultation, Administrateur : " + c.name() + " refusé (403 capacité)", r.status() == 403
                                && r.body().contains("\"reason\":\"UNAVAILABLE\"") && r.body().contains("consultation") && !r.body().contains("ghp_"), r);
                    });
                run("A2 consultation : aucun appel au générateur, au réseau, au connecteur ; aucun fichier créé ou modifié", () ->
                        check("A2 consultation : aucun appel au générateur, au réseau, au connecteur ; aucun fichier créé ou modifié", n.project.get() == 0
                                && n.pom.get() == 0 && n.github.get() == 0 && osvCount.osv.get() == 0 && tree(root).equals(before)
                                && new ScanStore(data).find(scan.id()).isPresent(), n.project + " " + n.pom + " " + n.github + " " + osvCount.osv + " " + tree(root)));
                run("A3 consultation : lecture et exports autorisés", () -> {
                    var list = send(s, LocalAccess.Role.VIEWER, "GET", "/api/v1/scans", null, null);
                    var report = send(s, LocalAccess.Role.VIEWER, "GET", base + "/report", null, null);
                    var csv = send(s, LocalAccess.Role.VIEWER, "GET", base + "/vulnerabilities.csv", null, null);
                    var one = send(s, LocalAccess.Role.ADMIN, "GET", base, null, null);
                    check("A3 consultation : lecture et exports autorisés", list.status() == 200 && report.status() == 200 && csv.status() == 200
                            && one.status() == 200 && list.body().contains(scan.id()), list.status() + " " + report.status() + " " + csv.status() + " " + one.status());
                });
                run("A4 consultation : la session expose les opérations effectives (pas de politique en JavaScript)", () -> {
                    var r = send(s, LocalAccess.Role.ADMIN, "GET", "/api/v1/session", null, null);
                    var body = Json.object(Json.parse(r.body()));
                    var ops = Json.object(body.get("operations"));
                    check("A4 consultation : la session expose les opérations effectives (pas de politique en JavaScript)", "consultation".equals(body.get("distribution"))
                            && Boolean.FALSE.equals(Json.object(ops.get("PATCH_PROJECT")).get("allowed"))
                            && "UNAVAILABLE".equals(Json.object(ops.get("PATCH_PROJECT")).get("reason"))
                            && Boolean.TRUE.equals(Json.object(ops.get("REPORT_EXPORT")).get("allowed")), r.body());
                });
            }

            // Same requests, standard distribution: the operations really run (the refusals above prove the profile).
            Path data2 = Files.createTempDirectory("lg-api-standard-").resolve("scans");
            new ScanStore(data2).save(scan);
            Counters m = new Counters();
            try (var s = server(data2, of(Profile.STANDARD, null), m, osv)) {
                run("A5 standard : mêmes requêtes autorisées (patch Maven produit, connecteur appelé une fois)", () -> {
                    var patch = send(s, LocalAccess.Role.ADMIN, "POST", base + "/project-patch?mode=extended", "application/json", projectBody);
                    var pr = send(s, LocalAccess.Role.ADMIN, "POST", base + "/github-pr", "application/json", prBody);
                    check("A5 standard : mêmes requêtes autorisées (patch Maven produit, connecteur appelé une fois)", patch.status() == 200
                            && patch.body().contains("mysql-connector-j") && m.project.get() == 1 && pr.status() == 200 && m.github.get() == 1,
                            patch.status() + " " + pr.status() + " " + m.project + " " + m.github);
                });
            }

            // Java with local patch: Maven and Gradle patches; GitHub never called, even for an administrator.
            Path data3 = Files.createTempDirectory("lg-api-java-").resolve("scans");
            new ScanStore(data3).save(scan);
            Counters j = new Counters();
            int osvBefore = osvCount.osv.get();
            try (var s = server(data3, of(Profile.JAVA_PATCH, null), j, osv)) {
                run("A6 java-patch : patch Maven et Gradle générés pour un Validateur", () -> {
                    var maven = send(s, LocalAccess.Role.REVIEWER, "POST", base + "/project-patch?mode=extended", "application/json", projectBody);
                    var gradle = send(s, LocalAccess.Role.REVIEWER, "POST", base + "/project-patch?mode=extended", "application/json", gradleBody);
                    var single = send(s, LocalAccess.Role.REVIEWER, "POST", base + "/pom-patch?mode=extended", "application/xml", pom);
                    check("A6 java-patch : patch Maven et Gradle générés pour un Validateur", maven.status() == 200
                            && maven.body().contains("diff --git a/pom.xml b/pom.xml") && gradle.status() == 200
                            && gradle.body().contains("runtimeOnly 'com.mysql:mysql-connector-j'") && gradle.body().contains("diff --git a/build.gradle b/build.gradle")
                            && single.status() == 200 && j.project.get() == 2 && j.pom.get() == 1, maven.status() + " " + gradle.status() + " " + single.status());
                });
                run("A7 java-patch : Lecteur limité (403 rôle), générateur non appelé", () -> {
                    int before = j.project.get();
                    var r = send(s, LocalAccess.Role.VIEWER, "POST", base + "/project-patch?mode=extended", "application/json", projectBody);
                    check("A7 java-patch : Lecteur limité (403 rôle), générateur non appelé", r.status() == 403 && r.body().contains("Insufficient local role")
                            && j.project.get() == before, r);
                });
                run("A8 java-patch : PR GitHub refusée à l'Administrateur, connecteur jamais appelé", () -> {
                    var r = send(s, LocalAccess.Role.ADMIN, "POST", base + "/github-pr", "application/json", prBody);
                    check("A8 java-patch : PR GitHub refusée à l'Administrateur, connecteur jamais appelé", r.status() == 403
                            && r.body().contains("\"reason\":\"UNAVAILABLE\"") && j.github.get() == 0 && !r.body().contains("ghp_"), r);
                });
                run("A9 java-patch : analyse en ligne sur demande (import en ligne, vérification de cible)", () -> {
                    var imported = send(s, LocalAccess.Role.ADMIN, "POST", "/api/v1/scans?online=true", "application/json", sbom);
                    var verify = send(s, LocalAccess.Role.REVIEWER, "POST", base + "/verify-candidate", "application/json", verifyBody);
                    check("A9 java-patch : analyse en ligne sur demande (import en ligne, vérification de cible)", imported.status() == 201
                            && verify.status() == 200 && osvCount.osv.get() > osvBefore, imported.status() + " " + verify.status() + " " + osvCount.osv);
                });
                run("A10 java-patch : suppression réservée à l'Administrateur", () -> {
                    var viewer = send(s, LocalAccess.Role.REVIEWER, "DELETE", base, null, null);
                    var admin = send(s, LocalAccess.Role.ADMIN, "DELETE", base, null, null);
                    check("A10 java-patch : suppression réservée à l'Administrateur", viewer.status() == 403 && viewer.body().contains("Insufficient local role")
                            && admin.status() == 200, viewer.status() + " " + admin.status());
                });
            }
        } finally {
            osv.stop(0);
        }
    }

    // ------------------------------------------------------------------ 3.0, lot 1C-2 (PR A)

    /**
     * The 16 operations of main 1bf3e76 keep every decision (distribution × mission × role, reason and message),
     * read from tests/fixtures/preferences-1c2/operations-1bf3e76.txt, written once from main's classes. The only
     * addition is PREFERENCES_WRITE: allowed to every signed-in role in every distribution and mission, refused without
     * a session role; a missing PREFERENCES capability makes it UNAVAILABLE, never a role refusal.
     */
    static void preferences() throws Exception {
        List<String> frozen = Files.readAllLines(Path.of("tests/fixtures/preferences-1c2/operations-1bf3e76.txt")).stream()
                .filter(l -> !l.startsWith("#")).toList();
        List<String> now = new ArrayList<>();
        List<String> added = new ArrayList<>();
        for (Profile d : Profile.values()) for (Profile m : Profile.values()) {
            Capabilities c;
            try { c = Capabilities.of(d, d.capabilities(), m.id(), x -> true); }
            catch (Capabilities.Refused ex) { now.add(d.id() + " " + m.id() + " REFUSED"); continue; }
            for (Operation op : Operation.values()) {
                List<LocalAccess.Role> roles = new ArrayList<>(); roles.add(null); roles.addAll(List.of(LocalAccess.Role.values()));
                for (LocalAccess.Role r : roles) {
                    var dec = c.decide(op, r);
                    String line = d.id() + " " + m.id() + " " + op.name() + " " + (r == null ? "-" : r.name()) + " " + dec.reason() + " " + dec.message();
                    if (op == Operation.PREFERENCES_WRITE) added.add(line); else now.add(line);
                }
            }
        }
        check("C2-1 les 16 opérations de main 1bf3e76 : décisions identiques (" + frozen.size() + " lignes)", now.equals(frozen),
                now.size() + " lignes ; premières différences : " + java.util.stream.IntStream.range(0, Math.min(now.size(), frozen.size()))
                        .filter(i -> !now.get(i).equals(frozen.get(i))).limit(3).mapToObj(i -> now.get(i) + " ≠ " + frozen.get(i)).toList());
        check("C2-2 une seule opération ajoutée : PREFERENCES_WRITE", Operation.values().length == 17
                && Arrays.stream(Operation.values()).filter(o -> frozen.stream().noneMatch(l -> l.split(" ")[2].equals(o.name()))).toList()
                        .equals(List.of(Operation.PREFERENCES_WRITE)), Arrays.toString(Operation.values()));
        boolean allAllowed = added.stream().filter(l -> !l.split(" ")[3].equals("-")).allMatch(l -> l.split(" ")[4].equals("ALLOWED"));
        check("C2-3 PREFERENCES_WRITE autorisée aux 3 rôles dans toutes les distributions et missions",
                allAllowed && added.stream().filter(l -> !l.split(" ")[3].equals("-")).count() == 3L * 6, added);
        check("C2-4 PREFERENCES_WRITE : rôle Lecteur requis, capacité PREFERENCES seule",
                Operation.PREFERENCES_WRITE.role() == LocalAccess.Role.VIEWER && Operation.PREFERENCES_WRITE.uses().equals(EnumSet.of(Capability.PREFERENCES)), "");
        for (Profile p : Profile.values())
            check("C2-5 capacité PREFERENCES dans " + p.id(), p.capabilities().contains(Capability.PREFERENCES), p.capabilities());
        var without = EnumSet.allOf(Capability.class); without.remove(Capability.PREFERENCES);
        var dec = Capabilities.of(Profile.STANDARD, without, null, x -> true).decide(Operation.PREFERENCES_WRITE, LocalAccess.Role.ADMIN);
        check("C2-6 capacité absente : UNAVAILABLE, jamais un refus de rôle", !dec.allowed() && dec.reason() == Capabilities.Reason.UNAVAILABLE, dec);
        check("C2-7 PreferencesStore dans le module core (registre et modules/core.txt)",
                Capabilities.module("core").classes().contains("PreferencesStore")
                        && Files.readAllLines(Path.of("modules/core.txt")).contains("PreferencesStore.java"), "");
    }
}
