package com.legacyguard;

import com.legacyguard.ScanModel.AffectedRange;
import com.legacyguard.ScanModel.BootEvidence;
import com.legacyguard.ScanModel.BootOption;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/** Spring Boot BOM reading and upgrade options. Local HTTP server only, no public network. */
public final class SpringBootPlanTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static String bootPom(String version, String tomcat, String framework) {
        return "<?xml version=\"1.0\"?><project><groupId>org.springframework.boot</groupId>"
                + "<artifactId>spring-boot-dependencies</artifactId><version>" + version + "</version>"
                + "<properties><tomcat.version>" + tomcat + "</tomcat.version>"
                + "<spring-framework.version>" + framework + "</spring-framework.version>"
                + "<kotlin.version>1.6.21</kotlin.version></properties>"
                + "<dependencyManagement><dependencies>"
                + "<!-- <dependency><groupId>evil</groupId><artifactId>x</artifactId><version>9</version></dependency> -->"
                + "<dependency><groupId>org.apache.tomcat.embed</groupId><artifactId>tomcat-embed-core</artifactId><version>${tomcat.version}</version></dependency>"
                + "<dependency><groupId>org.example</groupId><artifactId>unresolved</artifactId><version>${missing.version}</version></dependency>"
                + "<dependency><groupId>org.springframework</groupId><artifactId>spring-framework-bom</artifactId><version>${spring-framework.version}</version><type>pom</type><scope>import</scope></dependency>"
                + "<dependency><groupId>org.jetbrains.kotlin</groupId><artifactId>kotlin-bom</artifactId><version>${kotlin.version}</version><type>pom</type><scope>import</scope></dependency>"
                + "</dependencies></dependencyManagement></project>";
    }

    private static Vulnerability adv(String id, String component, String version, List<AffectedRange> ranges) {
        return new Vulnerability(id, component, version, "https://osv.dev/vulnerability/" + id, "s", List.of(), "HIGH",
                "OSV", "", List.of(), "", true, false, ranges);
    }

    private static void client() throws Exception {
        Map<String, String> files = Map.of(
                "/org/springframework/boot/spring-boot-dependencies/maven-metadata.xml",
                "<metadata><versioning><versions><version>2.5.0</version><version>2.5.15</version><version>2.7.17</version>"
                        + "<version>2.7.18</version><version>3.0.0-M1</version><version>3.0.13</version></versions></versioning></metadata>",
                "/org/springframework/boot/spring-boot-dependencies/2.5.15/spring-boot-dependencies-2.5.15.pom", bootPom("2.5.15", "9.0.75", "5.3.27"),
                "/org/springframework/boot/spring-boot-dependencies/2.7.18/spring-boot-dependencies-2.7.18.pom", bootPom("2.7.18", "9.0.83", "5.3.31"),
                "/org/springframework/boot/spring-boot-dependencies/3.0.13/spring-boot-dependencies-3.0.13.pom", bootPom("3.0.13", "10.1.16", "6.0.14"),
                "/org/springframework/spring-framework-bom/5.3.31/spring-framework-bom-5.3.31.pom",
                "<project><groupId>org.springframework</groupId><dependencyManagement><dependencies><dependency><groupId>org.springframework</groupId>"
                        + "<artifactId>spring-web</artifactId><version>5.3.31</version></dependency></dependencies></dependencyManagement></project>",
                "/org/springframework/spring-framework-bom/5.3.27/spring-framework-bom-5.3.27.pom",
                "<project><dependencyManagement><dependencies><dependency><groupId>org.springframework</groupId>"
                        + "<artifactId>spring-web</artifactId><version>5.3.27</version></dependency></dependencies></dependencyManagement></project>",
                "/org/springframework/spring-framework-bom/6.0.14/spring-framework-bom-6.0.14.pom",
                "<project><dependencyManagement><dependencies><dependency><groupId>org.springframework</groupId>"
                        + "<artifactId>spring-web</artifactId><version>6.0.14</version></dependency></dependencies></dependencyManagement></project>",
                "/org/jetbrains/kotlin/kotlin-bom/1.6.21/kotlin-bom-1.6.21.pom",
                "<project><groupId>org.jetbrains.kotlin</groupId><artifactId>kotlin-bom</artifactId><version>1.6.21</version>"
                        + "<properties><kotlin.version>${project.version}</kotlin.version></properties><dependencyManagement><dependencies>"
                        + "<dependency><groupId>${project.groupId}</groupId><artifactId>kotlin-stdlib</artifactId><version>${kotlin.version}</version></dependency>"
                        + "</dependencies></dependencyManagement></project>");
        AtomicInteger pomRequests = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", e -> {
            String body = files.get(e.getRequestURI().getPath());
            if (e.getRequestURI().getPath().endsWith(".pom")) pomRequests.incrementAndGet();
            if (body == null) { e.sendResponseHeaders(404, -1); e.close(); return; }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            e.sendResponseHeaders(200, bytes.length);
            e.getResponseBody().write(bytes);
            e.close();
        });
        server.start();
        Path cache = Files.createTempDirectory("legacyguard-pom-cache");
        try {
            URI base = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/");
            ok(SpringBootBomClient.candidateLines("2.5.0", List.of("2.5.0", "2.5.15", "2.7.17", "2.7.18", "3.0.0-M1", "3.0.13", "2.4.13"))
                    .equals(List.of("2.5.15", "2.7.18", "3.0.13")), "latest of each later line, no milestone, no older line");
            List<String> wanted = List.of("org.apache.tomcat.embed:tomcat-embed-core", "org.springframework:spring-web",
                    "org.jetbrains.kotlin:kotlin-stdlib", "com.google.guava:guava", "org.example:unresolved", "evil:x");
            var evidence = new SpringBootBomClient(new MavenCentralClient(base, Clock.systemUTC(), cache)).check("2.5.0", wanted);
            ok(evidence.available() && evidence.options().size() == 3, "three Boot lines read: " + evidence.options());
            BootOption b2718 = evidence.options().get(1);
            ok(b2718.version().equals("2.7.18"), "options sorted by version");
            ok("9.0.83".equals(b2718.managed().get("org.apache.tomcat.embed:tomcat-embed-core")), "direct entry via property");
            ok("5.3.31".equals(b2718.managed().get("org.springframework:spring-web")), "imported Spring Framework BOM");
            ok("1.6.21".equals(b2718.managed().get("org.jetbrains.kotlin:kotlin-stdlib")), "kotlin-bom with ${project.groupId}");
            ok(!b2718.managed().containsKey("com.google.guava:guava"), "unmanaged artifact stays outside the BOM");
            ok(!b2718.managed().containsKey("org.example:unresolved"), "unresolved property is dropped, never guessed");
            ok(!b2718.managed().containsKey("evil:x"), "commented-out entries are ignored");
            ok(BootEvidence.fromMap(evidence.toMap()).equals(evidence), "Boot evidence survives persistence");
            ok(!BootEvidence.fromMap(Map.of("available", true, "fetchedAt", "2026-12-19T00:00:00Z", "currentVersion", "2.5.0",
                    "options", List.of(Map.of("version", "2.7.18", "managed", Map.of("../x:y", "1"))))).available(),
                    "invalid stored coordinate fails closed");

            int before = pomRequests.get();
            var again = new SpringBootBomClient(new MavenCentralClient(base, Clock.systemUTC(), cache)).check("2.5.0", wanted);
            ok(again.equals(new BootEvidence(true, again.fetchedAt(), "2.5.0", evidence.options())) && pomRequests.get() == before,
                    "published POMs are read from the disk cache: " + (pomRequests.get() - before) + " new requests");
            ok(!SpringBootBomClient.disabled().check("2.5.0", wanted).available(), "disabled client never reads");
        } finally {
            server.stop(0);
            try (var walk = Files.walk(cache)) {
                walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> { try { Files.delete(p); } catch (Exception ignored) {} });
            }
        }
    }

    private static void plan() {
        var tomcatOld = adv("GHSA-t1", "org.apache.tomcat.embed:tomcat-embed-core", "9.0.46", List.of(new AffectedRange("0", "9.0.80", "")));
        var tomcatNew = adv("GHSA-t2", "org.apache.tomcat.embed:tomcat-embed-core", "9.0.46", List.of(new AffectedRange("0", "9.0.90", "")));
        var web = adv("GHSA-w1", "org.springframework:spring-web", "5.3.7", List.of(new AffectedRange("0", "5.3.30", "")));
        var guava = adv("GHSA-g1", "com.google.guava:guava", "29.0-jre", List.of(new AffectedRange("0", "32.0.0-android", "")));
        var pinned = adv("GHSA-p1", "org.example:pinned", "3.0", List.of(new AffectedRange("0", "2.0", ""), new AffectedRange("2.5", "3.1", "")));
        var evidence = new BootEvidence(true, "2026-12-19T00:00:00Z", "2.5.0", List.of(
                new BootOption("2.5.15", Map.of("org.apache.tomcat.embed:tomcat-embed-core", "9.0.75", "org.springframework:spring-web", "5.3.27",
                        "org.example:pinned", "2.0")),
                new BootOption("2.7.18", Map.of("org.apache.tomcat.embed:tomcat-embed-core", "9.0.83", "org.springframework:spring-web", "5.3.31",
                        "org.example:pinned", "3.2")),
                new BootOption("3.0.13", Map.of("org.apache.tomcat.embed:tomcat-embed-core", "10.1.16", "org.springframework:spring-web", "6.0.14",
                        "org.example:pinned", "3.2"))));
        Scan scan = new Scan("44444444-4444-4444-8444-444444444444", "boot", "2026-12-19T00:00:00Z", "CHECKED", 30,
                "2.5.0", "", List.of(), List.of(tomcatOld, tomcatNew, web, guava, pinned), List.of(), List.of(),
                DependencyGraph.Data.empty(), ScanModel.OsvCoverage.unavailable(), ScanModel.OsvDiagnostics.unavailable(),
                ScanModel.KevEvidence.unavailable(), ScanModel.EpssEvidence.unavailable(), ScanModel.ReleaseEvidence.unavailable(), evidence);
        var plan = SpringBootPlan.forScan(scan);
        ok(Boolean.TRUE.equals(plan.get("available")) && (Integer) plan.get("totalAdvisories") == 5, "five advisories in scope");
        @SuppressWarnings("unchecked") var options = (List<Map<String,Object>>) plan.get("options");
        var o2515 = options.get(0); var o2718 = options.get(1); var o3 = options.get(2);
        ok((Integer) o2515.get("clearedAdvisories") == 0, "2.5.15: managed 2.0 is older than the installed 3.0, installed kept: " + o2515);
        ok((Integer) o2718.get("clearedAdvisories") == 3,
                "2.7.18 clears tomcat 9.0.80, spring-web and pinned (3.2): " + o2718);
        ok((Integer) o2718.get("remainingOnBomManaged") == 1, "tomcat 9.0.90 advisory remains on 2.7.18");
        ok((Integer) o3.get("remainingOnBomManaged") == 0 && (Integer) o3.get("remainingAdvisories") == 1, "3.0.13 clears all managed; guava remains");
        ok(List.of("com.google.guava:guava@29.0-jre").equals(o3.get("outsideBom")), "guava is listed outside the BOM");
        ok("2.7.18".equals(plan.get("bestSameMajor")) && "3.0.13".equals(plan.get("fullFixOnBomManaged")), "recommendations");
        String line = (String) plan.get("summaryLine");
        ok(line.contains("passer à 2.7.18 corrige 3 avis sur 5") && line.contains("3.0.13 corrige 4 avis")
                && line.contains("migration majeure") && line.contains("1 dépendance(s) hors BOM"), "summary line: " + line);
        ok(((String) o3.get("migrationNote")).contains("Java 17"), "Boot 2 to 3 mentions Java 17 and jakarta");
        ok(HtmlReport.render(scan).contains("Monter Spring Boot plutôt que chaque dépendance"), "HTML report section");
        ok(!Boolean.TRUE.equals(SpringBootPlan.forScan(new Scan(scan.id(), "boot", scan.createdAt(), "CHECKED", 30, "2.5.0", "",
                List.of(), scan.vulnerabilities(), List.of(), List.of())).get("available")), "no Boot evidence, no plan");
    }

    public static void main(String[] args) throws Exception {
        client();
        plan();
        System.out.println("PASS: Spring Boot lines, BOM properties and imports, POM disk cache, upgrade options, report");
    }
}
