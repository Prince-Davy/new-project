package com.legacyguard;

import com.legacyguard.ScanModel.AffectedRange;
import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.ReleaseEvidence;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Remediation targets: Maven ordering, OSV ranges, branches, families, Maven Central. No public network. */
public final class RemediationTargetTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static AffectedRange r(String introduced, String fixed) { return new AffectedRange(introduced, fixed, ""); }
    private static AffectedRange last(String introduced, String lastAffected) { return new AffectedRange(introduced, "", lastAffected); }

    private static Vulnerability adv(String id, String component, String version, List<AffectedRange> ranges) {
        List<String> fixed = ranges.stream().map(AffectedRange::fixed).filter(f -> !f.isBlank()).toList();
        return new Vulnerability(id, component, version, "https://osv.dev/vulnerability/" + id, "summary",
                List.of(), "HIGH", "OSV", "", fixed, "", true, false, ranges);
    }

    private static Scan scan(List<Vulnerability> vulns, List<Component> components, ReleaseEvidence releases) {
        return new Scan("33333333-3333-4333-8333-333333333333", "targets", "2026-12-19T00:00:00Z", "CHECKED", 30,
                "", "", components, vulns, List.of(), List.of(), DependencyGraph.Data.empty(),
                ScanModel.OsvCoverage.unavailable(), ScanModel.OsvDiagnostics.unavailable(),
                ScanModel.KevEvidence.unavailable(), ScanModel.EpssEvidence.unavailable(), releases);
    }

    @SuppressWarnings("unchecked")
    private static Map<String,Object> plan(Scan scan, String component) {
        for (Object o : (List<Object>) RemediationPlanner.forScan(scan).get("plans")) {
            Map<String,Object> p = Json.object(o);
            if (component.equals(p.get("component"))) return p;
        }
        throw new AssertionError("no plan for " + component);
    }

    private static void mavenOrdering() {
        ok(MavenVersion.compare("5.2.20.RELEASE", "5.2.20") == 0, "RELEASE qualifier is a plain release");
        ok(MavenVersion.compare("1.0", "1") == 0 && MavenVersion.compare("1.0.0", "1") == 0, "trailing zeros ignored");
        ok(MavenVersion.compare("1.0-rc1", "1.0") < 0 && MavenVersion.compare("1.0.1", "1.0-rc1") > 0, "rc before release");
        ok(MavenVersion.compare("1.0-alpha1", "1.0-beta1") < 0 && MavenVersion.compare("1.0-beta1", "1.0-M1") < 0
                && MavenVersion.compare("1.0-M1", "1.0-RC1") < 0 && MavenVersion.compare("1.0", "1.0-sp1") < 0,
                "alpha < beta < milestone < rc < release < sp");
        ok(MavenVersion.compare("10.0", "9.0") > 0 && MavenVersion.compare("5.3.10", "5.3.9") > 0, "numeric, not lexical");
        ok(MavenVersion.compare("2.12.7.1", "2.12.7") > 0, "fourth segment counts");
        ok(MavenVersion.compare("3.1.5.RELEASE", "3.0.12.RELEASE") > 0, "RELEASE versions compare numerically");
        ok(MavenVersion.compare("32.0.0-jre", "32.0.0-android") > 0 && MavenVersion.compare("29.0-jre", "29.0") > 0,
                "flavours sort after the plain release");
        ok(MavenVersion.flavor("29.0-jre").equals("jre") && MavenVersion.flavor("5.3.7").isEmpty()
                && MavenVersion.flavor("3.0.0-rc1").isEmpty(), "flavour detection");
        ok(MavenVersion.withFlavor("33.7.2-android", "jre").equals("33.7.2-jre"), "flavour swap");
        ok(MavenVersion.changeKind("5.3.7", "5.3.39").equals("PATCH") && MavenVersion.changeKind("5.3.7", "5.4.0").equals("MINOR")
                && MavenVersion.changeKind("5.3.7", "6.0.0").equals("MAJOR"), "change kinds");
        ok(MavenVersion.isPreRelease("6.0.0-M1") && !MavenVersion.isPreRelease("29.0-jre"), "pre-release detection");
        ok(!MavenVersion.isUsable("1.0-SNAPSHOT") && !MavenVersion.isUsable("latest"), "snapshots and words are not targets");
    }

    private static void ranges() {
        ok(r("0", "5.3.18").contains("5.3.7") && !r("0", "5.3.18").contains("5.3.18"), "fixed is excluded");
        ok(last("5.3.0", "5.3.39").contains("5.3.39") && !last("5.3.0", "5.3.39").contains("5.3.40"), "last_affected is included");
        ok(!r("6.0.0", "6.0.7").contains("5.3.39") && r("6.0.0", "6.0.7").contains("6.0.3"), "introduced bound");
        ok(new AffectedRange("2.0", "", "").contains("99.0"), "open range affects everything after introduced");

        Map<String,Object> detail = Map.of("id", "GHSA-x", "affected", List.of(
                Map.of("package", Map.of("ecosystem", "Maven", "name", "g:a"), "ranges", List.of(Map.of("type", "ECOSYSTEM",
                        "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "5.2.20.RELEASE"))))),
                Map.of("package", Map.of("ecosystem", "Maven", "name", "g:a"), "ranges", List.of(Map.of("type", "ECOSYSTEM",
                        "events", List.of(Map.of("introduced", "5.3.0"), Map.of("last_affected", "5.3.39"))))),
                Map.of("package", Map.of("ecosystem", "Maven", "name", "g:other"), "ranges", List.of(Map.of("type", "ECOSYSTEM",
                        "events", List.of(Map.of("introduced", "0"), Map.of("fixed", "9.9")))))));
        var enriched = OsvEnrichment.enrich(new Vulnerability("GHSA-x", "g:a", "5.3.7", "u"), detail);
        ok(enriched.affectedRanges().size() == 2, "both branch entries of the same package are kept: " + enriched.affectedRanges());
        ok(enriched.affectedRanges().get(1).lastAffected().equals("5.3.39"), "last_affected is preserved");
        var restored = Vulnerability.fromMap(enriched.toMap());
        ok(restored.affectedRanges().equals(enriched.affectedRanges()), "ranges survive persistence");
    }

    private static void targets() {
        // Same-branch fix preferred over a newer major.
        var a = adv("GHSA-a", "g:lib", "5.3.7", List.of(r("0", "5.3.18"), r("6.0.0", "6.0.5")));
        var b = adv("GHSA-b", "g:lib", "5.3.7", List.of(r("5.3.0", "5.3.20")));
        var p = plan(scan(List.of(a, b), List.of(), ReleaseEvidence.unavailable()), "g:lib");
        ok("5.3.20".equals(p.get("minimumCommonCandidate")) && "PATCH".equals(p.get("recommendedChange")),
                "same branch target expected: " + p.get("minimumCommonCandidate"));

        // Regression: the old fixed-events threshold proposed 6.0.3, still vulnerable to GHSA-c ([6.0.0, 6.0.7)).
        var c = adv("GHSA-c", "g:web", "5.3.7", List.of(r("0", "5.3.18"), r("6.0.0", "6.0.7")));
        var d = adv("GHSA-d", "g:web", "5.3.7", List.of(r("0", "6.0.3")));
        var web = plan(scan(List.of(c, d), List.of(), ReleaseEvidence.unavailable()), "g:web");
        ok("6.0.7".equals(web.get("minimumCommonCandidate")), "target must be outside every affected range: " + web.get("minimumCommonCandidate"));
        ok(Boolean.TRUE.equals(web.get("majorUpgradeRequired")) && Json.string(web.get("targetNote")).contains("MAJEURE"),
                "major upgrade is stated explicitly");
        var best = Json.object(web.get("bestOnCurrentMajor"));
        ok("5.3.18".equals(best.get("version")) && List.of("GHSA-d").equals(best.get("remainingAdvisories")),
                "stay-on-major option lists what stays open: " + best);

        // Maven Central: a version cited by OSV but never published (commercial) is not proposed.
        var e = adv("GHSA-e", "g:core", "5.3.7", List.of(r("0", "5.3.42")));
        var releases = new ReleaseEvidence(true, "2026-12-19T00:00:00Z",
                Map.of("g:core", List.of("5.3.7", "5.3.38", "5.3.39", "6.0.0", "6.1.0")));
        var core = plan(scan(List.of(e), List.of(), releases), "g:core");
        ok("6.0.0".equals(core.get("minimumCommonCandidate")) && "MAVEN_CENTRAL".equals(core.get("releaseCheck")),
                "unpublished 5.3.42 must not be proposed: " + core.get("minimumCommonCandidate"));

        // Nothing published clears an open last_affected range: say so instead of guessing.
        var f = adv("GHSA-f", "g:eol", "1.0", List.of(last("0", "9.9")));
        var eol = plan(scan(List.of(f), List.of(), new ReleaseEvidence(true, "2026-12-19T00:00:00Z",
                Map.of("g:eol", List.of("1.0", "1.1", "2.0")))), "g:eol");
        ok("NO_FIX_DOCUMENTED".equals(eol.get("minimumCommonCandidateStatus")) && "".equals(eol.get("minimumCommonCandidate")),
                "no published version clears the range");

        // Build flavour is kept: guava -jre stays -jre although OSV cites -android.
        var g = adv("GHSA-g", "com.google.guava:guava", "29.0-jre", List.of(r("0", "32.0.0-android")));
        var guava = plan(scan(List.of(g), List.of(), ReleaseEvidence.unavailable()), "com.google.guava:guava");
        ok("32.0.0-jre".equals(guava.get("minimumCommonCandidate")), "flavour kept: " + guava.get("minimumCommonCandidate"));

        // Scans saved before range support keep the previous, explicitly unverified threshold.
        var old = new Vulnerability("GHSA-old", "g:old", "1.0", "u", "s", List.of(), "HIGH", "OSV", "",
                List.of("1.4"), "", true, false);
        var legacy = plan(scan(List.of(old), List.of(), ReleaseEvidence.unavailable()), "g:old");
        ok("FIX_EVENTS_ONLY_NOT_VERIFIED".equals(legacy.get("minimumCommonCandidateStatus")), "legacy status kept");
    }

    private static void families() {
        var classic = adv("GHSA-l1", "ch.qos.logback:logback-classic", "1.2.3", List.of(r("0", "1.2.13")));
        var core = adv("GHSA-l2", "ch.qos.logback:logback-core", "1.2.3", List.of(r("0", "1.5.34")));
        var components = List.of(new Component("logback-classic", "ch.qos.logback", "1.2.3", "", "library"),
                new Component("logback-core", "ch.qos.logback", "1.2.3", "", "library"),
                new Component("logback-access", "ch.qos.logback", "1.2.3", "", "library"));
        var s = scan(List.of(classic, core), components, ReleaseEvidence.unavailable());
        var pClassic = plan(s, "ch.qos.logback:logback-classic");
        var family = Json.object(pClassic.get("family"));
        ok("1.2.13".equals(pClassic.get("minimumCommonCandidate")), "own target unchanged");
        ok("1.5.34".equals(family.get("familyTarget")), "classic moves with core to 1.5.34: " + family);
        ok(List.of("logback-access").equals(family.get("otherModulesSameVersion")), "other modules of the family are listed");
        ok(Json.string(family.get("note")).contains("Monter ensemble"), "family note");

        // Jackson-like: a four-segment fix on one module, three-segment alignment for the family.
        var databind = adv("GHSA-j1", "c.f.j:databind", "2.12.3", List.of(r("0", "2.12.7.1")));
        var jcore = adv("GHSA-j2", "c.f.j:core", "2.12.3", List.of(r("0", "2.12.5")));
        var js = scan(List.of(databind, jcore), List.of(), ReleaseEvidence.unavailable());
        ok("2.12.7.1".equals(Json.object(plan(js, "c.f.j:databind").get("family")).get("familyTarget")), "databind keeps 2.12.7.1");
        ok("2.12.7".equals(Json.object(plan(js, "c.f.j:core").get("family")).get("familyTarget")), "core aligned on 2.12.7");
        // Corpus regression (Spring Boot 2.5): spring-boot is clear at 3.0.0 but a newer advisory affects
        // [3.5.0, 3.5.14), so the family must converge on 3.5.14 for every module, not stop at 3.5.12.
        var bootCore = adv("GHSA-b1", "o.s.boot:spring-boot", "2.5.0", List.of(r("0", "3.0.0"), r("3.5.0", "3.5.14")));
        var bootStarter = adv("GHSA-b2", "o.s.boot:starter", "2.5.0", List.of(r("0", "3.5.12")));
        var bs = scan(List.of(bootCore, bootStarter), List.of(), ReleaseEvidence.unavailable());
        ok("3.5.14".equals(Json.object(plan(bs, "o.s.boot:spring-boot").get("family")).get("familyTarget"))
                && "3.5.14".equals(Json.object(plan(bs, "o.s.boot:starter").get("family")).get("familyTarget")),
                "family converges on one line: " + Json.object(plan(bs, "o.s.boot:starter").get("family")).get("familyTarget"));
        String csv = ReportExports.remediationsCsv(js);
        ok(csv.contains("Cible commune famille") && csv.contains("2.12.7"), "CSV exposes the family target");
    }

    private static void mavenCentral() throws Exception {
        ok(MavenCentralClient.valid("org.springframework:spring-web") && !MavenCentralClient.valid("../x:y")
                && !MavenCentralClient.valid("a:b:c") && !MavenCentralClient.valid("a/b:c"), "coordinate validation");
        ok(MavenCentralClient.parse("<!DOCTYPE x [<!ENTITY e \"5.0\">]><metadata><versioning><versions>"
                + "<version>5.3.38</version><version>5.3.39</version></versions></versioning></metadata>")
                .equals(List.of("5.3.38", "5.3.39")), "only <version> elements are read, entities are ignored");
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var libRequests = new java.util.concurrent.atomic.AtomicInteger();
        var libDown = new java.util.concurrent.atomic.AtomicBoolean();
        var flakyCalls = new java.util.concurrent.atomic.AtomicInteger();
        var brokenCalls = new java.util.concurrent.atomic.AtomicInteger();
        server.createContext("/", e -> {
            String path = e.getRequestURI().getPath();
            boolean flakyOk = path.equals("/org/example/flaky/maven-metadata.xml") && flakyCalls.incrementAndGet() > 1;
            if (path.equals("/org/example/lib/maven-metadata.xml")) libRequests.incrementAndGet();
            if (path.equals("/org/example/lib/maven-metadata.xml") && libDown.get()) {
                e.sendResponseHeaders(503, -1);
            } else if (path.equals("/org/example/broken/maven-metadata.xml")) {
                brokenCalls.incrementAndGet();
                e.sendResponseHeaders(503, -1);
            } else if (path.equals("/org/example/flaky/maven-metadata.xml") && !flakyOk) {
                e.sendResponseHeaders(429, -1);
            } else if (path.equals("/org/example/lib/maven-metadata.xml") || flakyOk) {
                byte[] body = "<metadata><versioning><versions><version>1.0</version><version>1.1</version></versions></versioning></metadata>"
                        .getBytes(StandardCharsets.UTF_8);
                e.sendResponseHeaders(200, body.length);
                e.getResponseBody().write(body);
            } else e.sendResponseHeaders(404, -1);
            e.close();
        });
        server.start();
        try {
            var client = new MavenCentralClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/"),
                    Clock.systemUTC());
            var evidence = client.check(List.of("org.example:lib", "org.example:missing", "bad"));
            ok(evidence.available() && evidence.versions().equals(Map.of("org.example:lib", List.of("1.0", "1.1"))),
                    "readable artifacts only; missing ones stay unchecked: " + evidence.versions());
            ok(ReleaseEvidence.fromMap(evidence.toMap()).equals(evidence), "release evidence survives persistence");
            var tampered = new LinkedHashMap<String,Object>(evidence.toMap());
            tampered.put("versions", Map.of("../etc:passwd", List.of("1")));
            ok(!ReleaseEvidence.fromMap(tampered).available(), "invalid stored coordinates fail closed");
            ok(!MavenCentralClient.disabled().check(List.of("org.example:lib")).available(), "disabled client never reads");
            ok(evidence.unreadable().isEmpty() && evidence.complete(), "a 404 means absent from Maven Central, not unreadable");

            var mixed = client.check(List.of("org.example:flaky", "org.example:broken"));
            ok(mixed.versions().equals(Map.of("org.example:flaky", List.of("1.0", "1.1"))),
                    "a transient 429 is retried and the artifact is read: " + mixed.versions());
            ok(mixed.unreadable().equals(List.of("org.example:broken")) && !mixed.complete(),
                    "an artifact still failing after the retries is reported, never silently dropped: " + mixed.unreadable());
            ok(brokenCalls.get() == MavenCentralClient.ATTEMPTS, "exactly " + MavenCentralClient.ATTEMPTS + " attempts: " + brokenCalls.get());
            ok(ReleaseEvidence.fromMap(mixed.toMap()).equals(mixed), "unreadable artifacts survive persistence");
            client.check(List.of("org.example:broken"));
            ok(brokenCalls.get() == 2 * MavenCentralClient.ATTEMPTS, "a failure is never cached: the next scan asks again");
            ok(client.versionsOf("org.example:broken") == null, "versionsOf reports a failure as null");
            ok(brokenCalls.get() == 3 * MavenCentralClient.ATTEMPTS, "versionsOf does not cache the failure either");
            ok(client.retries() > 0, "retries are counted: " + client.retries());

            // Disk cache of the version lists: fresh for 24 h, older copy used only when Maven Central fails.
            java.nio.file.Path cache = java.nio.file.Files.createTempDirectory("lg-meta-");
            var now = new java.util.concurrent.atomic.AtomicReference<java.time.Instant>(java.time.Instant.parse("2026-12-19T00:00:00Z"));
            Clock clock = new Clock() {
                public java.time.ZoneId getZone() { return java.time.ZoneOffset.UTC; }
                public Clock withZone(java.time.ZoneId z) { return this; }
                public java.time.Instant instant() { return now.get(); }
            };
            URI baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/");
            var cached = new MavenCentralClient(baseUri, clock, cache);
            int libCalls = libRequests.get();
            ok(cached.versionsOf("org.example:lib").equals(List.of("1.0", "1.1")) && libRequests.get() == libCalls + 1, "first read goes to Maven Central");
            var fresh = new MavenCentralClient(baseUri, clock, cache);
            ok(fresh.versionsOf("org.example:lib").equals(List.of("1.0", "1.1")) && libRequests.get() == libCalls + 1,
                    "a list younger than 24 h is read from disk, without any request");
            java.nio.file.Path file;
            try (var walk = java.nio.file.Files.walk(cache)) { file = walk.filter(p -> p.toString().endsWith(".xml")).findFirst().orElseThrow(); }
            java.nio.file.Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.from(now.get().minus(java.time.Duration.ofDays(3))));
            libDown.set(true);
            var degraded = new MavenCentralClient(baseUri, clock, cache);
            ok(degraded.versionsOf("org.example:lib").equals(List.of("1.0", "1.1")) && degraded.staleReads() == 1,
                    "Maven Central down: the 3-day-old copy stands in, and it is counted");
            java.nio.file.Files.setLastModifiedTime(file, java.nio.file.attribute.FileTime.from(now.get().minus(java.time.Duration.ofDays(31))));
            ok(new MavenCentralClient(baseUri, clock, cache).versionsOf("org.example:lib") == null, "a copy older than 30 days is never used");
            libDown.set(false);
            var refreshed = new MavenCentralClient(baseUri, clock, cache);
            ok(refreshed.versionsOf("org.example:lib") != null && refreshed.staleReads() == 0
                    && java.nio.file.Files.getLastModifiedTime(file).toInstant().isAfter(now.get().minus(java.time.Duration.ofDays(1))),
                    "an expired copy is refreshed from Maven Central when it answers");
        } finally {
            server.stop(0);
        }
    }

    public static void main(String[] args) throws Exception {
        mavenOrdering();
        ranges();
        targets();
        families();
        mavenCentral();
        System.out.println("PASS: Maven ordering, OSV ranges, same-branch targets, no vulnerable or unpublished target, families, Maven Central (retries, unreadable artifacts)");
    }
}
