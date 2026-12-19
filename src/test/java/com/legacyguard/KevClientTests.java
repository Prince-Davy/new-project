package com.legacyguard;

import com.legacyguard.ScanModel.KevEvidence;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/** Uses only a local HTTP server; never calls the public CISA or OSV APIs in CI. */
public final class KevClientTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }
    private static String feed() {
        return Json.stringify(Map.of(
                "catalogVersion", "2026.12", "dateReleased", "2026-12-18T12:00:00.000Z",
                "count", 2, "vulnerabilities", List.of(
                        Map.of("cveID", "CVE-2021-44228", "dateAdded", "2021-12-10"),
                        Map.of("cveID", "CVE-2022-9999", "dateAdded", "2022-09-10"))));
    }
    private static void send(com.sun.net.httpserver.HttpExchange e, int code, Object obj)
            throws java.io.IOException {
        if (code != 200) { e.sendResponseHeaders(code, -1); e.close(); return; }
        byte[] content = (obj instanceof String s ? s : Json.stringify(obj)).getBytes(StandardCharsets.UTF_8);
        e.sendResponseHeaders(200, content.length);
        e.getResponseBody().write(content);
        e.close();
    }
    private static Vulnerability log4shell() {
        return new Vulnerability("GHSA-jfh8-c2jp-5v3q",
                "org.apache.logging.log4j:log4j-core", "2.14.1",
                "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q",
                "Log4Shell", List.of("CVE-2021-44228"), "CRITICAL",
                "CVSS v3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                List.of("2.17.1"), "", true, false);
    }

    private static Vulnerability advisory(String id, String component, String version, String cve, String vector) {
        return new Vulnerability(id, component, version, "https://osv.dev/vulnerability/" + id, "summary",
                List.of(cve), "CRITICAL", "CVSS_V3", vector, List.of(), "", true, false);
    }

    /** Every KEV component must reach the executive summary, highest CVSS first (real-feed regression). */
    private static void summaryListsEveryKevComponent(Scan template) {
        String log4shell = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H";   // 10.0
        String incomplete = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H";  // 9.0
        String spring4shell = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"; // 9.8
        List<Vulnerability> list = List.of(
                advisory("GHSA-not-kev", "g:other", "1.0", "CVE-2020-0001", log4shell),
                advisory("GHSA-7rjr-3q55-vv33", "org.apache.logging.log4j:log4j-core", "2.14.1", "CVE-2021-45046", incomplete),
                advisory("GHSA-36p3-wjmg-h94x", "org.springframework:spring-beans", "5.3.17", "CVE-2022-22965", spring4shell),
                advisory("GHSA-jfh8-c2jp-5v3q", "org.apache.logging.log4j:log4j-core", "2.14.1", "CVE-2021-44228", log4shell));
        KevEvidence evidence = new KevEvidence(true, "2026-12-18T20:00:00Z", "2026-12-18T12:00:00Z", Map.of(
                "CVE-2021-44228", "2021-12-10", "CVE-2021-45046", "2023-05-01", "CVE-2022-22965", "2022-04-04"));
        List<String> lines = KevPriority.summaryLines(list, evidence);
        ok(lines.size() == 2, "two KEV components must give two summary lines: " + lines);
        ok(lines.get(0).contains("log4j-core @ 2.14.1 (CVE-2021-44228, CVE-2021-45046)"),
                "Log4Shell must be named first inside its component line: " + lines.get(0));
        ok(lines.get(1).contains("spring-beans @ 5.3.17 (CVE-2022-22965)"),
                "Spring4Shell on a second component must not be dropped: " + lines.get(1));
        ok(KevPriority.kevFirst(list, evidence).get(3).id().equals("GHSA-not-kev"),
                "non-KEV advisories sort after KEV advisories in tables and exports");

        var data = new java.util.LinkedHashMap<String,Object>(template.toMap(true));
        data.put("vulnerabilities", list.stream().map(Vulnerability::toMap).toList());
        data.put("kevEvidence", evidence.toMap());
        Scan scan = Scan.fromMap(data);
        String html = HtmlReport.render(scan);
        ok(html.contains("spring-beans @ 5.3.17 (CVE-2022-22965)"), "HTML summary names Spring4Shell");
        ok(html.indexOf("GHSA-36p3-wjmg-h94x") < html.indexOf("GHSA-not-kev"), "HTML table lists KEV first");
        String csv = ReportExports.vulnerabilitiesCsv(scan);
        ok(csv.indexOf("GHSA-not-kev") > csv.indexOf("GHSA-36p3-wjmg-h94x"), "CSV lists KEV first");

        List<Vulnerability> many = new ArrayList<>();
        java.util.Map<String,String> matched = new java.util.LinkedHashMap<>();
        for (int i = 1; i <= 5; i++) {
            String cve = "CVE-2023-000" + i;
            many.add(advisory("GHSA-k" + i, "g:lib" + i, "1." + i, cve, spring4shell));
            matched.put(cve, "2023-01-01");
        }
        var overflow = KevPriority.summaryLines(many, new KevEvidence(true, "x", "y", matched));
        ok(overflow.size() == 3 && overflow.get(2).contains("3 autres composants"),
                "more than three KEV components end with an overflow line: " + overflow);
        var family = KevPriority.summaryLines(List.of(
                advisory("GHSA-36p3-wjmg-h94x", "org.springframework:spring-beans", "5.3.7", "CVE-2022-22965", spring4shell),
                advisory("GHSA-36p3-wjmg-h94y", "org.springframework:spring-webmvc", "5.3.7", "CVE-2022-22965", spring4shell)),
                new KevEvidence(true, "x", "y", Map.of("CVE-2022-22965", "2022-04-04")));
        ok(family.size() == 1 && family.get(0).contains("org.springframework (spring-beans, spring-webmvc) @ 5.3.7"),
                "one line per family, not per module: " + family);
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("legacyguard-kev-test");
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger downloads = new AtomicInteger();
        AtomicBoolean fail = new AtomicBoolean(false);
        server.createContext("/kev", e -> {
            downloads.incrementAndGet();
            send(e, fail.get() ? 503 : 200, feed());
        });
        server.createContext("/v1/querybatch", e -> {
            var input = Json.object(Json.parse(new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            List<Object> rows = new ArrayList<>();
            for (Object query : Json.array(input.get("queries"))) {
                String name = Json.string(Json.object(Json.object(query).get("package")).get("name"));
                rows.add(name.equals("org.apache.logging.log4j:log4j-core")
                        ? Map.of("vulns", List.of(Map.of("id", "GHSA-jfh8-c2jp-5v3q")))
                        : Map.of());
            }
            send(e, 200, Map.of("results", rows));
        });
        server.createContext("/v1/vulns/GHSA-jfh8-c2jp-5v3q", e -> send(e, 200,
                Map.of("id", "GHSA-jfh8-c2jp-5v3q", "aliases", List.of("CVE-2021-44228"),
                        "severity", List.of(Map.of("type", "CVSS_V3",
                                "score", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")),
                        "affected", List.of(Map.of("package", Map.of(
                                "ecosystem", "Maven", "name", "org.apache.logging.log4j:log4j-core"))))));
        server.start();
        try {
            Instant now = Instant.parse("2026-12-18T20:00:00Z");
            URI kevUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/kev");
            Path file = dir.resolve("catalog.json");
            var list = List.of(log4shell());
            var client = new KevClient(kevUri, file, Clock.fixed(now, ZoneOffset.UTC));
            KevEvidence first = client.check(list);
            ok(first.available() && "2021-12-10".equals(first.matchedCves().get("CVE-2021-44228")),
                    "CISA listing must join GHSA alias to the exact CVE");
            ok(first.matchedCves().size() == 1, "keep only CVEs from these OSV findings");
            ok(downloads.get() == 1 && Files.isRegularFile(file), "download once and save local disk cache");
            client.check(list);
            ok(downloads.get() == 1, "in-memory 24-hour cache");
            new KevClient(kevUri, file, Clock.fixed(now.plus(Duration.ofHours(23)), ZoneOffset.UTC)).check(list);
            ok(downloads.get() == 1, "cache should remain valid after restart before 24h");
            fail.set(true);
            var expired = new KevClient(kevUri, file,
                    Clock.fixed(now.plus(Duration.ofHours(25)), ZoneOffset.UTC)).check(list);
            ok(downloads.get() == 2 && !expired.available() && expired.matchedCves().isEmpty(),
                    "expired cache and HTTP failure must never claim current KEV evidence");
            fail.set(false);
            var refreshed = new KevClient(kevUri, file,
                    Clock.fixed(now.plus(Duration.ofHours(25)), ZoneOffset.UTC)).check(list);
            ok(refreshed.available() && downloads.get() == 3, "new feed refreshes after TTL");

            var onlyGhsa = new Vulnerability("GHSA-no-cve", "g:pkg", "1.0", "https://osv.dev/a");
            int before = downloads.get();
            ok(!client.check(List.of(onlyGhsa)).available() && downloads.get() == before,
                    "no CVE alias cannot be treated as a negative KEV lookup");
            ok(!KevEvidence.fromMap(Map.of()).available(), "older scans lack KEV data");
            ok(!KevEvidence.fromMap(Map.of("available", true,
                    "fetchedAt", first.fetchedAt(), "catalogDate", first.catalogDate(),
                    "matchedCves", Map.of("not-a-cve", "2021-12-10"))).available(),
                    "invalid persisted KEV matches must fail closed");

            String sbom = Files.readString(Path.of("samples/demo-sbom.json"), StandardCharsets.UTF_8);
            URI osv = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/v1/querybatch");
            var engine = new ScanEngine(new SbomParser(), new OsvClient(osv),
                    new KevClient(kevUri, dir.resolve("engine-cache.json"), Clock.fixed(now, ZoneOffset.UTC)));
            Scan scan = engine.scan(sbom, true);
            ok(scan.kevEvidence().available(), "online report receives checked CISA snapshot");
            ok(scan.kevEvidence().matchedCves().containsKey("CVE-2021-44228"),
                    "Log4Shell must appear in KEV matches after OSV enrichment");
            ok(scan.status().equals("CHECKED"), "CISA KEV must not change OSV completeness semantics");
            summaryListsEveryKevComponent(scan);
            ok(HtmlReport.render(scan).contains("CISA KEV · Exploitation observée"),
                    "printable client report must show recognized KEV finding");
            ok(ReportExports.vulnerabilitiesCsv(scan).contains("EXPLOITATION_OBSERVEE_CISA"),
                    "CSV export must include the observed CISA signal");
            var persisted = Scan.fromMap(scan.toMap(true));
            ok(persisted.kevEvidence().equals(scan.kevEvidence()), "KEV evidence survives scan persistence");
            var old = new java.util.LinkedHashMap<String,Object>(scan.toMap(true));
            old.remove("kevEvidence");
            ok(!Scan.fromMap(old).kevEvidence().available(), "historical scans stay KEV unverified");
            ok(!scan.warnings().contains(ScanEngine.BOOT_PLAN_UNAVAILABLE), "no Maven Central client: no misleading Boot warning");
            // Maven Central reachable but without the Spring Boot BOMs (404 here): the missing plan is announced.
            var withCentral = new ScanEngine(new SbomParser(), new OsvClient(osv),
                    new KevClient(kevUri, dir.resolve("engine-cache2.json"), Clock.fixed(now, ZoneOffset.UTC)), EpssClient.disabled(),
                    new MavenCentralClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/maven2/"), Clock.systemUTC()));
            Scan noBoms = withCentral.scan(sbom, true);
            ok(!noBoms.bootEvidence().available() && noBoms.warnings().contains(ScanEngine.BOOT_PLAN_UNAVAILABLE),
                    "an unavailable Spring Boot plan is announced, never silently missing: " + noBoms.warnings());
            before = downloads.get();
            Scan offline = engine.scan(sbom, false);
            ok(!offline.kevEvidence().available() && downloads.get() == before,
                    "offline scans cannot fetch CISA or infer that KEV is empty");
            System.out.println("PASS: KEV alias, 24h cache, expiry, failure, offline, persisted evidence, Log4Shell report");
        } finally {
            server.stop(0);
            try (var files = Files.list(dir)) {
                for (Path path : files.toList()) Files.deleteIfExists(path);
            }
            Files.deleteIfExists(dir);
        }
    }
}
