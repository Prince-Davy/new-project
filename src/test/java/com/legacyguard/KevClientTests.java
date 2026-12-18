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
            ok(HtmlReport.render(scan).contains("CISA KEV · Exploitation observée"),
                    "printable client report must show recognized KEV finding");
            ok(ReportExports.vulnerabilitiesCsv(scan).contains("EXPLOITATION_OBSERVEE_CISA"),
                    "CSV export must include the observed CISA signal");
            var persisted = Scan.fromMap(scan.toMap(true));
            ok(persisted.kevEvidence().equals(scan.kevEvidence()), "KEV evidence survives scan persistence");
            var old = new java.util.LinkedHashMap<String,Object>(scan.toMap(true));
            old.remove("kevEvidence");
            ok(!Scan.fromMap(old).kevEvidence().available(), "historical scans stay KEV unverified");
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
