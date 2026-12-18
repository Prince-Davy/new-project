package com.legacyguard;

import com.legacyguard.ScanModel.EpssEvidence;
import com.legacyguard.ScanModel.EpssScore;
import com.legacyguard.ScanModel.KevEvidence;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/** Uses only a local HTTP server; never calls the public FIRST API in CI. */
public final class EpssClientTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static final Map<String, String[]> PUBLISHED = Map.of(
            "CVE-2021-44228", new String[] {"0.999990000", "1.000000000"},
            "CVE-2022-22965", new String[] {"0.996380000", "0.999490000"},
            "CVE-2020-36518", new String[] {"0.150000000", "0.950000000"},
            "CVE-2020-0001", new String[] {"0.001000000", "0.300000000"});

    private static Vulnerability advisory(String id, String component, String version, String cve) {
        return new Vulnerability(id, component, version, "https://osv.dev/vulnerability/" + id, "summary",
                List.of(cve), "HIGH", "CVSS_V3", "", List.of(), "", true, false);
    }

    private static void batching() {
        List<String> shortIds = new ArrayList<>();
        for (int i = 0; i < 150; i++) shortIds.add(String.format("CVE-2023-%07d", i));
        var batches = EpssClient.batches(shortIds);
        ok(batches.size() == 2 && batches.get(0).size() == 100 && batches.get(1).size() == 50,
                "short ids are split by the 100-row page size: " + batches.stream().map(List::size).toList());
        List<String> longIds = new ArrayList<>();
        for (int i = 0; i < 150; i++) longIds.add(String.format("CVE-2023-%019d", i));
        var longBatches = EpssClient.batches(longIds);
        int total = 0;
        for (var batch : longBatches) {
            ok(String.join(",", batch).length() <= EpssClient.MAX_CVE_PARAM_CHARS,
                    "every cve parameter must respect FIRST's 2000-character limit");
            total += batch.size();
        }
        ok(longBatches.size() > 2 && total == 150, "long ids are split by the character limit, none lost");
    }

    public static void main(String[] args) throws Exception {
        batching();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        List<String> params = new CopyOnWriteArrayList<>();
        AtomicBoolean fail = new AtomicBoolean(false);
        server.createContext("/epss", e -> {
            String query = e.getRequestURI().getRawQuery();
            String cveParam = "";
            for (String part : query.split("&"))
                if (part.startsWith("cve=")) cveParam = URLDecoder.decode(part.substring(4), StandardCharsets.UTF_8);
            params.add(cveParam);
            if (fail.get()) { e.sendResponseHeaders(503, -1); e.close(); return; }
            List<Object> data = new ArrayList<>();
            for (String cve : cveParam.split(",")) {
                String[] row = PUBLISHED.get(cve);
                if (row != null) data.add(Map.of("cve", cve, "epss", row[0], "percentile", row[1], "date", "2026-12-18"));
            }
            byte[] body = Json.stringify(Map.of("status", "OK", "status-code", 200, "total", data.size(),
                    "offset", 0, "limit", 100, "data", data)).getBytes(StandardCharsets.UTF_8);
            e.sendResponseHeaders(200, body.length);
            e.getResponseBody().write(body);
            e.close();
        });
        server.start();
        try {
            URI endpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/epss");
            Instant now = Instant.parse("2026-12-19T00:00:00Z");
            var client = new EpssClient(endpoint, Clock.fixed(now, ZoneOffset.UTC));
            List<Vulnerability> list = List.of(
                    advisory("GHSA-jfh8-c2jp-5v3q", "org.apache.logging.log4j:log4j-core", "2.14.1", "CVE-2021-44228"),
                    advisory("GHSA-57j2-w4cx-62h2", "com.fasterxml.jackson.core:jackson-databind", "2.9.8", "CVE-2020-36518"),
                    advisory("GHSA-low", "g:low", "1.0", "CVE-2020-0001"),
                    advisory("GHSA-unscored", "g:new", "1.0", "CVE-2026-9999999"),
                    advisory("GHSA-no-cve", "g:nocve", "1.0", "GHSA-xxxx"));
            EpssEvidence evidence = client.check(list);
            ok(evidence.available(), "a complete FIRST answer produces an EPSS snapshot");
            ok(evidence.scores().size() == 3 && evidence.scores().get("CVE-2021-44228").epss() > 0.99,
                    "decimal strings from FIRST are parsed: " + evidence.scores());
            ok(!evidence.scores().containsKey("CVE-2026-9999999"), "a CVE without published score stays absent, not zero");
            ok(evidence.scoreDate().equals("2026-12-18"), "score date comes from FIRST");
            ok(params.size() == 1 && !params.get(0).contains("GHSA"), "only CVE identifiers are sent to FIRST");

            client.check(list);
            ok(params.size() == 1, "scores are reused for 24 hours");
            var later = new EpssClient(endpoint, Clock.fixed(now.plus(Duration.ofHours(25)), ZoneOffset.UTC));
            fail.set(true);
            ok(!later.check(list).available(), "an HTTP failure never produces a partial or empty EPSS snapshot");
            fail.set(false);
            ok(!EpssClient.disabled().check(list).available(), "disabled client is never evaluated");
            ok(!client.check(List.of(advisory("GHSA-only", "g:a", "1", "GHSA-only"))).available(),
                    "no CVE means EPSS not evaluated, not low");

            var persisted = EpssEvidence.fromMap(evidence.toMap());
            ok(persisted.equals(evidence), "EPSS evidence survives scan persistence");
            ok(!EpssEvidence.fromMap(Map.of("available", true, "fetchedAt", "2026-12-19T00:00:00Z",
                    "scoreDate", "2026-12-18", "scores", Map.of("CVE-2021-44228", Map.of("epss", 1.7, "percentile", 0.5))))
                    .available(), "out-of-range persisted EPSS fails closed");
            ok(!EpssEvidence.fromMap(Map.of()).available(), "older scans lack EPSS data");

            // Report ordering: KEV first, then EPSS >= 10 %, then the rest.
            KevEvidence kev = new KevEvidence(true, "2026-12-19T00:00:00Z", "2026-12-18T12:00:00Z",
                    Map.of("CVE-2021-44228", "2021-12-10"));
            List<Vulnerability> ordered = KevPriority.exploitFirst(list, kev, evidence);
            ok(ordered.get(0).id().equals("GHSA-jfh8-c2jp-5v3q") && ordered.get(1).id().equals("GHSA-57j2-w4cx-62h2"),
                    "KEV then EPSS >= 10 %: " + ordered.stream().map(Vulnerability::id).toList());
            var line = KevPriority.epssSummaryLine(list, kev, evidence).orElseThrow();
            ok(line.contains("1 avis hors KEV") && line.contains("jackson-databind 2.9.8"), "EPSS summary line: " + line);
            ok(KevPriority.epssSummaryLine(list, kev, EpssEvidence.unavailable()).isEmpty(),
                    "no EPSS line when EPSS was not evaluated");

            Scan base = new ScanEngine().scan(java.nio.file.Files.readString(java.nio.file.Path.of("samples/demo-sbom.json")), false);
            var data = new LinkedHashMap<String, Object>(base.toMap(true));
            data.put("vulnerabilities", list.stream().map(Vulnerability::toMap).toList());
            data.put("kevEvidence", kev.toMap());
            data.put("epssEvidence", evidence.toMap());
            Scan scan = Scan.fromMap(data);
            String html = HtmlReport.render(scan);
            ok(html.contains("EPSS ≥ 10 %") && html.contains("EPSS : 15,0 %"), "HTML report shows EPSS line and score");
            ok(html.indexOf("GHSA-57j2-w4cx-62h2") < html.indexOf("GHSA-low"), "HTML table lists EPSS >= 10 % before the rest");
            String csv = ReportExports.vulnerabilitiesCsv(scan);
            ok(csv.contains("EPSS 30 jours (FIRST)") && csv.contains("0.15000") && csv.contains("SANS_SCORE"),
                    "CSV exposes EPSS values and missing scores explicitly");
            data.remove("epssEvidence");
            ok(ReportExports.vulnerabilitiesCsv(Scan.fromMap(data)).contains("NON_EVALUE"),
                    "historical scans stay EPSS non evaluated");
            ok(new EpssScore(0, 1).epss() == 0, "bounds accepted");
            System.out.println("PASS: EPSS batching (100 ids / 2000 chars), parsing, 24h cache, failure, persistence, ordering, report, CSV");
        } finally {
            server.stop(0);
        }
    }
}
