package com.legacyguard;

import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.Scan;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/** V1.8: deterministic local HTTP tests; no external OSV or source build. */
public final class OsvPerformanceTests {
    private static int passed;
    private static void test(String description, Checked check) throws Exception {
        check.run();
        passed++;
        System.out.println("PASS V1.8 " + description);
    }
    @FunctionalInterface interface Checked { void run() throws Exception; }
    private static void ok(boolean value, String explanation) {
        if (!value) throw new AssertionError(explanation);
    }
    private static URI endpoint(HttpServer server) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/v1/querybatch");
    }
    private static void send(com.sun.net.httpserver.HttpExchange exchange, Object body) throws java.io.IOException {
        byte[] bytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
    private static Component component(String group, String name, String version, String purl) {
        return new Component(name, group, version, purl, "library");
    }
    public static void main(String[] args) throws Exception {
        test("deduplicated Maven requests retain original SBOM-entry coverage and one detail lookup", () -> {
            AtomicInteger batches = new AtomicInteger(), details = new AtomicInteger();
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/v1/querybatch", exchange -> {
                batches.incrementAndGet();
                var input = Json.object(Json.parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                var queries = Json.array(input.get("queries"));
                ok(queries.size() == 2, "two distinct Maven coordinates expected");
                List<Object> rows = new ArrayList<>();
                for (Object query : queries) {
                    var q = Json.object(query);
                    String name = Json.string(Json.object(q.get("package")).get("name"));
                    rows.add("g:a".equals(name)
                            ? Map.of("vulns", List.of(Map.of("id", "GHSA-shared-v18")))
                            : Map.of());
                }
                send(exchange, Map.of("results", rows));
            });
            server.createContext("/v1/vulns/GHSA-shared-v18", exchange -> {
                details.incrementAndGet();
                send(exchange, Map.of("id", "GHSA-shared-v18",
                        "affected", List.of(Map.of("package", Map.of("ecosystem", "Maven", "name", "g:a")))));
            });
            server.start();
            try {
                List<Component> input = List.of(
                        component("g", "a", "1.0", "pkg:maven/g/a@1.0"),
                        component("g", "a", "1.0", "pkg:maven/g/a@1.0?classifier=sources"),
                        component("g", "b", "2.0", "pkg:maven/g/b@2.0"),
                        component("g", "py", "3.0", "pkg:pypi/py@3.0"));
                var result = new OsvClient(endpoint(server)).check(input);
                ok(result.queried() == 3 && result.gaps().size() == 1
                        && result.gaps().get(0).index() == 3
                        && "UNSUPPORTED_ECOSYSTEM".equals(result.gaps().get(0).reason()),
                        "coverage and error indices must refer to all original entries");
                ok(result.vulnerabilities().size() == 1 && result.vulnerabilities().get(0).enriched(),
                        "duplicate Maven coordinates must not duplicate vulnerability rows");
                ok(result.performance().uniqueEligible() == 2
                        && result.performance().reusedEntries() == 1,
                        "one shared Maven query must cover two SBOM entries");
                ok(result.performance().batchRequests() == 1
                        && result.performance().detailRequests() == 1
                        && result.performance().elapsedMillis() >= 0,
                        "observed requests and elapsed time must be measured, not estimated");
                ok(batches.get() == 1 && details.get() == 1,
                        "outbound calls must match the measured request counters");
            } finally { server.stop(0); }
        });
        test("failed batch propagates precise OSV_REQUEST_FAILED gap to duplicate entries", () -> {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/v1/querybatch", exchange -> {
                exchange.getRequestBody().readAllBytes();
                exchange.sendResponseHeaders(503, -1);
                exchange.close();
            });
            server.start();
            try {
                var input = List.of(component("g", "a", "1.0", "pkg:maven/g/a@1.0"),
                        component("g", "a", "1.0", "pkg:maven/g/a@1.0?classifier=sources"),
                        component("g", "b", "2.0", "pkg:maven/g/b@2.0"));
                var result = new OsvClient(endpoint(server)).checkIds(input);
                ok(result.queried() == 0 && result.gaps().size() == 3,
                        "all original entries must be classified as unqueried");
                ok(result.gaps().stream().allMatch(g -> "OSV_REQUEST_FAILED".equals(g.reason())),
                        "deduplication cannot turn missing provider evidence into completed queries");
                ok(result.performance().batchRequests() == 1 && result.performance().reusedEntries() == 1,
                        "attempts and regrouped entries remain observable during an outage");
            } finally { server.stop(0); }
        });
        test("pagination for a shared coordinate is fetched once per page", () -> {
            AtomicInteger calls = new AtomicInteger();
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/v1/querybatch", exchange -> {
                calls.incrementAndGet();
                var query = Json.object(Json.array(Json.object(Json.parse(new String(
                        exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)))
                        .get("queries")).get(0));
                send(exchange, Map.of("results", List.of(Json.string(query.get("page_token")).isEmpty()
                        ? Map.of("next_page_token", "continue") : Map.of())));
            });
            server.start();
            try {
                var result = new OsvClient(endpoint(server)).checkIds(List.of(
                        component("g", "a", "1.0", "pkg:maven/g/a@1.0"),
                        component("g", "a", "1.0", "pkg:maven/g/a@1.0?classifier=sources")));
                ok(result.queried() == 2 && result.gaps().isEmpty(),
                        "both original indices must have a complete page sequence");
                ok(calls.get() == 2 && result.performance().batchRequests() == 2
                        && result.performance().uniqueEligible() == 1,
                        "pagination must be counted once per distinct coordinate");
            } finally { server.stop(0); }
        });
        test("1000-query limit applies to distinct coordinates, without losing a later duplicate", () -> {
            AtomicInteger batches = new AtomicInteger();
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/v1/querybatch", exchange -> {
                batches.incrementAndGet();
                var queries = Json.array(Json.object(Json.parse(new String(
                        exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8))).get("queries"));
                var results = new ArrayList<Object>();
                for (Object ignored : queries) results.add(Map.of());
                send(exchange, Map.of("results", results));
            });
            server.start();
            try {
                List<Component> input = new ArrayList<>();
                for (int i = 0; i < 1001; i++)
                    input.add(component("example", "artifact-" + i, "1.0",
                            "pkg:maven/example/artifact-" + i + "@1.0"));
                input.add(component("example", "artifact-0", "1.0",
                        "pkg:maven/example/artifact-0@1.0?classifier=sources"));
                var result = new OsvClient(endpoint(server)).checkIds(input);
                ok(result.queried() == 1001 && result.gaps().size() == 1
                        && result.gaps().get(0).index() == 1000
                        && "QUERY_LIMIT".equals(result.gaps().get(0).reason()),
                        "the 1001st unique coordinate must be skipped while the duplicate stays covered");
                ok(result.performance().uniqueEligible() == 1001
                        && result.performance().reusedEntries() == 1
                        && result.performance().batchRequests() == 10
                        && batches.get() == 10,
                        "the 1000 unique queries must be submitted in ten bounded HTTP batches");
            } finally { server.stop(0); }
        });
        test("new scans persist observed workload; old and malformed metrics remain unavailable", () -> {
            String sample = Files.readString(Path.of("samples/demo-sbom.json"), StandardCharsets.UTF_8);
            var modified = new LinkedHashMap<String,Object>(Json.object(Json.parse(sample)));
            var originals = new ArrayList<Object>(Json.array(modified.get("components")));
            var duplicate = new LinkedHashMap<String,Object>(Json.object(originals.get(0)));
            duplicate.put("purl", Json.string(duplicate.get("purl")) + "?classifier=sources");
            originals.add(duplicate);
            modified.put("components", originals);
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/v1/querybatch", exchange -> {
                var queries = Json.array(Json.object(Json.parse(new String(
                        exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8))).get("queries"));
                var results = new ArrayList<Object>();
                for (Object ignored : queries) results.add(Map.of());
                send(exchange, Map.of("results", results));
            });
            server.start();
            try {
                Scan scan = new ScanEngine(new SbomParser(), new OsvClient(endpoint(server)))
                        .scan(Json.stringify(modified), true);
                ok("CHECKED".equals(scan.status()) && scan.osvCoverage().total() == 6
                        && scan.osvCoverage().queried() == 6 && scan.osvDiagnostics().gaps().isEmpty(),
                        "deduplication must preserve a complete six-entry SBOM coverage");
                ok(scan.osvPerformance().available() && scan.osvPerformance().uniqueEligible() == 5
                        && scan.osvPerformance().reusedEntries() == 1
                        && scan.osvPerformance().batchRequests() == 1,
                        "scan must persist observed OSV workload");
                ok(scan.toMap(false).containsKey("osvPerformance"),
                        "list API must expose performance summary");
                var restored = Scan.fromMap(scan.toMap(true));
                ok(restored.osvPerformance().equals(scan.osvPerformance()),
                        "performance counters must survive local storage round-trip");
                ok(HtmlReport.render(restored).contains("Mesures de l'analyse OSV"),
                        "printable report must expose measured counts");
                var old = new LinkedHashMap<String,Object>(scan.toMap(true));
                old.remove("osvPerformance");
                var legacy = Scan.fromMap(old);
                ok(!legacy.osvPerformance().available() && HtmlReport.render(legacy).contains(
                        "Mesures de temps et de requêtes indisponibles"),
                        "historical scans must not invent performance data");
                var corrupt = new LinkedHashMap<String,Object>(scan.toMap(true));
                corrupt.put("osvPerformance", Map.of("available", true, "uniqueEligible", -1));
                ok(!Scan.fromMap(corrupt).osvPerformance().available(),
                        "malformed optional telemetry must fail closed without losing the scan");
                var inconsistent = new LinkedHashMap<String,Object>(scan.toMap(true));
                inconsistent.put("osvPerformance", Map.of("available", true, "uniqueEligible", 6,
                        "reusedEntries", 2, "batchRequests", 1, "detailRequests", 0,
                        "durationMillis", 9));
                ok(!Scan.fromMap(inconsistent).osvPerformance().available(),
                        "performance exceeding the imported SBOM must be rejected");
            } finally { server.stop(0); }
        });
        System.out.println("OSV_PERFORMANCE_TESTS=" + passed);
    }
}
