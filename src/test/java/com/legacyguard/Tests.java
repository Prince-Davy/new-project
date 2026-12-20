package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;

/** A self-contained test harness; zero external Maven or JUnit dependencies. */
public final class Tests {
    private static int passed;
    private static void test(String name, Checked action) throws Exception {
        action.run(); passed++; System.out.println("PASS " + name);
    }
    @FunctionalInterface interface Checked { void run() throws Exception; }
    private static void ok(boolean value, String message) { if (!value) throw new AssertionError(message); }
    private static void reject(Runnable action) {
        try { action.run(); throw new AssertionError("Expected rejection"); }
        catch (IllegalArgumentException expected) { /* ok */ }
    }

    public static void main(String[] args) throws Exception {
        String sample = Files.readString(Path.of("samples/demo-sbom.json"), StandardCharsets.UTF_8);
        test("JSON round-trip", () -> {
            Map<String,Object> value = Json.object(Json.parse("{\"a\":[1,true,null,\"\\u00e9\"],\"b\":-2.5}"));
            ok(Json.object(Json.parse(Json.stringify(value))).equals(value), "round-trip mismatch");
        });
        test("Reject malformed JSON", () -> {
            reject(() -> Json.parse("{\"x\":1,}"));
            reject(() -> Json.parse("{\"x\":1,\"x\":2}"));
            reject(() -> Json.parse("[1,]"));
            reject(() -> Json.parse("{\"a\":01}"));
            reject(() -> Json.parse("{\"a\":1} ignored"));
        });
        test("Parse real-shaped CycloneDX sample", () -> {
            var inventory = new SbomParser().read(sample);
            ok(inventory.components().size() == 5, "component count");
            ok(inventory.project().equals("legacy-payment-api"), "project name");
            ok(inventory.springBootVersion().equals("2.7.18"), "spring version");
            ok(inventory.javaVersion().equals("11"), "java version");
            reject(() -> new SbomParser().read("{\"bomFormat\":\"Unknown\",\"specVersion\":\"1.5\"}"));
        });
        ScanEngine engine = new ScanEngine();
        Scan offline = engine.scan(sample, false);
        test("Offline does not imply safe", () -> {
            ok(offline.status().equals("NOT_CHECKED"), "unexpected status");
            ok(offline.osvDiagnostics().available() && offline.osvDiagnostics().gaps().size() == 5,
                    "offline scans must explain every non-requested query");
            ok(offline.osvDiagnostics().gaps().stream().allMatch(g -> g.reason().equals("NOT_REQUESTED")),
                    "offline gaps must not be described as network failures");
            ok(offline.osvCoverage().available(), "new offline scans must record known coverage");
            ok(offline.osvCoverage().total() == 5 && offline.osvCoverage().queried() == 0,
                    "offline coverage must describe zero queries");
            ok(offline.riskScore() == null, "offline risk must not be a fake zero");
            ok(offline.vulnerabilities().isEmpty(), "offline findings must be empty");
            ok(offline.warnings().stream().anyMatch(x -> x.contains("PAS été vérifiées")), "offline warning missing");
            ok(!offline.recommendations().isEmpty(), "no recommendations");
        });
        test("HTML injection is escaped", () -> {
            var attack = offline.toMap(true);
            attack.put("project", "<script>alert('x')</script>");
            String html = HtmlReport.render(Scan.fromMap(attack));
            ok(!html.contains("<script>"), "unsafe output");
            ok(html.contains("&lt;script&gt;"), "escape missing");
        });
        test("Local storage round-trip and path safety", () -> {
            Path dir = Files.createTempDirectory("legacyguard-test-");
            ScanStore store = new ScanStore(dir);
            store.save(offline);
            ok(store.find(offline.id()).isPresent(), "saved scan absent");
            ok(store.find(offline.id()).orElseThrow().osvDiagnostics().gaps().size() == 5,
                    "gap details must survive persistence");
            ok(store.find(offline.id()).orElseThrow().osvCoverage().available(), "coverage must survive scan persistence");
            ok(store.find(offline.id()).orElseThrow().osvCoverage().queried() == 0,
                    "stored offline coverage must stay zero");
            ok(store.list().size() == 1, "list mismatch");
            reject(() -> { try { store.find("../../etc/passwd"); } catch (java.io.IOException e) { throw new RuntimeException(e); } });
            ok(store.delete(offline.id()), "delete failed");
            ok(store.find(offline.id()).isEmpty(), "delete persisted");
        });
        test("REST smoke test and report download", () -> {
            Path dir = Files.createTempDirectory("legacyguard-api-test-");
            try (ApiServer server = new ApiServer(0, Path.of("."), dir, engine)) {
                server.start();
                URI base = URI.create("http://127.0.0.1:" + server.port());
                HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
                var health = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/health")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(health.statusCode() == 200, "health HTTP status");
                var create = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/scans"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(sample)).build(), HttpResponse.BodyHandlers.ofString());
                ok(create.statusCode() == 201, "POST did not create: " + create.body());
                String id = Json.string(Json.object(Json.parse(create.body())).get("id"));
                var report = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/scans/" + id + "/report")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(report.statusCode() == 200 && report.body().contains("legacy-payment-api"), "report response");
                ok(report.body().contains("Dépendances non interrogées par OSV"), "HTML gap diagnostic missing");
                var gapsCsv = client.send(AuthTestClient.builder(server,
                        base.resolve("/api/v1/scans/" + id + "/osv-gaps.csv")).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                ok(gapsCsv.statusCode() == 200 && gapsCsv.body().contains("NOT_REQUESTED"),
                        "read-only OSV gap CSV must include reasons");
                ok(gapsCsv.headers().firstValue("Content-Type").orElse("").startsWith("text/csv"),
                        "OSV gap CSV content type");
                ok(gapsCsv.headers().firstValue("Content-Disposition").orElse("").contains("-osv-gaps.csv"),
                        "OSV gap CSV attachment filename");
                var csv = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/scans/" + id + "/vulnerabilities.csv")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(csv.statusCode() == 200 && csv.body().contains("OSV ID,Composant"), "CSV export unavailable");
                ok(csv.headers().firstValue("Content-Type").orElse("").startsWith("text/csv"), "CSV content type");
                var remedies = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/scans/" + id + "/remediations")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(remedies.statusCode() == 200, "remediation endpoint");
                var remediesBody = Json.object(Json.parse(remedies.body()));
                ok(remediesBody.get("status").equals("NOT_CHECKED") && Json.array(remediesBody.get("plans")).isEmpty(), "offline plan must not invent fixes");
                var remedyCsv = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/scans/" + id + "/remediations.csv")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(remedyCsv.statusCode() == 200 && remedyCsv.body().contains("Version installee"), "remediation CSV endpoint");
                ok(report.body().contains("Remediation Engine"), "HTML remediation section missing");
                var compare = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/scans/" + id + "/compare")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(compare.statusCode() == 200 && compare.body().contains("comparable"), "Comparison endpoint");
                var list = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/scans")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(list.statusCode() == 200 && Json.array(Json.parse(list.body())).size() == 1, "GET scans");
                var invalid = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/scans/evil-path")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(invalid.statusCode() == 400, "invalid id must fail");
                var remove = client.send(AuthTestClient.builder(server,base.resolve("/api/v1/scans/" + id)).DELETE().build(), HttpResponse.BodyHandlers.ofString());
                ok(remove.statusCode() == 200, "delete endpoint");
                var homepage = client.send(AuthTestClient.builder(server,base).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(homepage.statusCode() == 200 && homepage.body().contains("LegacyGuard"), "dashboard response");
            }
        });
        test("OSV batch interpretation with local stub", () -> {
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            mock.createContext("/v1/querybatch", exchange -> {
                byte[] input = exchange.getRequestBody().readAllBytes();
                var body = Json.object(Json.parse(new String(input, StandardCharsets.UTF_8)));
                int count = Json.array(body.get("queries")).size();
                var results = new java.util.ArrayList<Object>();
                for (int i = 0; i < count; i++) results.add(i == 1 ? Map.of("vulns", java.util.List.of(Map.of("id", "GHSA-test-1234"))) : Map.of());
                byte[] bytes = Json.stringify(Map.of("results", results)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length); exchange.getResponseBody().write(bytes); exchange.close();
            });
            mock.createContext("/v1/vulns/GHSA-test-1234", exchange -> {
                var affected = Map.of("package", Map.of("ecosystem", "Maven", "name", "org.apache.logging.log4j:log4j-core"),
                        "ranges", java.util.List.of(Map.of("type", "ECOSYSTEM", "events", java.util.List.of(
                                Map.of("introduced", "0"), Map.of("fixed", "2.17.1")))));
                var unrelated = Map.of("package", Map.of("ecosystem", "Maven", "name", "another:dependency"),
                        "ranges", java.util.List.of(Map.of("type", "ECOSYSTEM", "events", java.util.List.of(Map.of("fixed", "999.0")))));
                var payload = new java.util.LinkedHashMap<String,Object>();
                payload.put("id", "GHSA-test-1234");
                payload.put("summary", "Security issue requiring review");
                payload.put("aliases", java.util.List.of("CVE-2026-1234"));
                payload.put("database_specific", Map.of("severity", "CRITICAL"));
                payload.put("severity", java.util.List.of(Map.of("type", "CVSS_V3", "score", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")));
                payload.put("affected", java.util.List.of(affected, unrelated));
                byte[] bytes = Json.stringify(payload).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length); exchange.getResponseBody().write(bytes); exchange.close();
            });
            mock.start();
            try {
                var checked = new ScanEngine(new SbomParser(), new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch"))).scan(sample, true);
                ok(checked.status().equals("CHECKED"), "OSV scan not checked");
                ok(checked.osvDiagnostics().available() && checked.osvDiagnostics().gaps().isEmpty(),
                        "fully checked scan must have no unqueried components");
                ok(checked.osvCoverage().available() && checked.osvCoverage().total() == 5
                        && checked.osvCoverage().queried() == 5, "checked coverage must account for all SBOM entries");
                ok(HtmlReport.render(checked).contains("5 / 5"), "HTML export must expose OSV coverage");
                ok(checked.vulnerabilities().size() == 1, "OSV vulnerability missing");
                ok(checked.riskScore() != null && checked.riskScore() == 15, "OSV score mismatch");
                var advisory = checked.vulnerabilities().get(0);
                ok(advisory.enriched(), "detail enrichment missing");
                ok(advisory.severity().equals("CRITICAL") && advisory.triage().equals("P0"), "source severity missing");
                ok(advisory.aliases().contains("CVE-2026-1234"), "alias missing");
                ok(advisory.fixedVersions().equals(java.util.List.of("2.17.1")), "candidate must match affected Maven component");
                ok(!advisory.fixedVersions().contains("999.0"), "unrelated package fix leaked");
                ok(advisory.cvssVector().startsWith("CVSS:"), "CVSS vector missing");
            } finally { mock.stop(0); }
        });
        test("OSV incomplete inventory remains PARTIAL even when successful queries find nothing", () -> {
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            mock.createContext("/v1/querybatch", exchange -> {
                var body = Json.object(Json.parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                int count = Json.array(body.get("queries")).size();
                var results = new java.util.ArrayList<Object>();
                for (int i = 0; i < count; i++) results.add(Map.of());
                byte[] bytes = Json.stringify(Map.of("results", results)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length); exchange.getResponseBody().write(bytes); exchange.close();
            });
            mock.start();
            try {
                String partialSbom = sample.replace("pkg:maven/org.postgresql/postgresql@42.7.3",
                        "pkg:pypi/postgresql@42.7.3");
                ok(!sample.equals(partialSbom), "test must change the source SBOM");
                var partial = new ScanEngine(new SbomParser(),
                        new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch")))
                        .scan(partialSbom, true);
                ok(partial.status().equals("PARTIAL"), "skipped dependencies must not produce CHECKED");
                ok(partial.osvDiagnostics().available() && partial.osvDiagnostics().gaps().size() == 1
                        && partial.osvDiagnostics().gaps().get(0).reason().equals("UNSUPPORTED_ECOSYSTEM"),
                        "unqueried non-Maven component must have the precise reason");
                ok(ReportExports.osvGapsCsv(partial).contains("UNSUPPORTED_ECOSYSTEM"),
                        "full gap diagnostic missing from CSV");
                ok(partial.osvCoverage().available() && partial.osvCoverage().total() == 5
                        && partial.osvCoverage().queried() == 4, "partial coverage must persist 4 of 5");
                ok(partial.riskScore() == null, "partial coverage must not expose a zero risk signal");
                ok(partial.vulnerabilities().isEmpty(), "mock returns no OSV matches");
                ok(partial.warnings().stream().anyMatch(x -> x.contains("1 composants non contrôlés par OSV")),
                        "missing coverage warning");
                ok(partial.recommendations().stream().noneMatch(x -> x.startsWith("Aucun avis OSV connu")),
                        "partial scan must not claim a fully checked clean inventory");
            } finally { mock.stop(0); }
        });
        test("OSV gaps explain missing Maven fields, version and non-Maven ecosystems", () -> {
            var root = new java.util.LinkedHashMap<String,Object>(Json.object(Json.parse(sample)));
            var originals = Json.array(root.get("components"));
            var modified = new java.util.ArrayList<Object>();
            for (int i = 0; i < originals.size(); i++) {
                var component = new java.util.LinkedHashMap<String,Object>(Json.object(originals.get(i)));
                if (i == 0) component.remove("group");
                if (i == 1) component.remove("version");
                if (i == 2) component.put("purl", "pkg:pypi/example@1.2.3");
                modified.add(component);
            }
            root.put("components", modified);
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            mock.createContext("/v1/querybatch", exchange -> {
                int count = Json.array(Json.object(Json.parse(new String(
                        exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8))).get("queries")).size();
                var results = new java.util.ArrayList<Object>();
                for (int i = 0; i < count; i++) results.add(Map.of());
                byte[] bytes = Json.stringify(Map.of("results", results)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            mock.start();
            try {
                var scan = new ScanEngine(new SbomParser(),
                        new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch")))
                        .scan(Json.stringify(root), true);
                ok(scan.status().equals("PARTIAL") && scan.osvCoverage().queried() == 2,
                        "only two Maven dependencies should be queried");
                var gaps = scan.osvDiagnostics().gaps();
                ok(gaps.size() == 3 && gaps.get(0).reason().equals("MISSING_COORDINATES")
                        && gaps.get(1).reason().equals("MISSING_VERSION")
                        && gaps.get(2).reason().equals("UNSUPPORTED_ECOSYSTEM"), "gap reasons mismatch");
                ok(HtmlReport.render(scan).contains("Coordonnées Maven incomplètes"),
                        "HTML gap reason missing");
                ok(ReportExports.osvGapsCsv(scan).contains("Générer un SBOM avec les versions Maven"),
                        "CSV corrective action missing");
            } finally { mock.stop(0); }
        });
        test("OSV pagination cutoff documents pending components without claiming completeness", () -> {
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            mock.createContext("/v1/querybatch", exchange -> {
                var queries = Json.array(Json.object(Json.parse(new String(
                        exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8))).get("queries"));
                var results = new java.util.ArrayList<Object>();
                for (Object value : queries) {
                    var q = Json.object(value);
                    String name = Json.string(Json.object(q.get("package")).get("name"));
                    results.add(name.equals("org.springframework.boot:spring-boot")
                            ? Map.of("next_page_token", "continuation") : Map.of());
                }
                byte[] bytes = Json.stringify(Map.of("results", results)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            mock.start();
            try {
                var scan = new ScanEngine(new SbomParser(),
                        new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch")))
                        .scan(sample, true);
                ok(scan.status().equals("PARTIAL") && scan.osvCoverage().queried() == 4,
                        "four completed components must remain counted");
                ok(scan.osvDiagnostics().gaps().size() == 1
                        && scan.osvDiagnostics().gaps().get(0).reason().equals("OSV_PAGINATION_LIMIT"),
                        "pagination gap must remain explicit");
            } finally { mock.stop(0); }
        });
        test("a transient OSV outage (503 then 200) is retried and the scan stays CHECKED", () -> {
            var calls = new java.util.concurrent.atomic.AtomicInteger();
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            mock.createContext("/v1/querybatch", exchange -> {
                byte[] request = exchange.getRequestBody().readAllBytes();
                if (calls.incrementAndGet() == 1) { exchange.sendResponseHeaders(503, -1); exchange.close(); return; }
                var queries = Json.array(Json.object(Json.parse(new String(request, StandardCharsets.UTF_8))).get("queries"));
                var results = new java.util.ArrayList<Object>();
                for (int i = 0; i < queries.size(); i++) results.add(Map.of());
                byte[] bytes = Json.stringify(Map.of("results", results)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            mock.start();
            try {
                var scan = new ScanEngine(new SbomParser(),
                        new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch")))
                        .scan(sample, true);
                ok(scan.status().equals("CHECKED") && scan.osvCoverage().queried() == 5 && calls.get() == 2,
                        "one retry recovers the whole inventory: " + scan.status() + " / " + calls.get());
            } finally { mock.stop(0); }
        });
        test("OSV query failure leaves no false CHECKED result and reports unavailable requests", () -> {
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            mock.createContext("/v1/querybatch", exchange -> {
                exchange.sendResponseHeaders(503, -1);
                exchange.close();
            });
            mock.start();
            try {
                var scan = new ScanEngine(new SbomParser(),
                        new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch")))
                        .scan(sample, true);
                ok(scan.status().equals("PARTIAL") && scan.osvCoverage().queried() == 0,
                        "failed OSV request must yield no complete queries");
                ok(scan.osvDiagnostics().gaps().size() == 5 &&
                        scan.osvDiagnostics().gaps().stream().allMatch(g -> g.reason().equals("OSV_REQUEST_FAILED")),
                        "all five failed queries must be accounted for");
            } finally { mock.stop(0); }
        });
        test("CSV of OSV gaps sanitizes spreadsheet formulas and returns complete rows", () -> {
            var g = new com.legacyguard.ScanModel.OsvGap(0, "=HYPERLINK(\"https://example.test\",\"x\")",
                    "1.0", "NOT_REQUESTED");
            var diagnostics = new com.legacyguard.ScanModel.OsvDiagnostics(true, java.util.List.of(g));
            var scan = new Scan(java.util.UUID.randomUUID().toString(), "csv-test", "2026-12-17T00:00:00Z",
                    "NOT_CHECKED", null, "", "", java.util.List.of(), java.util.List.of(),
                    java.util.List.of(), java.util.List.of(), DependencyGraph.Data.empty(),
                    new com.legacyguard.ScanModel.OsvCoverage(true, 1, 0), diagnostics);
            String csv = ReportExports.osvGapsCsv(scan);
            ok(csv.contains("\"'=HYPERLINK("), "CSV formula injection not blocked");
        });
        test("OSV caps live queries at 1000 and explicitly records each excess component", () -> {
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            mock.createContext("/v1/querybatch", exchange -> {
                var query = Json.object(Json.parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                var responses = new java.util.ArrayList<Object>();
                for (Object ignored : Json.array(query.get("queries"))) responses.add(Map.of());
                byte[] bytes = Json.stringify(Map.of("results", responses)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            mock.start();
            try {
                var components = new java.util.ArrayList<com.legacyguard.ScanModel.Component>();
                for (int i = 0; i < 1001; i++)
                    components.add(new com.legacyguard.ScanModel.Component("artifact-" + i, "example", "1.0",
                            "pkg:maven/example/artifact-" + i + "@1.0", "library"));
                var result = new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch"))
                        .checkIds(components);
                ok(result.queried() == 1000, "1000 components should have complete OSV responses");
                ok(result.gaps().size() == 1 && result.gaps().get(0).index() == 1000
                        && result.gaps().get(0).reason().equals("QUERY_LIMIT"),
                        "the skipped component must have the QUERY_LIMIT reason");
            } finally { mock.stop(0); }
        });
        test("malformed OSV batch leaves every affected component classified as unqueried", () -> {
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            mock.createContext("/v1/querybatch", exchange -> {
                exchange.getRequestBody().readAllBytes();
                byte[] bytes = "{\"results\":[]}".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            mock.start();
            try {
                var scan = new ScanEngine(new SbomParser(),
                        new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch")))
                        .scan(sample, true);
                ok(scan.status().equals("PARTIAL") && scan.osvCoverage().queried() == 0,
                        "malformed batch cannot count as checked");
                ok(scan.osvDiagnostics().gaps().size() == 5
                        && scan.osvDiagnostics().gaps().stream().allMatch(g -> g.reason().equals("OSV_INVALID_RESPONSE")),
                        "every malformed response must have a precise gap cause");
            } finally { mock.stop(0); }
        });
        test("inconsistent stored OSV gap metadata fails closed without discarding report", () -> {
            var stored = offline.toMap(true);
            var diagnostics = new java.util.LinkedHashMap<String,Object>(Json.object(stored.get("osvDiagnostics")));
            var gaps = new java.util.ArrayList<Object>(Json.array(diagnostics.get("gaps")));
            gaps.remove(gaps.size() - 1); // Claims five not queried but only four documented.
            diagnostics.put("gaps", gaps);
            stored.put("osvDiagnostics", diagnostics);
            var restored = Scan.fromMap(stored);
            ok(!restored.osvDiagnostics().available(), "inconsistent reasons must become unavailable");
            ok(restored.osvCoverage().available() && restored.osvCoverage().total() == 5,
                    "malformed diagnostics must not erase the scan or its original coverage");
        });
        test("Legacy 0.1 scan compatibility with new metadata", () -> {
            var old = offline.toMap(true);
            var v = Map.of("id", "GHSA-old-0001", "component", "example:legacy", "version", "1.0", "sourceUrl", "https://osv.dev/vulnerability/GHSA-old-0001");
            old.put("vulnerabilities", java.util.List.of(v));
            old.remove("osvCoverage"); // Simulate a genuine pre-V1.3 stored report.
            old.remove("osvDiagnostics"); // Never invent the history of requests.
            var loaded = Scan.fromMap(old);
            ok(loaded.vulnerabilities().get(0).severity().equals("UNKNOWN"), "legacy unknown severity");
            ok(!loaded.osvCoverage().available(), "legacy scans must not invent query coverage");
            ok(!loaded.osvDiagnostics().available(), "legacy scans must not invent gap reasons");
            ok(ReportExports.osvGapsCsv(loaded).contains("INCONNU"),
                    "CSV for an old scan must not claim zero gaps");
            var v13 = offline.toMap(true);
            v13.remove("osvDiagnostics");
            ok(!Scan.fromMap(v13).osvDiagnostics().available(),
                    "V1.3 scans with coverage counters must still have unknown detailed reasons");
            ok(HtmlReport.render(loaded).contains("Couverture OSV non mesurée"),
                    "legacy HTML must explain unavailable coverage");
            ok(!loaded.vulnerabilities().get(0).enriched(), "legacy data cannot be invented");
        });
        test("CVSS v3.1/v3.0 base scoring follows FIRST and rejects malformed vectors", () -> {
            String critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
            var score = CvssV3.assess(critical).orElseThrow();
            ok(score.base() == 9.8 && score.severity().equals("CRITICAL")
                    && score.version().equals("3.1"), "standard 9.8 score");
            ok(CvssV3.assess(critical.replace("S:U", "S:C")).orElseThrow().base() == 10.0,
                    "changed scope impact");
            ok(CvssV3.assess(critical.replace("3.1", "3.0")).orElseThrow().base() == 9.8,
                    "v3.0 base calculation");
            ok(CvssV3.assess("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
                    .orElseThrow().base() == 7.8, "known CVSS 7.8 vector");
            ok(CvssV3.assess("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:N")
                    .orElseThrow().base() == 3.8, "correct low-severity rounding");
            ok(CvssV3.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
                    .orElseThrow().severity().equals("NONE"), "CVSS 0.0 is not fabricated as LOW");
            ok(CvssV3.assess(critical + "/E:F/RL:O").orElseThrow().base() == 9.8,
                    "optional temporal metrics must not affect base scoring");
            for (String invalid : java.util.List.of("9.8", "CVSS:4.0/AV:N/AC:L/PR:N/UI:N",
                    "CVSS:3.1/AV:N", critical + "/AV:P", critical.replace("PR:N", "PR:X"),
                    critical.replace("C:H", "C:X"), critical + "/FOO:X", critical + "/E:Z",
                    critical + "/E:F/E:H", "not-a-vector")) {
                ok(CvssV3.assess(invalid).isEmpty(), "reject incomplete/invalid CVSS vector: " + invalid);
            }
        });
        test("OSV package-specific CVSS v3 vector supplies transparent triage", () -> {
            String critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
            String moderate = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N";
            var original = new com.legacyguard.ScanModel.Vulnerability("GHSA-cvss-v17", "org.acme:core", "1.0",
                    "https://osv.dev/vulnerability/GHSA-cvss-v17");
            var related = Map.of("package", Map.of("ecosystem", "Maven", "name", original.component()),
                    "severity", java.util.List.of(Map.of("type", "CVSS_V3", "score", critical)),
                    "versions", java.util.List.of("1.0"));
            var unrelated = Map.of("package", Map.of("ecosystem", "Maven", "name", "other:core"),
                    "severity", java.util.List.of(Map.of("type", "CVSS_V3", "score", moderate)));
            var detail = Map.<String,Object>of("id", original.id(), "affected", java.util.List.of(related, unrelated),
                    "severity", java.util.List.of(Map.of("type", "CVSS_V3", "score", moderate)));
            var enriched = OsvEnrichment.enrich(original, detail);
            ok(enriched.severity().equals("CRITICAL") && enriched.triage().equals("P0"),
                    "the targeted Maven package must determine CVSS severity");
            ok(enriched.severitySource().contains("CVSS v3.1 base calculé"), "computed provenance must be explicit");
            ok(enriched.cvssVector().equals(critical), "the actual evidence vector must be retained");
            var asJson = enriched.toMap();
            ok(((Number)asJson.get("cvssBaseScore")).doubleValue() == 9.8
                    && "3.1".equals(asJson.get("cvssVersion")), "machine-readable numeric score and version");
            var restored = com.legacyguard.ScanModel.Vulnerability.fromMap(asJson);
            ok(restored.severitySource().contains("calculé") && restored.toMap().get("cvssBaseScore").equals(9.8),
                    "score and origin must survive local persistence");
            var legacy = new com.legacyguard.ScanModel.Vulnerability(original.id(),original.component(),
                    original.version(),original.sourceUrl(),"",java.util.List.of(),"UNKNOWN","",
                    critical,java.util.List.of(),"",true,false);
            ok(legacy.triage().equals("REVIEW"), "historical severity must not be retroactively rewritten");
            ok(legacy.toMap().get("cvssBaseScore").equals(9.8),
                    "stored historical vector may display a transparently derived score");
        });
        test("Ambiguous affected-level CVSS and unrecognised CVSS v4 stay unqualified", () -> {
            var original = new com.legacyguard.ScanModel.Vulnerability("GHSA-unclear", "org.acme:core", "1.0",
                    "https://osv.dev/vulnerability/GHSA-unclear");
            String high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
            String low = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N";
            var a = Map.of("package", Map.of("ecosystem", "Maven", "name", original.component()),
                    "severity", java.util.List.of(Map.of("type", "CVSS_V3", "score", high)));
            var b = Map.of("package", Map.of("ecosystem", "Maven", "name", original.component()),
                    "severity", java.util.List.of(Map.of("type", "CVSS_V3", "score", low)));
            var ambiguous = OsvEnrichment.enrich(original,
                    Map.of("id", original.id(), "affected", java.util.List.of(a, b)));
            ok(ambiguous.triage().equals("REVIEW") && ambiguous.severity().equals("UNKNOWN"),
                    "multiple package-level severity vectors without version evidence must not be guessed");
            var v4 = OsvEnrichment.enrich(original, Map.of("id", original.id(),
                    "severity", java.util.List.of(Map.of("type", "CVSS_V4", "score",
                            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"))));
            ok(v4.triage().equals("REVIEW") && v4.severity().equals("UNKNOWN"),
                    "CVSS v4 should not be misread using v3 equations");
        });
        test("Unknown CVSS vector does not create guessed categorical severity", () -> {
            var original = new com.legacyguard.ScanModel.Vulnerability("GHSA-safe-test", "a:b", "1.0", "https://osv.dev/vulnerability/GHSA-safe-test");
            var detail = Map.<String,Object>of("id", "GHSA-safe-test", "severity", java.util.List.of(Map.of("type", "CVSS_V3", "score", "CVSS:3.1/AV:N")));
            var enriched = OsvEnrichment.enrich(original, detail);
            ok(enriched.severity().equals("UNKNOWN") && enriched.triage().equals("REVIEW"), "CVSS vector is not numeric severity");
        });
        test("CSV injection escaping and audit report", () -> {
            String dangerous = ReportExports.cell("  =HYPERLINK(\"https://unsafe.test\",\"click\")");
            ok(dangerous.startsWith("\"'"), "unsafe CSV formula should be prefixed with apostrophe");
            ok(dangerous.contains("\"\"https://unsafe.test\"\""), "CSV quotes must be doubled");
            String csv = ReportExports.vulnerabilitiesCsv(offline);
            ok(csv.startsWith("\uFEFFOSV ID,"), "CSV BOM/header missing");
            String html = HtmlReport.render(offline);
            ok(html.contains("Synthèse dirigeant") && html.contains("Inventaire des composants"), "professional report sections missing");
        });
        test("Comparisons distinguish checked and offline scans", () -> {
            var v = new com.legacyguard.ScanModel.Vulnerability("GHSA-a", "group:artifact", "1.0", "https://osv.dev/vulnerability/GHSA-a");
            var w = new com.legacyguard.ScanModel.Vulnerability("GHSA-b", "group:artifact", "2.0", "https://osv.dev/vulnerability/GHSA-b");
            var before = new Scan("11111111-1111-4111-8111-111111111111", "sample", "2026-01-01T00:00:00Z", "CHECKED", 15, "", "", java.util.List.of(), java.util.List.of(v), java.util.List.of(), java.util.List.of());
            var after = new Scan("22222222-2222-4222-8222-222222222222", "sample", "2026-01-02T00:00:00Z", "CHECKED", 15, "", "", java.util.List.of(), java.util.List.of(w), java.util.List.of(), java.util.List.of());
            var diff = ScanComparison.compare(before, after);
            ok(Boolean.TRUE.equals(diff.get("comparable")), "both checked should be comparable");
            ok(((java.util.List<?>)diff.get("newMatches")).size() == 1, "new finding count");
            ok(((java.util.List<?>)diff.get("noLongerMatched")).size() == 1, "absent finding count");
            ok(!Boolean.TRUE.equals(ScanComparison.compare(offline, after).get("comparable")), "offline cannot be compared");
        });
        test("Full OSV scan derives CVSS severity from an advisory vector only", () -> {
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            mock.createContext("/v1/querybatch", exchange -> {
                var payload = Json.object(Json.parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                var response = new java.util.ArrayList<Object>();
                for (Object q : Json.array(payload.get("queries"))) {
                    String name = Json.string(Json.object(Json.object(q).get("package")).get("name"));
                    response.add("org.apache.logging.log4j:log4j-core".equals(name)
                            ? Map.of("vulns",java.util.List.of(Map.of("id","GHSA-cvss-vector-only")))
                            : Map.of());
                }
                byte[] bytes = Json.stringify(Map.of("results",response)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200,bytes.length);exchange.getResponseBody().write(bytes);exchange.close();
            });
            mock.createContext("/v1/vulns/GHSA-cvss-vector-only", exchange -> {
                String vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
                var affected = Map.of("package", Map.of("ecosystem","Maven",
                        "name","org.apache.logging.log4j:log4j-core"));
                byte[] bytes = Json.stringify(Map.of("id","GHSA-cvss-vector-only",
                        "severity",java.util.List.of(Map.of("type","CVSS_V3","score",vector)),
                        "affected",java.util.List.of(affected))).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200,bytes.length);exchange.getResponseBody().write(bytes);exchange.close();
            });
            mock.start();
            try {
                var checked = new ScanEngine(new SbomParser(),
                        new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch")))
                        .scan(sample,true);
                ok(checked.status().equals("CHECKED"),"complete lookup and enriched detail expected");
                ok(checked.recommendations().stream().anyMatch(x -> x.contains("en priorité les 1 avis")),
                        "actionable CVSS-based priority must be included in the recommendations");
                ok(checked.vulnerabilities().size()==1,"one OSV advisory expected");
                var v=checked.vulnerabilities().get(0);
                ok(v.severity().equals("CRITICAL") && v.triage().equals("P0"),
                        "CVSS v3.1 should qualify severity without database_specific labels");
                ok(v.severitySource().contains("calculé"),"computed evidence must not be presented as declared");
                ok(checked.riskScore()==15,"existing volumetric signal must remain unchanged, not CVSS");
                ok(ReportExports.vulnerabilitiesCsv(checked).contains("9.8"),
                        "export should carry numeric score and provenance");
                ok(HtmlReport.render(checked).contains("Base CVSS v3.1 : 9.8/10"),
                        "printable report should identify the computed CVSS base");
            } finally { mock.stop(0); }
        });
        test("Client pilot: 70 OSV advisories are enriched within a bounded local network budget", () -> {
            var server = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            var handlers = java.util.concurrent.Executors.newFixedThreadPool(6);
            server.setExecutor(handlers);
            var requestedDetails = new java.util.concurrent.atomic.AtomicInteger();
            server.createContext("/v1/querybatch", exchange -> {
                var queries = Json.array(Json.object(Json.parse(new String(
                        exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8))).get("queries"));
                var results = new java.util.ArrayList<Object>();
                for (int i = 0; i < queries.size(); i++) {
                    var advisories = new java.util.ArrayList<Object>();
                    if (i == 0) for (int n = 0; n < 70; n++)
                        advisories.add(Map.of("id", "GHSA-pilot-" + n));
                    results.add(i == 0 ? Map.of("vulns", advisories) : Map.of());
                }
                byte[] bytes = Json.stringify(Map.of("results",results)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            server.createContext("/v1/vulns/", exchange -> {
                requestedDetails.incrementAndGet();
                String id = exchange.getRequestURI().getPath().substring("/v1/vulns/".length());
                var record = Map.of("id",id,"summary","Review known affected Maven dependency",
                        "affected",java.util.List.of(Map.of("package",Map.of(
                                "ecosystem","Maven","name","org.springframework.boot:spring-boot"))));
                byte[] bytes = Json.stringify(record).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            server.start();
            try {
                var scan = new ScanEngine(new SbomParser(),
                        new OsvClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/v1/querybatch")))
                        .scan(sample, true);
                ok(scan.status().equals("CHECKED"),"70 complete OSV details must not be limited by old 60-item cap");
                ok(scan.vulnerabilities().size() == 70,"all 70 advisory IDs must be preserved");
                ok(scan.vulnerabilities().stream().allMatch(v -> v.enriched() && !v.summary().isBlank()),
                        "70 advisory details should be fetched and enriched");
                ok(requestedDetails.get() == 70,"exactly one detail call per distinct advisory expected");
                ok(HtmlReport.render(scan).contains("Priorités opérationnelles"),
                        "customer-facing report must lead with short decisions");
            } finally { server.stop(0); handlers.shutdownNow(); }
        });
        test("Pilot remediation: report an unverified common OSV fix-event threshold only with sufficient metadata", () -> {
            var v1 = new com.legacyguard.ScanModel.Vulnerability("GHSA-pilot-a","g:lib","1.0",
                    "https://osv.dev/vulnerability/GHSA-pilot-a","",java.util.List.of(),
                    "HIGH","OSV","",java.util.List.of("1.2","1.5"),"",true,false);
            var v2 = new com.legacyguard.ScanModel.Vulnerability("GHSA-pilot-b","g:lib","1.0",
                    "https://osv.dev/vulnerability/GHSA-pilot-b","",java.util.List.of(),
                    "MEDIUM","OSV","",java.util.List.of("1.4"),"",true,false);
            var scan = new Scan("123","pilot","2026-12-18T00:00:00Z","CHECKED",30,
                    "","",java.util.List.of(),java.util.List.of(v1,v2),java.util.List.of(),
                    java.util.List.of());
            var plan = Json.object(Json.array(RemediationPlanner.forScan(scan).get("plans")).get(0));
            ok("1.4".equals(plan.get("minimumCommonCandidate")),"earliest common numeric fixed bound should be 1.4");
            ok("FIX_EVENTS_ONLY_NOT_VERIFIED".equals(plan.get("minimumCommonCandidateStatus")),
                    "lower bound is not a validated remediation");
            ok(ReportExports.remediationsCsv(scan).contains("Borne commune fixed OSV non validee"),
                    "client worksheet must preserve this limitation");
            var uncertain = new Scan("124","pilot","2026-12-18T00:00:00Z","CHECKED",30,
                    "","",java.util.List.of(),java.util.List.of(v1,
                    new com.legacyguard.ScanModel.Vulnerability("GHSA-no-versions","g:lib","1.0",
                    "https://osv.dev/vulnerability/GHSA-no-versions")),java.util.List.of(),java.util.List.of());
            var unqualified = Json.object(Json.array(RemediationPlanner.forScan(uncertain).get("plans")).get(0));
            ok("".equals(unqualified.get("minimumCommonCandidate")),
                    "never invent common versions when even one advisory is not enriched");
        });
        test("OSV detail failure marked PARTIAL, never misleadingly verified", () -> {
            var server = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/v1/querybatch", exchange -> {
                var input = Json.object(Json.parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                int count = Json.array(input.get("queries")).size();
                var results = new java.util.ArrayList<Object>();
                for (int i = 0; i < count; i++) results.add(i == 0 ? Map.of("vulns", java.util.List.of(Map.of("id", "GHSA-missing"))) : Map.of());
                byte[] bytes = Json.stringify(Map.of("results", results)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length); exchange.getResponseBody().write(bytes); exchange.close();
            });
            server.start();
            try {
                var partial = new ScanEngine(new SbomParser(), new OsvClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/v1/querybatch"))).scan(sample, true);
                ok(partial.status().equals("PARTIAL") && partial.riskScore() == null, "missing detail must be PARTIAL");
                ok(partial.vulnerabilities().size() == 1, "matched IDs must survive detail failures");
                ok(partial.recommendations().stream().anyMatch(x -> x.contains("Qualifier 1 avis")),
                        "missing detail must create an explicit manual qualification action");
                ok(partial.recommendations().stream().noneMatch(x -> x.contains("en priorité les 0 avis")),
                        "never suggest reviewing zero high-severity advisories as an action");
            } finally { server.stop(0); }
        });
        test("OSV querybatch pagination follows next_page_token", () -> {
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            java.util.concurrent.atomic.AtomicInteger pages = new java.util.concurrent.atomic.AtomicInteger();
            mock.createContext("/v1/querybatch", exchange -> {
                var body = Json.object(Json.parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                var queries = Json.array(body.get("queries"));
                var results = new java.util.ArrayList<Object>();
                for (Object queryObj : queries) {
                    var query = Json.object(queryObj);
                    if ("org.springframework.boot:spring-boot".equals(Json.string(Json.object(query.get("package")).get("name")))
                            && Json.string(query.get("page_token")).isBlank()) {
                        results.add(Map.of("next_page_token", "next-123", "vulns", java.util.List.of()));
                    } else { results.add(Map.of()); }
                }
                pages.incrementAndGet();
                byte[] bytes = Json.stringify(Map.of("results", results)).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length); exchange.getResponseBody().write(bytes); exchange.close();
            });
            mock.start();
            try {
                var checked = new ScanEngine(new SbomParser(), new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch"))).scan(sample, true);
                ok(checked.status().equals("CHECKED") && pages.get() == 2, "pagination should be fully followed");
            } finally { mock.stop(0); }
        });
        test("Migration checklist respects prerequisites and Java version", () -> {
            var plan = MigrationPlanner.forScan(offline);
            ok(plan.stream().anyMatch(step -> step.get("title").toString().contains("Java 17")), "JDK prerequisite missing");
            ok(plan.stream().anyMatch(step -> step.get("title").toString().contains("Spring Boot 2.x")), "Boot migration missing");
            ok(plan.stream().anyMatch(step -> step.get("verification").toString().contains("tests")), "verification gate missing");
            ok(offline.toMap(true).containsKey("migrationPlan"), "API should expose migration plan");
        });
        test("Remediation hints remain unverified and exclude downgrades", () -> {
            var base = new com.legacyguard.ScanModel.Vulnerability("GHSA-t1", "sample:package", "2.14.1", "https://osv.dev/vulnerability/GHSA-t1");
            var v1 = new com.legacyguard.ScanModel.Vulnerability("GHSA-t1", base.component(), base.version(), base.sourceUrl(),
                    "description", java.util.List.of(), "CRITICAL", "OSV", "", java.util.List.of("2.12.2", "2.16.0", "2.25.4", "3.0.0-rc1"), "", true, false);
            var v2 = new com.legacyguard.ScanModel.Vulnerability("GHSA-t2", base.component(), base.version(), base.sourceUrl(),
                    "description", java.util.List.of(), "HIGH", "OSV", "", java.util.List.of("2.17.1", "2.25.4", "1.9.9"), "", true, false);
            var sampleScan = new Scan(java.util.UUID.randomUUID().toString(), "remediation-test", "2026-12-16T00:00:00Z", "CHECKED", 100,
                    "", "", java.util.List.of(), java.util.List.of(v1,v2), java.util.List.of(), java.util.List.of());
            var plan = RemediationPlanner.forScan(sampleScan);
            var p = Json.object(Json.array(plan.get("plans")).get(0));
            ok("P0".equals(p.get("priority")), "priority incorrect");
            ok("2.25.4".equals(p.get("candidateHint")), "newer same-major source candidate expected");
            ok("NOT_TESTED".equals(p.get("verification")), "never claim verified fix");
            ok("COMPLETE_METADATA".equals(p.get("evidenceStatus")), "completeness is only source metadata");
            var cs = Json.array(p.get("candidates"));
            ok(cs.stream().noneMatch(o -> java.util.Set.of("2.12.2", "1.9.9", "3.0.0-rc1").contains(Json.string(Json.object(o).get("version")))), "unsafe candidate included");
            ok(Json.string(Json.object(cs.get(0)).get("changeType")).equals("MINOR"), "same-major version heuristic");
            ok(((Number)Json.object(plan.get("summary")).get("validatedRemediations")).intValue() == 0, "false validation claim");
            var csv = ReportExports.remediationsCsv(sampleScan);
            ok(csv.contains("2.25.4") && csv.contains("NOT_TESTED"), "worksheet export missing");
            var html = HtmlReport.render(sampleScan);
            ok(html.contains("2.25.4") && html.contains("NON TESTÉ"), "HTML plan missing");
            ok(!html.contains("<script>"), "no active scripts");
        });
        test("Remediation metadata missing or withdrawn prevents fake assurances", () -> {
            var v1 = new com.legacyguard.ScanModel.Vulnerability("GHSA-missing", "my:dep", "1.0", "https://osv.dev/vulnerability/GHSA-missing");
            var v2 = new com.legacyguard.ScanModel.Vulnerability("GHSA-fixed", "my:dep", "1.0", "https://osv.dev/vulnerability/GHSA-fixed",
                    "", java.util.List.of(), "HIGH", "OSV", "", java.util.List.of("1.9", "2.0"), "", true, false);
            var withdrawn = new com.legacyguard.ScanModel.Vulnerability("GHSA-withdrawn", "other:dep", "4.0", "https://osv.dev/vulnerability/GHSA-withdrawn",
                    "", java.util.List.of(), "LOW", "OSV", "", java.util.List.of("4.9"), "", true, true);
            var scan = new Scan(java.util.UUID.randomUUID().toString(), "remediation-test", "2026-12-16T00:00:00Z", "PARTIAL", null, "", "",
                    java.util.List.of(), java.util.List.of(v1,v2,withdrawn), java.util.List.of(), java.util.List.of());
            var plan = RemediationPlanner.forScan(scan);
            var plans = Json.array(plan.get("plans"));
            ok(plans.size() == 2, "distinct packages should remain distinct");
            var first = Json.object(plans.stream().filter(p -> "my:dep".equals(Json.object(p).get("component"))).findFirst().orElseThrow());
            ok("INCOMPLETE_METADATA".equals(first.get("evidenceStatus")), "missing OSV detail must be clear");
            ok("1.9".equals(first.get("candidateHint")), "same major candidate should outrank major jump");
            var other = Json.object(plans.stream().filter(p -> "other:dep".equals(Json.object(p).get("component"))).findFirst().orElseThrow());
            ok(Json.array(other.get("candidates")).isEmpty(), "withdrawn source must not propose a fix");
            ok("REVIEW".equals(other.get("priority")), "withdrawn severity is not action priority");
        });
        test("Untrusted remediation text is escaped in HTML and CSV", () -> {
            var v = new com.legacyguard.ScanModel.Vulnerability("GHSA-malicious", "bad:<img src=x onerror=alert(1)>", "1.0",
                    "https://osv.dev/vulnerability/GHSA-malicious", "", java.util.List.of(), "HIGH", "OSV", "", java.util.List.of("1.1"), "", true, false);
            var scan = new Scan(java.util.UUID.randomUUID().toString(), "test", "2026-12-16T00:00:00Z", "CHECKED", 15, "", "",
                    java.util.List.of(), java.util.List.of(v), java.util.List.of(), java.util.List.of());
            String html = HtmlReport.render(scan);
            ok(!html.contains("<img src=x"), "HTML injection through remediation component");
            ok(html.contains("&lt;img"), "escaped HTML missing");
            String csv = ReportExports.remediationsCsv(scan);
            ok(csv.contains("bad:<img") && !csv.contains("\n="), "CSV text should be quoted and not executed");
        });
        test("Candidate OSV re-query distinguishes persistent matches, zero matches and incomplete checks", () -> {
            var vulnerable = new com.legacyguard.ScanModel.Vulnerability("GHSA-existing", "org.apache.logging.log4j:log4j-core", "2.14.1",
                    "https://osv.dev/vulnerability/GHSA-existing", "Known issue", java.util.List.of(), "HIGH", "OSV", "",
                    java.util.List.of("2.25.4"), "", true, false);
            var source = new com.legacyguard.ScanModel.Component("log4j-core", "org.apache.logging.log4j", "2.14.1",
                    "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "library");
            var base = new Scan(java.util.UUID.randomUUID().toString(), "candidate-test", "2026-12-16T00:00:00Z", "CHECKED", 15,
                    "", "", java.util.List.of(source), java.util.List.of(vulnerable), java.util.List.of(), java.util.List.of());
            var mock = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            var mode = new java.util.concurrent.atomic.AtomicReference<>("match");
            var requests = new java.util.concurrent.atomic.AtomicInteger();
            mock.createContext("/v1/querybatch", exchange -> {
                requests.incrementAndGet();
                var payload = Json.object(Json.parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                var queries = Json.array(payload.get("queries"));
                ok(queries.size() == 1, "verifier must only query the selected candidate");
                var query = Json.object(queries.get(0));
                ok("2.25.4".equals(query.get("version")), "target version mismatch");
                ok("org.apache.logging.log4j:log4j-core".equals(Json.object(query.get("package")).get("name")), "target package mismatch");
                if ("error".equals(mode.get())) { exchange.sendResponseHeaders(503, -1); exchange.close(); return; }
                java.util.List<Object> hits = "match".equals(mode.get())
                        ? java.util.List.of(Map.of("id", "GHSA-existing"), Map.of("id", "GHSA-new")) : java.util.List.of();
                byte[] bytes = Json.stringify(Map.of("results", java.util.List.of(Map.of("vulns", hits)))).getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, bytes.length); exchange.getResponseBody().write(bytes); exchange.close();
            });
            mock.start();
            try {
                var verifier = new CandidateVerifier(new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch")));
                String coordinate = "org.apache.logging.log4j:log4j-core";
                var matches = verifier.verify(base, coordinate, "2.14.1", "2.25.4");
                ok("OSV_MATCHES_FOUND".equals(matches.get("verdict")), "matching advisories must block assurance");
                ok(Json.array(matches.get("originalMatchesStillPresent")).size() == 1, "old matching issue not detected");
                ok(Json.array(matches.get("otherMatchingAdvisories")).size() == 1, "new issue not detected");
                ok("NOT_TESTED".equals(matches.get("compatibility")), "compatibility never inferred from OSV");
                mode.set("empty");
                var empty = verifier.verify(base, coordinate, "2.14.1", "2.25.4");
                ok("NO_OSV_MATCHES".equals(empty.get("verdict")), "zero current OSV matches expected");
                ok(Json.array(empty.get("matchingAdvisoryIds")).isEmpty(), "no matches should be listed");
                mode.set("error");
                var incomplete = verifier.verify(base, coordinate, "2.14.1", "2.25.4");
                ok("INCONCLUSIVE".equals(incomplete.get("verdict")), "OSV unavailability cannot indicate safe target");
                // Every version the worksheet shows with a check button is accepted (computed target included).
                for (Object raw : Json.arrayOrEmpty(RemediationPlanner.forScan(base).get("plans"))) {
                    var plan = Json.object(raw);
                    for (String shown : java.util.List.of(Json.string(plan.get("minimumCommonCandidate")),
                            Json.string(Json.objectOrEmpty(plan.get("bestOnCurrentMajor")).get("version"))))
                        if (!shown.isEmpty()) verifier.verify(base, Json.string(plan.get("component")), Json.string(plan.get("currentVersion")), shown);
                }
                int sent = requests.get();
                reject(() -> verifier.verify(base, coordinate, "2.14.1", "9.9.9"));
                reject(() -> verifier.verify(base, "invalid:package", "2.14.1", "2.25.4"));
                ok(sent == requests.get(), "unapproved candidate must not trigger OSV call");
                var partial = new Scan(base.id(), base.project(), base.createdAt(), "PARTIAL", null, "", "",
                        base.components(), base.vulnerabilities(), base.recommendations(), base.warnings());
                ok("INCONCLUSIVE".equals(verifier.verify(partial, coordinate, "2.14.1", "2.25.4").get("verdict")),
                        "partial original scan cannot create valid OSV verification");
                ok(sent == requests.get(), "partial scan must not query OSV");
                var missingInventory = new Scan(base.id(), base.project(), base.createdAt(), "CHECKED", 15, "", "",
                        java.util.List.of(), base.vulnerabilities(), base.recommendations(), base.warnings());
                ok("INCONCLUSIVE".equals(verifier.verify(missingInventory, coordinate, "2.14.1", "2.25.4").get("verdict")),
                        "missing original Maven inventory cannot be guessed");
            } finally { mock.stop(0); }
        });
        test("Candidate verification REST validates JSON, candidate ownership and read-only results", () -> {
            var v = new com.legacyguard.ScanModel.Vulnerability("GHSA-one", "group:artifact", "1.0.0",
                    "https://osv.dev/vulnerability/GHSA-one", "", java.util.List.of(), "HIGH", "OSV", "",
                    java.util.List.of("1.1.0"), "", true, false);
            var c = new com.legacyguard.ScanModel.Component("artifact", "group", "1.0.0", "pkg:maven/group/artifact@1.0.0", "library");
            var scan = new Scan(java.util.UUID.randomUUID().toString(), "rest-verifier", "2026-12-16T00:00:00Z", "PARTIAL", null,
                    "", "", java.util.List.of(c), java.util.List.of(v), java.util.List.of(), java.util.List.of());
            Path dir = Files.createTempDirectory("legacyguard-verifier-");
            new ScanStore(dir).save(scan);
            try (ApiServer server = new ApiServer(0, Path.of("."), dir, engine)) {
                server.start();
                URI endpoint = URI.create("http://127.0.0.1:" + server.port() + "/api/v1/scans/" + scan.id() + "/verify-candidate");
                HttpClient client = HttpClient.newHttpClient();
                String valid = Json.stringify(Map.of("component", "group:artifact", "currentVersion", "1.0.0", "candidateVersion", "1.1.0"));
                var okResponse = client.send(AuthTestClient.builder(server,endpoint).header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(valid)).build(), HttpResponse.BodyHandlers.ofString());
                ok(okResponse.statusCode() == 200, "candidate REST status");
                ok("INCONCLUSIVE".equals(Json.object(Json.parse(okResponse.body())).get("verdict")), "partial scan must remain inconclusive");
                var invalid = client.send(AuthTestClient.builder(server,endpoint).header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(valid.replace("1.1.0", "9.9.9"))).build(), HttpResponse.BodyHandlers.ofString());
                ok(invalid.statusCode() == 400, "unapproved candidate must be HTTP 400");
                var wrongType = client.send(AuthTestClient.builder(server,endpoint).header("Content-Type", "text/plain")
                        .POST(HttpRequest.BodyPublishers.ofString(valid)).build(), HttpResponse.BodyHandlers.ofString());
                ok(wrongType.statusCode() == 415, "verification requires JSON");
                var tooLarge = client.send(AuthTestClient.builder(server,endpoint).header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("x".repeat(2050))).build(), HttpResponse.BodyHandlers.ofString());
                ok(tooLarge.statusCode() == 413, "verification request must be bounded");
                ok(new ScanStore(dir).list().size() == 1, "verification must not create or change persisted scans");
            }
        });
        test("CycloneDX declared graph classifies direct and transitive dependencies", () -> {
            String raw = Files.readString(Path.of("samples/graph-demo-sbom.json"), StandardCharsets.UTF_8);
            Scan graphScan = engine.scan(raw, false);
            var graph = DependencyGraph.forScan(graphScan);
            var summary = Json.object(graph.get("summary"));
            ok("DECLARED_GRAPH".equals(graph.get("status")), "complete topology not detected");
            ok(((Number) summary.get("directDependencies")).intValue() == 2, "direct count");
            ok(((Number) summary.get("transitiveDependencies")).intValue() == 3, "transitive count");
            ok(((Number) summary.get("coordinatesWithMultipleVersions")).intValue() == 1, "version variants");
            ok(graph.get("bomManagement").equals("NOT_DETERMINABLE_FROM_SBOM"), "BOM owner must not be guessed");
            var impact = DependencyGraph.impact(graphScan.graph(), "example:serializer", "2.1.0");
            ok(Boolean.TRUE.equals(impact.get("found")), "graph node impact missing");
            ok(Json.array(impact.get("examplePaths")).size() == 1, "example path missing");
            ok("NOT_VERIFIED".equals(impact.get("compatibility")), "graph cannot verify compatibility");
            ok(Json.stringify(graphScan.toMap(true)).contains("dependencyAnalysis"), "API graph missing");
        });
        test("History keeps the 500 newest reports by creation date, whatever the file dates (restored archives)", () -> {
            Path dir = Files.createTempDirectory("legacyguard-history-");
            ScanStore store = new ScanStore(dir);
            Scan template = engine.scan(sample, false);
            long now = System.currentTimeMillis();
            for (int i = 0; i < 501; i++) {
                var m = new java.util.LinkedHashMap<String,Object>(template.toMap(true));
                m.put("id", java.util.UUID.randomUUID().toString());
                m.put("createdAt", java.time.Instant.parse("2020-01-01T00:00:00Z").plusSeconds(i).toString());
                Scan old = Scan.fromMap(m);
                store.save(old);
                // Restored from an archive: old reports carry recent file dates.
                Files.setLastModifiedTime(dir.resolve(old.id() + ".json"), java.nio.file.attribute.FileTime.fromMillis(now + i));
            }
            var newest = new java.util.LinkedHashMap<String,Object>(template.toMap(true));
            newest.put("id", "00000000-0000-4000-8000-000000000000");   // first by name in reverse order: last kept by the old code
            newest.put("createdAt", "2026-12-20T00:00:00.5Z");
            store.save(Scan.fromMap(newest));
            Files.setLastModifiedTime(dir.resolve(newest.get("id") + ".json"), java.nio.file.attribute.FileTime.fromMillis(1_000_000L));   // file dated 1970
            var listed = store.list();
            ok(listed.size() == 500 && listed.get(0).id().equals(newest.get("id")), "newest report (by createdAt) listed first among 500");
            ok(listed.get(499).createdAt().equals(java.time.Instant.parse("2020-01-01T00:00:00Z").plusSeconds(2).toString()), "the two oldest reports are the ones left out");
            ok(ScanStore.createdAt(dir.resolve(newest.get("id") + ".json")).equals(java.time.Instant.parse("2026-12-20T00:00:00.5Z")), "date read from the report");
        });
        test("Windows console (CP850, CP1252): typographic characters written as plain ASCII, accents kept, never « ? »", () -> {
            String line = "LegacyGuard 2.2.0 — projet Gradle : C:\\démo\n[1/3] SBOM… 1.2 → 1.3 « l’analyse » ✓";
            for (String name : java.util.List.of("IBM850", "windows-1252")) {
                var cs = java.nio.charset.Charset.forName(name);
                String fitted = ConsoleText.fit(line, cs.newEncoder());
                ok(!fitted.contains("?") && cs.newEncoder().canEncode(fitted), name + " : " + fitted);
                ok(fitted.contains("démo") && fitted.contains("1.2 -> 1.3"), name + " : " + fitted);
                if (name.equals("IBM850"))   // PowerShell's usual code page: no em dash, no ellipsis (windows-1252 has both)
                    ok(fitted.contains("2.2.0 - projet") && fitted.contains("SBOM..."), name + " : " + fitted);
                var bytes = new java.io.ByteArrayOutputStream();
                var ps = ConsoleText.stream(bytes, cs);
                ps.println(line);
                ps.print((Object) "x → y");
                ps.printf("%s…%n", "z");
                String back = bytes.toString(cs);
                ok(!back.contains("?") && back.contains("x -> y") && back.contains(name.equals("IBM850") ? "z..." : "z…"), name + " stream : " + back);
            }
            ok(ConsoleText.fit(line, java.nio.charset.StandardCharsets.UTF_8.newEncoder()).equals(line), "UTF-8 untouched");
            ok(ConsoleText.fit("漢", java.nio.charset.Charset.forName("IBM850").newEncoder()).equals("?"), "no equivalent: « ? » only then");
        });
        test("Graph storage round-trip preserves relationships; legacy reports remain readable", () -> {
            var sbom = Files.readString(Path.of("samples/graph-demo-sbom.json"), StandardCharsets.UTF_8);
            Scan scan = engine.scan(sbom, false);
            Path dir = Files.createTempDirectory("legacyguard-graph-");
            ScanStore store = new ScanStore(dir);
            store.save(scan);
            var saved = store.find(scan.id()).orElseThrow();
            ok(saved.graph().relations().size() == 6, "declared edges lost on storage");
            ok("DECLARED_GRAPH".equals(DependencyGraph.forScan(saved).get("status")), "graph analysis lost on reload");
            var legacyMap = scan.toMap(true);
            legacyMap.remove("dependencyGraph");
            var legacy = Scan.fromMap(legacyMap);
            ok("UNAVAILABLE".equals(DependencyGraph.forScan(legacy).get("status")), "legacy scan must show unknown graph");
        });
        test("Missing references and missing root are explicitly incomplete, never counted direct", () -> {
            Map<String,Object> input = Json.object(Json.parse(Files.readString(Path.of("samples/graph-demo-sbom.json"))));
            var deps = Json.array(input.get("dependencies"));
            var first = (Map<String,Object>) deps.get(0);
            first.put("dependsOn", java.util.List.of("ref-a", "ref-b", "unknown-ref"));
            Scan changed = engine.scan(Json.stringify(input), false);
            var graph = DependencyGraph.forScan(changed);
            ok("PARTIAL_GRAPH".equals(graph.get("status")), "missing target should mark partial");
            ok(((Number)Json.object(graph.get("summary")).get("unresolvedRefs")).intValue() == 1,
                    "unresolved ref not counted");
            Map<String,Object> noRoot = Json.object(Json.parse(Files.readString(Path.of("samples/graph-demo-sbom.json"))));
            ((Map<String,Object>)((Map<String,Object>)noRoot.get("metadata")).get("component")).remove("bom-ref");
            var unresolved = DependencyGraph.forScan(engine.scan(Json.stringify(noRoot),false));
            ok("UNAVAILABLE".equals(unresolved.get("status")), "unknown root must not infer direct dependencies");
            ok(((Number)Json.object(unresolved.get("summary")).get("directDependencies")).intValue() == 0,
                    "unknown roots must not yield direct classification");
        });
        test("Graph traversal handles cycles and duplicate edge references", () -> {
            Map<String,Object> input = Json.object(Json.parse(Files.readString(Path.of("samples/graph-demo-sbom.json"))));
            var deps = Json.array(input.get("dependencies"));
            var a = (Map<String,Object>)deps.get(1);
            a.put("dependsOn", java.util.List.of("ref-c", "ref-d", "ref-c"));
            ((Map<String,Object>)deps.get(3)).put("dependsOn", java.util.List.of("ref-a", "ref-e"));
            var graph = DependencyGraph.forScan(engine.scan(Json.stringify(input), false));
            ok("DECLARED_GRAPH".equals(graph.get("status")), "cycle should be finite and valid");
            ok(((Number)Json.object(graph.get("summary")).get("declaredEdges")).intValue() == 7,
                    "duplicate edges must not inflate count");
        });
        test("Dependency graph REST and CSV reflect stored CycloneDX links", () -> {
            Scan scan = engine.scan(Files.readString(Path.of("samples/graph-demo-sbom.json")), false);
            Path dir = Files.createTempDirectory("legacyguard-graph-rest-");
            new ScanStore(dir).save(scan);
            try (ApiServer server = new ApiServer(0, Path.of("."), dir, engine)) {
                server.start();
                URI base = URI.create("http://127.0.0.1:" + server.port() + "/api/v1/scans/" + scan.id());
                HttpClient client = HttpClient.newHttpClient();
                var analysis = client.send(AuthTestClient.builder(server,base.resolve(base.getPath() + "/dependencies")).GET().build(),HttpResponse.BodyHandlers.ofString());
                ok(analysis.statusCode() == 200 && analysis.body().contains("DIRECT_DECLARED"), "dependency endpoint");
                var csv = client.send(AuthTestClient.builder(server,base.resolve(base.getPath() + "/dependencies.csv")).GET().build(),HttpResponse.BodyHandlers.ofString());
                ok(csv.statusCode() == 200 && csv.body().contains("TRANSITIVE_DECLARED"), "CSV graph endpoint");
                ok(csv.body().contains("UNKNOWN"), "BOM provenance cannot be inferred");
                var html = client.send(AuthTestClient.builder(server,base.resolve(base.getPath() + "/report")).GET().build(),HttpResponse.BodyHandlers.ofString());
                ok(html.statusCode() == 200 && html.body().contains("Graphe de dependances"), "HTML graph section missing");
            }
        });
        test("Graph CSV and HTML escape spreadsheet formulas and untrusted labels", () -> {
            Map<String,Object> raw = Json.object(Json.parse(Files.readString(Path.of("samples/graph-demo-sbom.json"))));
            var components = Json.array(raw.get("components"));
            ((Map<String,Object>)components.get(0)).put("group", "=HYPERLINK");
            ((Map<String,Object>)components.get(0)).put("name", "<img src=x onerror=alert(1)>");
            Scan crafted = engine.scan(Json.stringify(raw), false);
            String csv = ReportExports.dependenciesCsv(crafted);
            ok(csv.contains("\"'=HYPERLINK"), "CSV formula injection not blocked");
            String html = HtmlReport.render(crafted);
            ok(!html.contains("<img src=x onerror=alert(1)>"), "HTML injection");
            ok(html.contains("&lt;img src=x onerror=alert(1)&gt;"), "HTML should escape text");
        });
        test("Large graphs report multiple versions as inventory evidence only", () -> {
            Scan scan = engine.scan(Files.readString(Path.of("samples/graph-demo-sbom.json")), false);
            var variants = Json.array(DependencyGraph.forScan(scan).get("versionVariants"));
            ok(variants.size() == 1, "variant count incorrect");
            var item = Json.object(variants.get(0));
            ok(Json.string(item.get("interpretation")).contains("not evidence"), "do not claim a Maven conflict");
            var graph = Json.object(scan.toMap(true).get("dependencyAnalysis"));
            ok(graph.get("rootRef").equals("root-demo"), "root ref lost");
            ok(!scan.toMap(false).containsKey("dependencyAnalysis"), "list summary must remain lightweight");
        });
        System.out.println("\nAll " + passed + " checks passed.");
    }
}