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
            ok(offline.riskScore() == null, "offline risk must not be a fake zero");
            ok(offline.vulnerabilities().isEmpty(), "offline findings must be empty");
            ok(offline.warnings().stream().anyMatch(x -> x.contains("NOT checked")), "offline warning missing");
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
                var health = client.send(HttpRequest.newBuilder(base.resolve("/api/v1/health")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(health.statusCode() == 200, "health HTTP status");
                var create = client.send(HttpRequest.newBuilder(base.resolve("/api/v1/scans"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(sample)).build(), HttpResponse.BodyHandlers.ofString());
                ok(create.statusCode() == 201, "POST did not create: " + create.body());
                String id = Json.string(Json.object(Json.parse(create.body())).get("id"));
                var report = client.send(HttpRequest.newBuilder(base.resolve("/api/v1/scans/" + id + "/report")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(report.statusCode() == 200 && report.body().contains("legacy-payment-api"), "report response");
                var list = client.send(HttpRequest.newBuilder(base.resolve("/api/v1/scans")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(list.statusCode() == 200 && Json.array(Json.parse(list.body())).size() == 1, "GET scans");
                var invalid = client.send(HttpRequest.newBuilder(base.resolve("/api/v1/scans/evil-path")).GET().build(), HttpResponse.BodyHandlers.ofString());
                ok(invalid.statusCode() == 400, "invalid id must fail");
                var remove = client.send(HttpRequest.newBuilder(base.resolve("/api/v1/scans/" + id)).DELETE().build(), HttpResponse.BodyHandlers.ofString());
                ok(remove.statusCode() == 200, "delete endpoint");
                var homepage = client.send(HttpRequest.newBuilder(base).GET().build(), HttpResponse.BodyHandlers.ofString());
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
            mock.start();
            try {
                var checked = new ScanEngine(new SbomParser(), new OsvClient(URI.create("http://127.0.0.1:" + mock.getAddress().getPort() + "/v1/querybatch"))).scan(sample, true);
                ok(checked.status().equals("CHECKED"), "OSV scan not checked");
                ok(checked.vulnerabilities().size() == 1, "OSV vulnerability missing");
                ok(checked.riskScore() != null && checked.riskScore() == 15, "OSV score mismatch");
            } finally { mock.stop(0); }
        });
        System.out.println("\nAll " + passed + " checks passed.");
    }
}