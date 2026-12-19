package com.legacyguard;

import com.legacyguard.ScanModel.AffectedRange;
import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.ReleaseEvidence;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.TargetEvidence;
import com.legacyguard.ScanModel.Vulnerability;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

/** Target versions are themselves checked on OSV (local fake OSV server, no public network). */
public final class TargetVerifierTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static Map<String,Object> detail(String id, String introduced, String fixed) {
        return Map.of("id", id, "summary", "s", "affected", List.of(Map.of(
                "package", Map.of("ecosystem", "Maven", "name", "org.example:lib"),
                "ranges", List.of(Map.of("type", "ECOSYSTEM", "events", List.of(Map.of("introduced", introduced), Map.of("fixed", fixed)))))));
    }

    private static Scan base() {
        var installed = new Vulnerability("GHSA-a", "org.example:lib", "1.0", "https://osv.dev/vulnerability/GHSA-a", "s",
                List.of(), "HIGH", "OSV", "", List.of("1.2"), "", true, false, List.of(new AffectedRange("0", "1.2", "")));
        return new Scan("77777777-7777-4777-8777-777777777777", "targets", "2026-12-19T00:00:00Z", "CHECKED", 30, "", "",
                List.of(new Component("lib", "org.example", "1.0", "pkg:maven/org.example/lib@1.0", "library")),
                List.of(installed), List.of(), List.of(), DependencyGraph.Data.empty(),
                ScanModel.OsvCoverage.unavailable(), ScanModel.OsvDiagnostics.unavailable(), ScanModel.KevEvidence.unavailable(),
                ScanModel.EpssEvidence.unavailable(),
                new ReleaseEvidence(true, "2026-12-19T00:00:00Z", Map.of("org.example:lib", List.of("1.0", "1.2", "1.3"))),
                ScanModel.BootEvidence.unavailable());
    }

    @SuppressWarnings("unchecked")
    private static String target(Scan scan) {
        var plans = (List<Map<String,Object>>) RemediationPlanner.forScan(scan).get("plans");
        return Json.string(plans.get(0).get("minimumCommonCandidate"));
    }

    public static void main(String[] args) throws Exception {
        List<String> queried = new CopyOnWriteArrayList<>();
        AtomicBoolean down = new AtomicBoolean(false);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/querybatch", e -> {
            if (down.get()) { e.sendResponseHeaders(503, -1); e.close(); return; }
            var body = Json.object(Json.parse(new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            List<Object> results = new ArrayList<>();
            for (Object q : Json.array(body.get("queries"))) {
                var query = Json.object(q);
                String version = Json.string(query.get("version"));
                queried.add(Json.string(Json.object(query.get("package")).get("name")) + "@" + version);
                // 1.2 looks clear from the installed advisory, but has its own advisory GHSA-b.
                results.add("1.2".equals(version) ? Map.of("vulns", List.of(Map.of("id", "GHSA-b"))) : Map.of());
            }
            byte[] bytes = Json.stringify(Map.of("results", results)).getBytes(StandardCharsets.UTF_8);
            e.sendResponseHeaders(200, bytes.length);
            e.getResponseBody().write(bytes);
            e.close();
        });
        server.createContext("/v1/vulns/", e -> {
            String id = e.getRequestURI().getPath().substring("/v1/vulns/".length());
            byte[] bytes = Json.stringify(detail(id, "1.2", "1.3")).getBytes(StandardCharsets.UTF_8);
            e.sendResponseHeaders(200, bytes.length);
            e.getResponseBody().write(bytes);
            e.close();
        });
        server.start();
        try {
            var osv = new OsvClient(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/v1/querybatch"));
            ok("1.2".equals(target(base())), "without verification the target is 1.2");
            Scan verified = TargetVerifier.verify(base(), osv);
            TargetEvidence evidence = verified.targetEvidence();
            ok(evidence.available() && evidence.probed("org.example:lib", "1.2"), "1.2 was checked on OSV: " + evidence.probed());
            ok(evidence.advisories().stream().anyMatch(v -> v.id().equals("GHSA-b") && v.affectedRanges().get(0).contains("1.2")),
                    "advisory found on the target, with its OSV ranges");
            ok("1.3".equals(target(verified)), "1.2 is ruled out, 1.3 proposed: " + target(verified));
            ok(evidence.probed("org.example:lib", "1.3"), "second round checks the new target 1.3: " + evidence.probed());
            ok(queried.stream().noneMatch(q -> q.endsWith("@1.0")), "installed versions are not queried again: " + queried);
            @SuppressWarnings("unchecked") var plans = (List<Map<String,Object>>) RemediationPlanner.forScan(verified).get("plans");
            ok(Boolean.TRUE.equals(plans.get(0).get("targetCheckedOnOsv")), "target marked as checked on OSV");
            ok(TargetEvidence.fromMap(evidence.toMap()).equals(evidence), "target evidence survives persistence");

            down.set(true);
            Scan unreachable = TargetVerifier.verify(base(), osv);
            ok(!unreachable.targetEvidence().available() && "1.2".equals(target(unreachable)),
                    "OSV unreachable: unchanged result, targets stay 'not checked on OSV'");
            ok(!Boolean.TRUE.equals(((List<Map<String,Object>>) RemediationPlanner.forScan(unreachable).get("plans")).get(0).get("targetCheckedOnOsv")),
                    "not marked as checked when OSV was unreachable");
            System.out.println("PASS: targets checked on OSV, vulnerable target ruled out, rounds, persistence, OSV outage");
        } finally {
            server.stop(0);
        }
    }
}
