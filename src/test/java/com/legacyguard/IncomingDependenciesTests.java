package com.legacyguard;

import com.legacyguard.ScanModel.AffectedRange;
import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.ReleaseEvidence;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.TargetEvidence;
import com.legacyguard.ScanModel.Vulnerability;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Dependencies brought in by proposed versions, against a fake Maven Central and a fake OSV. No network. */
public final class IncomingDependenciesTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static String pom(String gav, String parent, String body) {
        String[] p = gav.split(":");
        return "<project><modelVersion>4.0.0</modelVersion>" + (parent.isEmpty() ? "" : parent)
                + "<groupId>" + p[0] + "</groupId><artifactId>" + p[1] + "</artifactId><version>" + p[2] + "</version>" + body + "</project>";
    }

    private static String dep(String ga, String version, String extra) {
        String[] p = ga.split(":");
        return "<dependency><groupId>" + p[0] + "</groupId><artifactId>" + p[1] + "</artifactId>"
                + (version.isEmpty() ? "" : "<version>" + version + "</version>") + extra + "</dependency>";
    }

    /** Published POMs of the fake repository. */
    static Map<String,String> repository() {
        Map<String,String> poms = new LinkedHashMap<>();
        poms.put("org.apache.commons:commons-text:1.9", pom("org.apache.commons:commons-text:1.9", "",
                "<dependencies>" + dep("org.apache.commons:commons-lang3", "3.11", "") + "</dependencies>"));
        poms.put("org.apache.commons:commons-text:1.10.0", pom("org.apache.commons:commons-text:1.10.0",
                "<parent><groupId>org.apache.commons</groupId><artifactId>commons-parent</artifactId><version>54</version></parent>",
                "<properties><commons.lang.version>3.12.0</commons.lang.version></properties><dependencies>"
                        + dep("org.apache.commons:commons-lang3", "${commons.lang.version}", "")
                        + dep("com.acme:new-x", "", "")                               // version from the parent's management
                        + dep("com.acme:new-y", "", "")                               // version from a BOM imported by the parent
                        + dep("com.acme:testlib", "", "")                             // scope "test" set by the parent's management
                        + dep("com.acme:optional-z", "1.0", "<optional>true</optional>")
                        + dep("com.acme:provided-p", "1.0", "<scope>provided</scope>")
                        + dep("com.acme:excluded-w", "1.0", "")                       // excluded by the nearest consumer
                        + "</dependencies>"));
        poms.put("org.apache.commons:commons-parent:54", pom("org.apache.commons:commons-parent:54", "",
                "<properties><new-x.version>3.1</new-x.version><commons.lang.version>3.0</commons.lang.version></properties>"
                        + "<dependencyManagement><dependencies>"
                        + dep("com.acme:new-x", "${new-x.version}", "")
                        + dep("com.acme:testlib", "1.0", "<scope>test</scope>")
                        + dep("com.acme:bom", "1", "<type>pom</type><scope>import</scope>")
                        + "</dependencies></dependencyManagement>"));
        poms.put("com.acme:bom:1", pom("com.acme:bom:1", "", "<dependencyManagement><dependencies>"
                + dep("com.acme:new-y", "7.0", "") + "</dependencies></dependencyManagement>"));
        poms.put("com.acme:new-x:3.1", pom("com.acme:new-x:3.1", "", "<dependencies>" + dep("com.acme:new-deep", "1.0", "") + "</dependencies>"));
        poms.put("com.acme:new-y:7.0", pom("com.acme:new-y:7.0", "", ""));
        poms.put("com.acme:new-deep:1.0", pom("com.acme:new-deep:1.0", "", ""));
        String exclusion = "<exclusions><exclusion><groupId>com.acme</groupId><artifactId>excluded-w</artifactId></exclusion></exclusions>";
        poms.put("com.acme:starter:1.0", pom("com.acme:starter:1.0", "",
                "<dependencies>" + dep("org.apache.commons:commons-text", "1.9", exclusion) + "</dependencies>"));
        poms.put("com.acme:other:1.0", pom("com.acme:other:1.0", "",
                "<dependencies>" + dep("org.apache.commons:commons-text", "1.9", "") + "</dependencies>"));
        return poms;
    }

    private static void send(HttpExchange e, int status, String body) throws java.io.IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        e.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) e.getResponseBody().write(bytes);
        e.close();
    }

    /** The application depends on starter (excludes excluded-w on commons-text) then other (no exclusion), same depth. */
    static Scan scan() { return scan(true); }

    static Scan scan(boolean starterFirst) {
        var components = List.of(new Component("commons-text", "org.apache.commons", "1.9", "pkg:maven/org.apache.commons/commons-text@1.9", "library"),
                new Component("commons-lang3", "org.apache.commons", "3.11", "pkg:maven/org.apache.commons/commons-lang3@3.11", "library"),
                new Component("starter", "com.acme", "1.0", "pkg:maven/com.acme/starter@1.0", "library"),
                new Component("other", "com.acme", "1.0", "pkg:maven/com.acme/other@1.0", "library"));
        var vulns = List.of(new Vulnerability("GHSA-text", "org.apache.commons:commons-text", "1.9", "https://osv.dev/vulnerability/GHSA-text", "s",
                List.of(), "HIGH", "OSV", "", List.of("1.10.0"), "", true, false, List.of(new AffectedRange("0", "1.10.0", ""))));
        var releases = new ReleaseEvidence(true, "2026-12-19T00:00:00Z", Map.of("org.apache.commons:commons-text", List.of("1.9", "1.10.0")));
        var graph = new DependencyGraph.Data(true, "app", List.of(
                new DependencyGraph.Node("app", "com.acme:app", "1", "application"),
                new DependencyGraph.Node("starter", "com.acme:starter", "1.0", "library"),
                new DependencyGraph.Node("other", "com.acme:other", "1.0", "library"),
                new DependencyGraph.Node("text", "org.apache.commons:commons-text", "1.9", "library"),
                new DependencyGraph.Node("lang", "org.apache.commons:commons-lang3", "3.11", "library")),
                List.of(new DependencyGraph.Relation("app", starterFirst ? List.of("starter", "other") : List.of("other", "starter")),
                        new DependencyGraph.Relation("starter", List.of("text")),
                        new DependencyGraph.Relation("other", List.of("text")),
                        new DependencyGraph.Relation("text", List.of("lang"))));
        var base = new Scan("77777777-7777-4777-8777-777777777777", "app", "2026-12-19T00:00:00Z", "CHECKED", 20, "", "",
                components, vulns, List.of(), List.of(), graph, ScanModel.OsvCoverage.unavailable(),
                ScanModel.OsvDiagnostics.unavailable(), ScanModel.KevEvidence.unavailable(), ScanModel.EpssEvidence.unavailable(),
                releases, ScanModel.BootEvidence.unavailable());
        return base.withTargetEvidence(new TargetEvidence(true, "2026-12-19T00:00:00Z",
                List.of("org.apache.commons:commons-text@1.10.0"), List.of()));
    }

    public static void main(String[] args) throws Exception {
        Map<String,String> poms = repository();
        List<String> osvQueries = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/maven2/", e -> {
            String[] parts = e.getRequestURI().getPath().substring("/maven2/".length()).split("/");
            String key = null;
            if (parts.length >= 4 && parts[parts.length - 1].endsWith(".pom")) {
                String version = parts[parts.length - 2], artifact = parts[parts.length - 3];
                String group = String.join(".", java.util.Arrays.copyOfRange(parts, 0, parts.length - 3));
                key = group + ":" + artifact + ":" + version;
            }
            String body = key == null ? null : poms.get(key);
            send(e, body == null ? 404 : 200, body == null ? "" : body);
        });
        server.createContext("/v1/querybatch", e -> {
            var input = Json.object(Json.parse(new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            List<Object> rows = new ArrayList<>();
            for (Object query : Json.array(input.get("queries"))) {
                var q = Json.object(query);
                String name = Json.string(Json.object(q.get("package")).get("name")), version = Json.string(q.get("version"));
                osvQueries.add(name + "@" + version);
                String id = name.equals("com.acme:new-y") && version.equals("7.0") ? "GHSA-new-y"
                        : name.equals("org.apache.commons:commons-lang3") && version.equals("3.12.0") ? "GHSA-lang" : null;
                rows.add(id == null ? Map.of() : Map.of("vulns", List.of(Map.of("id", id))));
            }
            send(e, 200, Json.stringify(Map.of("results", rows)));
        });
        server.createContext("/v1/vulns/GHSA-lang", e -> send(e, 200, Json.stringify(Map.of("id", "GHSA-lang",
                "affected", List.of(Map.of("package", Map.of("ecosystem", "Maven", "name", "org.apache.commons:commons-lang3"),
                        "ranges", List.of(Map.of("type", "ECOSYSTEM", "events", List.of(Map.of("introduced", "3.12.0"), Map.of("fixed", "3.13.0"))))))))));
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            var central = new MavenCentralClient(URI.create(base + "/maven2/"), Clock.systemUTC());
            var osv = new OsvClient(URI.create(base + "/v1/querybatch"));
            Scan checked = IncomingDependencies.check(scan(), central, osv);
            var evidence = checked.targetEvidence();
            Map<String,String> incoming = new LinkedHashMap<>();
            for (var i : evidence.incoming()) incoming.put(i.coordinate() + "@" + i.version(), i.via() + " " + i.advisoryIds());
            ok(incoming.keySet().equals(java.util.Set.of("com.acme:new-x@3.1", "com.acme:new-y@7.0", "com.acme:new-deep@1.0")),
                    "managed version, imported BOM and second level found; test, optional, provided and excluded left out: " + incoming);
            ok(incoming.get("com.acme:new-y@7.0").equals("org.apache.commons:commons-text@1.10.0 [GHSA-new-y]"),
                    "each new artifact keeps the version that brings it and its OSV advisories: " + incoming);
            ok(evidence.incomingChecked() && evidence.incomingComplete(), "complete analysis");
            ok("3.12.0".equals(evidence.shiftedIn("compatible").get("org.apache.commons:commons-lang3")),
                    "a present artifact follows the version its nearest consumer now declares (child property wins): " + evidence.shifted());
            ok(evidence.probed("org.apache.commons:commons-lang3", "3.12.0")
                    && evidence.advisories().stream().anyMatch(v -> v.id().equals("GHSA-lang") && v.affectedRanges().stream().anyMatch(r -> r.contains("3.12.0"))),
                    "the shifted version is itself checked on OSV, with its ranges");
            ok(!osvQueries.contains("com.acme:excluded-w@1.0") && !osvQueries.contains("com.acme:testlib@1.0"), "excluded artifacts never queried: " + osvQueries);

            var block = Json.object(OverrideSnippets.forScan(checked).get("compatible"));
            var ids = Json.array(block.get("predictedAdvisoryIds")).stream().map(Json::string).toList();
            ok(ids.contains("GHSA-new-y") && ids.contains("GHSA-lang") && !ids.contains("GHSA-text"),
                    "the estimate counts the advisories of new and shifted artifacts, not the fixed one: " + ids);
            ok(Json.array(block.get("incoming")).size() == 3 && Json.array(block.get("shifted")).size() == 1, "block lists incoming and shifted artifacts");
            ok(Scan.fromMap(checked.toMap(true)).targetEvidence().equals(evidence), "incoming and shifted versions survive persistence");
            String report = HtmlReport.render(checked);
            ok(report.contains("Nouvelles dépendances apportées") && report.contains("com.acme:new-y 7.0, apportée par org.apache.commons:commons-text 1.10.0 — 1 avis : GHSA-new-y")
                    && report.contains("org.apache.commons:commons-lang3 3.11 → 3.12.0"), "printable report lists incoming and shifted artifacts");
            String body = GitHubPullRequest.body(checked, Map.of("changes", List.of(), "notes", List.of(), "incoming", block.get("incoming"),
                    "shifted", block.get("shifted"), "predictedAdvisoriesAfter", block.get("predictedAdvisoriesAfter"), "distinctAdvisories", 1), List.of(), "bloc compatible");
            ok(body.contains("### Nouvelles dépendances apportées par ces versions") && body.contains("- `com.acme:new-y 7.0`, apportée par org.apache.commons:commons-text 1.10.0 — **1 avis** : GHSA-new-y")
                    && body.contains("### Versions déplacées par effet de bord"), "pull request description lists them too:\n" + body);

            // Same depth, other declared first: Maven keeps its path, which has no exclusion.
            Scan reversed = IncomingDependencies.check(scan(false), new MavenCentralClient(URI.create(base + "/maven2/"), Clock.systemUTC()), osv);
            ok(reversed.targetEvidence().incoming().stream().anyMatch(i -> i.coordinate().equals("com.acme:excluded-w")),
                    "nearest then first declared: with the non-excluding consumer first, excluded-w comes in");

            // A missing POM makes the list explicitly incomplete, never silently short.
            poms.remove("com.acme:bom:1");
            Scan partial = IncomingDependencies.check(scan(), new MavenCentralClient(URI.create(base + "/maven2/"), Clock.systemUTC()), osv);
            ok(!partial.targetEvidence().incomingComplete(), "an unreadable imported BOM marks the analysis incomplete");
            ok(partial.targetEvidence().incoming().stream().noneMatch(i -> i.coordinate().equals("com.acme:new-y")),
                    "a version that cannot be resolved is never guessed");
        } finally {
            server.stop(0);
        }
        // Offline or without target evidence: nothing is read.
        ok(IncomingDependencies.check(scan(), MavenCentralClient.disabled(), new OsvClient()).targetEvidence().incoming().isEmpty(), "disabled client");
        System.out.println("PASS: incoming dependencies (parent management, imported BOM, scope, optional, nearest exclusions, depth 2), shifted versions, OSV, estimate");
    }
}
