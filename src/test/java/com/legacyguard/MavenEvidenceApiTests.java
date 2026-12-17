package com.legacyguard;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** End-to-end local HTTP evidence import, persistence and clean-up. */
public final class MavenEvidenceApiTests {
    private static void ok(boolean b,String m){if(!b)throw new AssertionError(m);}
    public static void main(String[] args) throws Exception {
        String sbom=Files.readString(Path.of("samples/graph-demo-sbom.json"));
        var dir=Files.createTempDirectory("maven-api-test-");
        var client=HttpClient.newHttpClient();
        try(var server=new ApiServer(0,Path.of("."),dir.resolve("scans"),new ScanEngine())) {
            server.start();
            URI base=URI.create("http://127.0.0.1:"+server.port()+"/api/v1/scans");
            var create=client.send(AuthTestClient.builder(server,base).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(sbom)).build(),HttpResponse.BodyHandlers.ofString());
            ok(create.statusCode()==201,"create scan status");
            String id=Json.string(Json.object(Json.parse(create.body())).get("id"));
            URI evidence=URI.create(base+"/"+id+"/maven-evidence");
            var before=client.send(AuthTestClient.builder(server,evidence).GET().build(),HttpResponse.BodyHandlers.ofString());
            ok(before.statusCode()==200 && before.body().contains("NOT_IMPORTED"),"initial evidence status");
            Map<String,Object> tree=Map.of("groupId","example","artifactId","graph-demo","version","1.0",
                    "children",java.util.List.of(Map.of("groupId","org.acme","artifactId","core","version","1.0","children",java.util.List.of())));
            var upload=client.send(AuthTestClient.builder(server,evidence).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(Json.stringify(Map.of("dependencyTree",tree)))).build(),HttpResponse.BodyHandlers.ofString());
            ok(upload.statusCode()==200 && upload.body().contains("TREE_ONLY"),"Maven import response "+upload.body());
            var reconciliation=Json.object(Json.object(Json.parse(upload.body())).get("inventoryReconciliation"));
            ok("GAPS_FOUND".equals(reconciliation.get("status")),"V1.5 must report missing Maven dependencies");
            ok(!Boolean.TRUE.equals(reconciliation.get("verified")),"V1.5 cannot attest Maven build provenance");
            var saved=client.send(AuthTestClient.builder(server,evidence).GET().build(),HttpResponse.BodyHandlers.ofString());
            ok(saved.statusCode()==200 && saved.body().contains("TREE_ONLY"),"Maven evidence persistence");
            ok(saved.body().contains("inventoryReconciliation") && saved.body().contains("GAPS_FOUND"),
                    "derived reconciliation must survive local storage without raw POM");
            Map<String,Object> foreignTree=Map.of("groupId","other","artifactId","another-project","version","1.0",
                    "children",java.util.List.of(Map.of("groupId","org.acme","artifactId","core","version","1.0","children",java.util.List.of())));
            var blocked=client.send(AuthTestClient.builder(server,evidence).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(Json.stringify(Map.of("dependencyTree",foreignTree)))).build(),
                    HttpResponse.BodyHandlers.ofString());
            ok(blocked.statusCode()==400 && blocked.body().contains("confirmation explicite"),
                    "cross-project Maven import must be blocked by API");
            var unchanged=client.send(AuthTestClient.builder(server,evidence).GET().build(),HttpResponse.BodyHandlers.ofString());
            ok(unchanged.body().contains("graph-demo") && !unchanged.body().contains("another-project"),
                    "rejected evidence must not overwrite previously stored evidence");
            var accepted=client.send(AuthTestClient.builder(server,evidence).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(Json.stringify(Map.of(
                            "dependencyTree",foreignTree,"acknowledgeProjectMismatch",true,
                            "projectMismatchReason","Cas multi-module vérifié manuellement dans le même dépôt.",
                            "declaredGitCommit","abcdef1234567890")))).build(),HttpResponse.BodyHandlers.ofString());
            ok(accepted.statusCode()==200 && accepted.body().contains("another-project"),
                    "explicit cross-module import must be possible with a reason");
            var trace=Json.object(Json.object(Json.parse(accepted.body())).get("importTrace"));
            ok(Boolean.TRUE.equals(trace.get("crossModuleAcknowledged"))
                    && "abcdef1234567890".equals(trace.get("declaredGitCommit")),
                    "import trace must retain explicit human context");
            ok(!Boolean.TRUE.equals(trace.get("artifactOriginVerified")),
                    "trace must not claim verified source provenance");
            var wrongInput=client.send(AuthTestClient.builder(server,evidence).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(Json.stringify(Map.of(
                            "dependencyTree",Json.parse(sbom))))).build(),HttpResponse.BodyHandlers.ofString());
            ok(wrongInput.statusCode()==400 && wrongInput.body().contains("CycloneDX"),
                    "SBOM uploaded as Maven tree must return an explicit 400 error");
            var afterWrongInput=client.send(AuthTestClient.builder(server,evidence).GET().build(),HttpResponse.BodyHandlers.ofString());
            ok(afterWrongInput.body().contains("another-project"),
                    "wrongly selected SBOM must not overwrite previously saved Maven evidence");
            var bad=client.send(AuthTestClient.builder(server,evidence).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"dependencyTree\":{}}" )).build(),HttpResponse.BodyHandlers.ofString());
            ok(bad.statusCode()==400,"invalid tree must be rejected");
            var stillSaved=client.send(AuthTestClient.builder(server,evidence).GET().build(),HttpResponse.BodyHandlers.ofString());
            ok(stillSaved.body().contains("TREE_ONLY"),"failed upload must not clobber valid evidence");
            var delete=client.send(AuthTestClient.builder(server,URI.create(base+"/"+id)).DELETE().build(),HttpResponse.BodyHandlers.ofString());
            ok(delete.statusCode()==200,"delete scan");
            ok(Files.list(dir.resolve("maven-evidence")).findAny().isEmpty(),"evidence should be removed with scan");
        }
        System.out.println("PASS Maven evidence API upload/read/reject/delete");
    }
}