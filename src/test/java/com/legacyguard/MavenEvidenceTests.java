package com.legacyguard;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public final class MavenEvidenceTests {
    private static int passed=0;
    private static void ok(boolean b,String m){if(!b)throw new AssertionError(m);}
    private static void test(String name,Runnable r){r.run();passed++;System.out.println("PASS "+name);}
    private static void reject(Runnable r){try{r.run();throw new AssertionError("Expected invalid input");}catch(IllegalArgumentException expected){}}
    private static Map<String,Object> sampleScan() {
        return Map.of("project","petclinic", "components",List.of(
            Map.of("group","org.springframework.boot","name","spring-boot","version","3.5.0"),
            Map.of("group","com.fasterxml.jackson.core","name","jackson-databind","version","2.19.0"),
            Map.of("group","other","name","sbom-only","version","1.0")));
    }
    private static final String TREE="""
       {"groupId":"example","artifactId":"petclinic","version":"1.0","children":[
         {"groupId":"org.springframework.boot","artifactId":"spring-boot","version":"3.5.0","scope":"compile","children":[
           {"groupId":"com.fasterxml.jackson.core","artifactId":"jackson-databind","version":"2.18.0","scope":"runtime","children":[]}]},
         {"groupId":"example","artifactId":"extra","version":"1.0","scope":"test","children":[]}]}
       """;
    private static final String POM="""
       <project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><dependencyManagement><dependencies>
         <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot</artifactId><version>3.5.0</version></dependency>
         <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.19.0</version></dependency>
       </dependencies></dependencyManagement><dependencies>
         <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot</artifactId></dependency>
       </dependencies></project>
       """;
    public static void main(String[] args) throws Exception {
        test("Resolve actual Maven tree and compare to SBOM",()->{
            var r=MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Json.parse(TREE),"effectivePom",POM));
            var stats=Json.object(r.get("summary"));
            ok("TREE_AND_EFFECTIVE_POM".equals(r.get("status")),"status");
            ok(stats.get("direct").equals(2) && stats.get("transitive").equals(1),"depth classification");
            ok(stats.get("matchedSbom").equals(1),"exact match");
            ok(stats.get("versionMismatches").equals(1),"version mismatch");
            ok(stats.get("missingFromSbom").equals(1),"missing SBOM dependency");
            ok(stats.get("sbomEntriesNotMatchedInTree").equals(2),"SBOM only versions");
            ok(stats.get("managedVersionDifferences").equals(1),"override warning");
            ok(!Boolean.TRUE.equals(r.get("verifiedCompatibility")),"never claim compatibility");
        });
        test("Tree-only still reconciles with limited evidence",()->{
            var r=MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Json.parse(TREE)));
            ok("TREE_ONLY".equals(r.get("status")),"tree-only status");
            ok(Json.object(r.get("summary")).get("effectivePomManagedCoordinates").equals(0),"no invented BOM");
        });
        test("Reject DTD and external entity content",()->{
            String evil="<!DOCTYPE project [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><project><name>&xxe;</name></project>";
            reject(()->MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Json.parse(TREE),"effectivePom",evil)));
        });
        test("Reject malformed tree and excessive depth",()->{
            reject(()->MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Map.of("children",List.of()))));
            reject(()->MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Map.of("groupId","g","artifactId","a","children",List.of(Map.of("groupId","g","artifactId","x"))))));
        });
        test("Maven evidence store never persists raw POM",()->{
            try {
                var dir=Files.createTempDirectory("maven-evidence-");
                var store=new MavenEvidenceStore(dir);
                String id=UUID.randomUUID().toString();
                var result=MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Json.parse(TREE),"effectivePom",POM));
                store.save(id,result);
                ok(store.find(id).isPresent(),"not saved");
                String serialized=Files.readString(dir.resolve(id+".json"));
                ok(!serialized.contains("<project"),"raw effective-pom should not be stored");
                store.delete(id);
                ok(store.find(id).isEmpty(),"failed to delete");
                reject(()->{try{store.find("../../bad");}catch(java.io.IOException e){throw new RuntimeException(e);}});
            }catch(java.io.IOException e){throw new RuntimeException(e);}
        });
        test("V0.6 shipped graph-demo Maven evidence fixtures",()->{
            try {
                var demo=Json.object(Json.parse(Files.readString(Path.of("samples/graph-demo-sbom.json"))));
                var tree=Json.parse(Files.readString(Path.of("samples/maven-demo-tree.json")));
                var pom=Files.readString(Path.of("samples/maven-demo-effective-pom.xml"));
                var result=MavenEvidence.analyze(Map.of("project","graph-demo","components",demo.get("components")),
                        Map.of("dependencyTree",tree,"effectivePom",pom));
                var stats=Json.object(result.get("summary"));
                ok(stats.get("uniqueResolvedEntries").equals(5),"fixture dependency count");
                ok(stats.get("matchedSbom").equals(3),"fixture matched count");
                ok(stats.get("versionMismatches").equals(1),"fixture version mismatch");
                ok(stats.get("missingFromSbom").equals(1),"fixture missing SBOM");
                ok(stats.get("managedVersionDifferences").equals(1),"fixture management override");
            } catch(java.io.IOException e) { throw new RuntimeException(e); }
        });
        System.out.println("MAVEN_EVIDENCE_TESTS="+passed);
    }
}