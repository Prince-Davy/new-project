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
        test("Wrong SBOM or wrapped JSON produces actionable Maven import errors",()->{
            var sbom=Map.<String,Object>of("bomFormat","CycloneDX","components",List.of());
            try {
                MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",sbom));
                throw new AssertionError("CycloneDX should not be accepted as Maven dependency tree");
            } catch (IllegalArgumentException ex) {
                ok(ex.getMessage().contains("CycloneDX") && ex.getMessage().contains("maven-demo-tree.json"),
                        "SBOM error must indicate the correct Maven example");
            }
            try {
                MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Map.of("dependencyTree",Json.parse(TREE))));
                throw new AssertionError("Wrapped JSON should not silently be treated as a Maven tree");
            } catch (IllegalArgumentException ex) {
                ok(ex.getMessage().contains("encapsulé"), "wrapped JSON must explain how to fix the format");
            }
            try {
                MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Map.of("groupId","example","children",List.of())));
                throw new AssertionError("Missing artifactId should be rejected");
            } catch (IllegalArgumentException ex) {
                ok(ex.getMessage().contains("artifactId") && ex.getMessage().contains("racine"),
                        "missing root field must be named");
            }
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
        test("V1.5 sees both missing resolved dependencies and SBOM-only versions",()->{
            var analysis=MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Json.parse(TREE),"effectivePom",POM));
            var audit=Json.object(analysis.get("inventoryReconciliation"));
            var stats=Json.object(audit.get("summary"));
            ok("GAPS_FOUND".equals(audit.get("status")),"gaps must be visible");
            ok(stats.get("resolvedTreeEntries").equals(3),"three resolved packages");
            ok(stats.get("exactMatches").equals(1),"one exact package");
            ok(stats.get("versionDrifts").equals(1),"one drift");
            ok(stats.get("treeMissingFromSbom").equals(1),"one Maven-only entry");
            ok(stats.get("sbomOnlyEntries").equals(2),"two SBOM versions not found in tree");
            ok(!Boolean.TRUE.equals(audit.get("verified")),"comparison cannot attest build provenance");
            var context=Json.object(audit.get("context"));
            ok("MATCH".equals(context.get("projectNameConsistency")),"same apparent module name");
            ok(!Boolean.TRUE.equals(context.get("sameRevisionVerified")),"no SHA proof in supplied artifacts");
        });
        test("V1.5 reports observed alignment without claiming validated build or security",()->{
            var scan=Map.<String,Object>of("project","app","components",List.of(
                    Map.of("group","example","name","lib","version","1.0",
                            "purl","pkg:maven/example/lib@1.0")));
            var tree=Map.of("groupId","example","artifactId","app","version","1",
                    "children",List.of(Map.of("groupId","example","artifactId","lib",
                            "version","1.0","scope","compile","children",List.of())));
            var audit=Json.object(MavenEvidence.analyze(scan,Map.of("dependencyTree",tree)).get("inventoryReconciliation"));
            ok("NO_GAPS_OBSERVED".equals(audit.get("status")),"exact matching files should show no observed gaps");
            ok(Json.array(audit.get("issues")).isEmpty(),"no issues expected");
            var context=Json.object(audit.get("context"));
            ok(!Boolean.TRUE.equals(context.get("buildProvenanceAttested")),"user files cannot attest provenance");
            ok(!Boolean.TRUE.equals(context.get("sameModuleProfilesScopesVerified")),"scope is not verified");
            scan=Map.<String,Object>of("project","other-module","components",
                    List.of(Map.of("group","example","name","lib","version","1.0","purl","pkg:maven/example/lib@1.0")));
            var mismatchScan=scan;
            reject(()->MavenEvidence.analyze(mismatchScan,Map.of("dependencyTree",tree)));
            reject(()->MavenEvidence.analyze(mismatchScan,Map.of("dependencyTree",tree,
                    "acknowledgeProjectMismatch",true,"projectMismatchReason","too short")));
            var authorized=MavenEvidence.analyze(scan,Map.of("dependencyTree",tree,
                    "acknowledgeProjectMismatch",true,
                    "projectMismatchReason","Sous-module Maven sélectionné manuellement pour comparaison."));
            audit=Json.object(authorized.get("inventoryReconciliation"));
            var recorded=Json.object(authorized.get("importTrace"));
            ok(Boolean.TRUE.equals(recorded.get("crossModuleAcknowledged")),"explicit mismatch acceptance must be recorded");
            ok(!Boolean.TRUE.equals(recorded.get("artifactOriginVerified")),"acceptance cannot attest provenance");
            ok("CONTEXT_REVIEW".equals(audit.get("status")),"different root identity needs context review");
            ok("REVIEW".equals(Json.object(audit.get("context")).get("projectNameConsistency")),"root mismatch must be explicit");
        });
        test("V1.6 records local artifact fingerprints but never claims verified Git origin",()->{
            var input=Map.<String,Object>of("dependencyTree",Json.parse(TREE),
                    "effectivePom",POM,"declaredGitCommit","abcdef1234567890");
            var result=MavenEvidence.analyze(sampleScan(),input);
            var trace=Json.object(result.get("importTrace"));
            ok("NAME_MATCH".equals(trace.get("projectIdentity")),"names match only, not provenance");
            ok("abcdef1234567890".equals(trace.get("declaredGitCommit")),"operator Git SHA retained as declaration");
            ok(!Boolean.TRUE.equals(trace.get("declaredGitCommitVerified")),"declared SHA not independently verified");
            ok(!Boolean.TRUE.equals(trace.get("sameRevisionVerified")),"same revision unverified");
            ok(Json.string(trace.get("dependencyTreeContentSha256")).matches("[a-f0-9]{64}"),
                    "tree content fingerprint must be SHA-256");
            ok(Json.string(trace.get("effectivePomTextSha256")).matches("[a-f0-9]{64}"),
                    "POM text fingerprint must be SHA-256");
            var second=MavenEvidence.analyze(sampleScan(),input);
            ok(trace.get("dependencyTreeContentSha256").equals(Json.object(second.get("importTrace")).get("dependencyTreeContentSha256")),
                    "same submitted data must keep stable content fingerprint");
            reject(()->MavenEvidence.analyze(sampleScan(),Map.of("dependencyTree",Json.parse(TREE),
                    "declaredGitCommit","this-is-not-a-commit")));
        });
        test("V1.5 excludes non-Maven SBOM entries from Maven inventory comparison",()->{
            var scan=Map.<String,Object>of("project","app","components",List.of(
                    Map.of("group","example","name","lib","version","1.0","purl","pkg:maven/example/lib@1.0"),
                    Map.of("group","example","name","py-lib","version","9.0","purl","pkg:pypi/py-lib@9.0"),
                    Map.of("group","example","name","unknown-lib","version","1.0"),
                    Map.of("name","no-group","version","1.0"),
                    Map.of("group","example","name","no-version","version","")));
            var tree=Map.of("groupId","example","artifactId","app","version","1",
                    "children",List.of(Map.of("groupId","example","artifactId","lib",
                            "version","1.0","scope","test","children",List.of())));
            var audit=Json.object(MavenEvidence.analyze(scan,Map.of("dependencyTree",tree)).get("inventoryReconciliation"));
            var summary=Json.object(audit.get("summary"));
            ok(summary.get("nonMavenExcluded").equals(1),"explicit non-Maven package must be excluded");
            ok(summary.get("assumedMavenWithoutPurl").equals(1),"missing purl must be flagged as assumption");
            ok(summary.get("missingCoordinates").equals(1),"bad group must be identified");
            ok(summary.get("missingVersions").equals(1),"missing version must be identified");
            ok(summary.get("testScopeTreeEntries").equals(1),"scope provenance should be visible");
            ok(summary.get("treeMissingFromSbom").equals(0),"all tree packages are represented");
            ok(summary.get("sbomOnlyEntries").equals(1),"one assumed Maven component not present in the tree");
        });
        test("V1.5 preview cap does not hide total reconciliation issues",()->{
            var children=new java.util.ArrayList<Object>();
            var components=new java.util.ArrayList<Object>();
            for(int i=0;i<130;i++) {
                children.add(Map.of("groupId","g","artifactId","a"+i,"version","2.0","children",List.of()));
                components.add(Map.of("group","g","name","a"+i,"version","1.0","purl","pkg:maven/g/a"+i+"@1.0"));
            }
            var tree=Map.of("groupId","g","artifactId","app","version","1","children",children);
            var scan=Map.<String,Object>of("project","app","components",components);
            var audit=Json.object(MavenEvidence.analyze(scan,Map.of("dependencyTree",tree)).get("inventoryReconciliation"));
            var summary=Json.object(audit.get("summary"));
            ok(summary.get("versionDrifts").equals(130),"all version drift observations must count");
            ok(summary.get("sbomOnlyEntries").equals(130),"all SBOM-only counterparts must count");
            ok(summary.get("issueCount").equals(260),"total issue count must not be truncated");
            ok(Boolean.TRUE.equals(audit.get("issuesTruncated")),"preview must signal truncation");
            ok(Json.array(audit.get("issues")).size()==120,"preview must cap at 120 rows");
        });
        test("V1.5 bounds SBOM version variants retained per issue",()->{
            var versions=new java.util.ArrayList<Object>();
            for(int i=0;i<80;i++)
                versions.add(Map.of("group","example","name","lib","version","1."+i,
                        "purl","pkg:maven/example/lib@1."+i));
            var scan=Map.<String,Object>of("project","app","components",versions);
            var tree=Map.of("groupId","example","artifactId","app","version","1",
                    "children",List.of(Map.of("groupId","example","artifactId","lib",
                            "version","9.99","scope","runtime","children",List.of())));
            var audit=Json.object(MavenEvidence.analyze(scan,Map.of("dependencyTree",tree)).get("inventoryReconciliation"));
            var stats=Json.object(audit.get("summary"));
            ok(stats.get("versionDrifts").equals(1),"tree version mismatch must remain counted");
            ok(stats.get("sbomOnlyEntries").equals(80),"every distinct SBOM version remains counted");
            var issue=Json.object(Json.array(audit.get("issues")).get(0));
            ok(Json.array(issue.get("sbomVersions")).size()==8,"only eight variant versions may be retained");
            ok(issue.get("extraSbomVersions").equals(72),"truncated variant count must be explicit");
        });
        test("V1.5 sample graph-demo reconciles without mutating V0.6 counts",()->{
            try {
                var demo=Json.object(Json.parse(Files.readString(Path.of("samples/graph-demo-sbom.json"))));
                var tree=Json.parse(Files.readString(Path.of("samples/maven-demo-tree.json")));
                var analysis=MavenEvidence.analyze(Map.of("project","graph-demo","components",demo.get("components")),
                        Map.of("dependencyTree",tree));
                var audit=Json.object(analysis.get("inventoryReconciliation"));
                var stats=Json.object(audit.get("summary"));
                ok(stats.get("exactMatches").equals(3),"three matches expected");
                ok(stats.get("versionDrifts").equals(1),"one drift expected");
                ok(stats.get("treeMissingFromSbom").equals(1),"one tree-only dependency");
                ok(stats.get("sbomOnlyEntries").equals(2),"two SBOM-only versions");
                ok("MATCH".equals(Json.object(audit.get("context")).get("projectNameConsistency")),"root should match");
            } catch(java.io.IOException ex) {throw new RuntimeException(ex);}
        });
        System.out.println("MAVEN_EVIDENCE_TESTS="+passed);
    }
}