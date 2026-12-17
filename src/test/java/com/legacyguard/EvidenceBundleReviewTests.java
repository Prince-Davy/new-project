package com.legacyguard;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.nio.charset.StandardCharsets;
import java.io.ByteArrayOutputStream;
import java.io.ByteArrayInputStream;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;
import java.util.zip.ZipEntry;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

/** Deterministic positive/negative evidence tests; optional genuine public V0.9 sample. */
public final class EvidenceBundleReviewTests {
  static int checks=0;
  static final String SHA="9a5d50cf5343558e12b528f7299af8698fb753fc";
  static final String SOURCE="spring-projects/spring-petclinic";
  static void assertReject(byte[] zip,String sha,String reason){
    try{EvidenceBundleReview.review(zip,sha);throw new AssertionError("Expected rejection: "+reason);}
    catch(IllegalArgumentException ex){checks++;}
  }
  static String sha(byte[] b)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));}
  static byte[] utf(String v){return v.getBytes(StandardCharsets.UTF_8);}
  static byte[] json(Object v){return utf(Json.stringify(v));}
  static Map<String,byte[]> entries(byte[] zip)throws Exception{
    Map<String,byte[]> m=new HashMap<>();
    try(ZipInputStream z=new ZipInputStream(new ByteArrayInputStream(zip))){ZipEntry e;while((e=z.getNextEntry())!=null){m.put(e.getName(),z.readAllBytes());}}
    return m;
  }
  static byte[] zip(Map<String,byte[]> items)throws Exception{
    ByteArrayOutputStream out=new ByteArrayOutputStream();
    try(ZipOutputStream z=new ZipOutputStream(out)){
      for(var entry:items.entrySet()){
        z.putNextEntry(new ZipEntry(entry.getKey()));z.write(entry.getValue());z.closeEntry();
      }
    }
    return out.toByteArray();
  }
  static Map<String,byte[]> synthetic() throws Exception {
    Map<String,byte[]> items=new TreeMap<>();
    String group="org.webjars.npm",artifact="bootstrap";
    Map<String,Object> info=Map.of("source",SOURCE,"sourceCommit",SHA);
    for(String label:List.of("baseline","candidate")){
      String version=label.equals("baseline")?"5.3.8":"5.3.9";
      items.put("petclinic-"+label+"/target/bom.json",json(Map.of("bomFormat","CycloneDX","specVersion","1.6","components",List.of(
          Map.of("group",group,"name",artifact,"version",version),Map.of("group","example","name","stable","version","1.1")))));
      items.put("petclinic-"+label+"/target/surefire-reports/TEST-example.UnitTests.xml",
          utf("<?xml version=\"1.0\"?><testsuite tests=\"1\" failures=\"0\" errors=\"0\" skipped=\"0\"/>"));
    }
    items.put("artifacts/candidate-pom.patch",utf("diff --git a/pom.xml b/pom.xml\n--- a/pom.xml\n+++ b/pom.xml\n@@ -1 +1 @@\n-    <webjars-bootstrap.version>5.3.8</webjars-bootstrap.version>\n+    <webjars-bootstrap.version>5.3.9</webjars-bootstrap.version>\n"));
    Map<String,Object> receipt=new LinkedHashMap<>(info);
    receipt.put("coordinate","org.webjars.npm:bootstrap");receipt.put("from","5.3.8");receipt.put("to","5.3.9");
    receipt.put("automaticallyAppliedToCustomerRepository",false);
    items.put("artifacts/patch-receipt.json",json(receipt));
    Map<String,Object> report=new LinkedHashMap<>(info);
    report.put("buildAndInventoryGate","PASS");report.put("issues",List.of());report.put("automaticPatchOrPullRequest",false);
    report.put("patch",Map.of("coordinate","org.webjars.npm:bootstrap","property","webjars-bootstrap.version","from","5.3.8","to","5.3.9","customerRepositoryModified",false));
    report.put("inventory",Map.of("baselineComponents",2,"candidateComponents",2,"changedCount",1,"truncated",false,
        "changedCoordinates",List.of(Map.of("coordinate","org.webjars.npm:bootstrap","before",List.of("5.3.8"),"after",List.of("5.3.9")))));
    Map<String,Object> stats=Map.of("tests",1,"failures",0,"errors",0,"skipped",0,"files",1);
    report.put("tests",Map.of("baselineStep","success","candidateStep","success","baseline",stats,"candidate",stats));
    report.put("security",Map.of("status","NOT_CHECKED"));
    items.put("artifacts/remediation-validation.json",json(report));
    Map<String,Object> sandbox=new LinkedHashMap<>(info);
    sandbox.put("verdict","OFFLINE_CONSTRAINED_REPLAY_PASS");sandbox.put("exitCode",0);
    sandbox.put("network","none");sandbox.put("rootFilesystemReadOnly",true);sandbox.put("capabilitiesDropped","ALL");
    sandbox.put("noNewPrivileges",true);sandbox.put("nonRoot",true);sandbox.put("trustedPublicCommitOnly",true);
    sandbox.put("untrustedCustomerCodeAllowed",false);sandbox.put("imageId","sha256:"+"a".repeat(64));
    items.put("artifacts/sandbox-validation.json",json(sandbox));
    List<Map<String,Object>> records=new ArrayList<>();
    for(var e:items.entrySet())records.add(Map.of("path",e.getKey(),"size",e.getValue().length,"sha256",sha(e.getValue())));
    Map<String,Object> context=new LinkedHashMap<>();
    context.put("event","push");context.put("manualAcknowledgement",false);context.put("runAttempt","1");
    context.put("runId","123456");context.put("scope","PINNED_PUBLIC_PETCLINIC_ONLY");
    context.put("sourceCommit",SHA);context.put("workflowHeadSha","b".repeat(40));
    items.put("manifest.json",json(Map.of("schemaVersion","0.9","context",context,"files",records)));
    return items;
  }
  public static void main(String[] args)throws Exception{
    assertReject(new byte[]{1,2,3},"x","invalid digest");
    assertReject(new byte[]{1,2,3},"a".repeat(64),"bad archive");
    assertReject(zip(Map.of("../manifest.json",new byte[]{1,2})),"a".repeat(64),"zip slip");
    assertReject(zip(Map.of("manifest.json",new byte[2000000],"artifacts/candidate-pom.patch",new byte[2000000],"artifacts/remediation-validation.json",new byte[2000000],"artifacts/sandbox-validation.json",new byte[2000000],"artifacts/patch-receipt.json",new byte[2000000])),"a".repeat(64),"inflate budget");
    var fixture=synthetic();byte[] valid=zip(fixture);String digest=sha(fixture.get("manifest.json"));
    Map<String,Object> reviewed=EvidenceBundleReview.review(valid,digest);
    if(!"EVIDENCE_CONSISTENT_UNATTESTED".equals(reviewed.get("status")))throw new AssertionError(reviewed);
    checks++;
    assertReject(valid,"b".repeat(64),"wrong manifest hash");
    for(String path:List.of("manifest.json","artifacts/sandbox-validation.json","artifacts/remediation-validation.json","artifacts/candidate-pom.patch","petclinic-candidate/target/bom.json")){
      Map<String,byte[]> copy=new TreeMap<>(fixture);copy.remove(path);assertReject(zip(copy),digest,"missing "+path);
    }
    Map<String,byte[]> copy=new TreeMap<>(fixture);
    copy.put("artifacts/sandbox-validation.json",utf("{\"verdict\":\"OFFLINE_CONSTRAINED_REPLAY_PASS\"}"));
    assertReject(zip(copy),digest,"tamper sandbox");
    copy=new TreeMap<>(fixture);copy.put("../../escape.txt",new byte[]{1});
    assertReject(zip(copy),digest,"extra path");
    copy=new TreeMap<>(fixture);copy.put("artifacts/not-whitelisted.json",new byte[]{1});
    assertReject(zip(copy),digest,"unknown file");
    // Integration: real loopback HTTP route, bounded binary intake, CORS origin and no persistence.
    Path temp=Files.createTempDirectory("legacyguard-evidence-api-");
    try (ApiServer server = new ApiServer(0, temp, temp.resolve("scans"), new ScanEngine());
         HttpClient client = HttpClient.newHttpClient()) {
      server.start();
      URI uri=URI.create("http://127.0.0.1:"+server.port()+"/api/v1/evidence-review");
      var base=AuthTestClient.builder(server,uri).header("Content-Type","application/zip")
          .header("X-Manifest-SHA256",digest);
      var response=client.send(base.POST(HttpRequest.BodyPublishers.ofByteArray(valid)).build(),HttpResponse.BodyHandlers.ofString());
      if(response.statusCode()!=200 || !response.body().contains("EVIDENCE_CONSISTENT_UNATTESTED"))
        throw new AssertionError("Expected HTTP 200: "+response.statusCode()+" "+response.body());
      checks++;
      response=client.send(AuthTestClient.builder(server,uri).header("Content-Type","application/zip")
          .header("X-Manifest-SHA256","c".repeat(64)).POST(HttpRequest.BodyPublishers.ofByteArray(valid)).build(),HttpResponse.BodyHandlers.ofString());
      if(response.statusCode()!=400)throw new AssertionError("Wrong digest should return HTTP 400");checks++;
      response=client.send(AuthTestClient.builder(server,uri).header("Content-Type","application/zip")
          .header("Origin","https://evil.example").header("X-Manifest-SHA256",digest)
          .POST(HttpRequest.BodyPublishers.ofByteArray(valid)).build(),HttpResponse.BodyHandlers.ofString());
      if(response.statusCode()!=403)throw new AssertionError("Cross-origin evidence submission should return HTTP 403");checks++;
      response=client.send(AuthTestClient.builder(server,uri).header("Content-Type","application/json")
          .header("X-Manifest-SHA256",digest).POST(HttpRequest.BodyPublishers.ofByteArray(valid)).build(),HttpResponse.BodyHandlers.ofString());
      if(response.statusCode()!=415)throw new AssertionError("Non-ZIP content type should return HTTP 415");checks++;
      response=client.send(AuthTestClient.builder(server,uri).header("Content-Type","application/zip")
          .header("X-Manifest-SHA256",digest).POST(HttpRequest.BodyPublishers.ofByteArray(new byte[2*1024*1024+1])).build(),HttpResponse.BodyHandlers.ofString());
      if(response.statusCode()!=413)throw new AssertionError("Oversize ZIP should return HTTP 413");checks++;
      response=client.send(AuthTestClient.builder(server,uri).GET().build(),HttpResponse.BodyHandlers.ofString());
      if(response.statusCode()!=405)throw new AssertionError("GET should return HTTP 405");checks++;
    } finally { /* Ephemeral test data is intentionally left only in OS temp directory. */ }
    if(args.length>0){
      byte[] raw=Files.readAllBytes(Path.of(args[0]));String realDigest=sha(entries(raw).get("manifest.json"));
      Map<String,Object> real=EvidenceBundleReview.review(raw,realDigest);
      if(!"EVIDENCE_CONSISTENT_UNATTESTED".equals(real.get("status")))throw new AssertionError(real);
      checks++;System.out.println("REAL_BUNDLE_OK: "+Json.stringify(real));
    }
    System.out.println("PASS "+checks+" evidence checks");
  }
}