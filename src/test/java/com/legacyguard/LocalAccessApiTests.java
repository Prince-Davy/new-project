package com.legacyguard;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** Real HTTP authentication, CSRF, permission boundaries and revocation tests. */
public final class LocalAccessApiTests {
    private static int n;
    static void expect(int wanted,HttpResponse<String> response,String name){
        if(response.statusCode()!=wanted)throw new AssertionError(name+" expected="+wanted+" actual="+response.statusCode()+" "+response.body());
        n++;
    }
    record Session(String cookie,String csrf,String role){}
    static Session login(HttpClient client,String base,ApiServer srv,LocalAccess.Role role)throws Exception{
        var req=HttpRequest.newBuilder(URI.create(base+"/api/v1/session"))
                .header("Content-Type","application/json").header("Origin",base)
                .POST(HttpRequest.BodyPublishers.ofString(Json.stringify(Map.of("role",role.name(),"code",srv.localCodeForTests(role))))).build();
        var res=client.send(req,HttpResponse.BodyHandlers.ofString());expect(200,res,"login "+role);
        String cookie=res.headers().firstValue("Set-Cookie").orElseThrow().split(";",2)[0];
        String csrf=Json.string(Json.object(Json.parse(res.body())).get("csrfToken"));
        Map<String,Object> info=Json.object(Json.parse(res.body()));
        if(((Number)info.getOrDefault("idleTimeoutMinutes",0)).intValue()!=30
            || ((Number)info.getOrDefault("absoluteTimeoutHours",0)).intValue()!=8)
            throw new AssertionError("Session expiration metadata missing");
        return new Session(cookie,csrf,role.name());
    }
    static HttpRequest.Builder req(String base,Session session,String path){return HttpRequest.newBuilder(URI.create(base+path))
            .header("Cookie",session.cookie()).header("Origin",base).header("X-CSRF-Token",session.csrf());}
    public static void main(String[] args)throws Exception{
        var path=Files.createTempDirectory("legacyguard-auth-test-");
        try(var srv=new ApiServer(0,Path.of("."),path.resolve("scans"),new ScanEngine())) {
            srv.start();String base="http://127.0.0.1:"+srv.port();var client=HttpClient.newHttpClient();
            expect(200,client.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/health")).GET().build(),HttpResponse.BodyHandlers.ofString()),"health public");
            expect(401,client.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/scans")).GET().build(),HttpResponse.BodyHandlers.ofString()),"scans protected");
            expect(403,client.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/session"))
                    .header("Content-Type","application/json").header("Origin","https://evil.example")
                    .POST(HttpRequest.BodyPublishers.ofString("{}")).build(),HttpResponse.BodyHandlers.ofString()),"login same-origin");
            expect(400,client.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/session"))
                    .header("Content-Type","application/json").header("Origin",base)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"role\":\"ADMIN\",\"code\":\"bad\"}")).build(),HttpResponse.BodyHandlers.ofString()),"bad code");
            Session viewer=login(client,base,srv,LocalAccess.Role.VIEWER);
            expect(200,client.send(req(base,viewer,"/api/v1/scans").GET().build(),HttpResponse.BodyHandlers.ofString()),"viewer get");
            String sample=Files.readString(Path.of("samples/graph-demo-sbom.json"));
            expect(403,client.send(req(base,viewer,"/api/v1/scans").header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(sample)).build(),HttpResponse.BodyHandlers.ofString()),"viewer denied write");
            expect(403,client.send(req(base,viewer,"/api/v1/evidence-review").header("Content-Type","application/zip")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(new byte[]{1,2})).build(),HttpResponse.BodyHandlers.ofString()),"viewer denied review");
            Session reviewer=login(client,base,srv,LocalAccess.Role.REVIEWER);
            expect(403,client.send(req(base,reviewer,"/api/v1/scans").header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(sample)).build(),HttpResponse.BodyHandlers.ofString()),"reviewer denied scan creation");
            expect(400,client.send(req(base,reviewer,"/api/v1/evidence-review").header("Content-Type","application/zip")
                    .header("X-Manifest-SHA256","a".repeat(64))
                    .POST(HttpRequest.BodyPublishers.ofByteArray(new byte[]{1,2})).build(),HttpResponse.BodyHandlers.ofString()),"reviewer allowed to evaluate input");
            Session admin=login(client,base,srv,LocalAccess.Role.ADMIN);
            var target=req(base,admin,"/api/v1/scans").header("Content-Type","application/json");
            expect(403,client.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/scans"))
                    .header("Origin",base).header("Cookie",admin.cookie()).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(sample)).build(),HttpResponse.BodyHandlers.ofString()),"csrf missing");
            expect(403,client.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/scans"))
                    .header("Origin","https://evil.example").header("Cookie",admin.cookie())
                    .header("X-CSRF-Token",admin.csrf()).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(sample)).build(),HttpResponse.BodyHandlers.ofString()),"origin mismatch");
            expect(403,client.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/scans"))
                    .header("Cookie",admin.cookie()).header("Origin",base).header("X-CSRF-Token",admin.csrf())
                    .header("X-CSRF-Token",admin.csrf()).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(sample)).build(),HttpResponse.BodyHandlers.ofString()),"duplicate csrf rejected");
            expect(401,client.send(HttpRequest.newBuilder(URI.create(base+"/api/v1/scans"))
                    .header("Cookie",admin.cookie()).header("Cookie",admin.cookie()).GET()
                    .build(),HttpResponse.BodyHandlers.ofString()),"duplicate session cookie rejected");
            var created=client.send(target.POST(HttpRequest.BodyPublishers.ofString(sample)).build(),HttpResponse.BodyHandlers.ofString());
            expect(201,created,"admin scan creation");
            String id=Json.string(Json.object(Json.parse(created.body())).get("id"));
            expect(200,client.send(req(base,reviewer,"/api/v1/scans/"+id).GET().build(),HttpResponse.BodyHandlers.ofString()),"reviewer read report");
            expect(403,client.send(req(base,reviewer,"/api/v1/scans/"+id).DELETE().build(),HttpResponse.BodyHandlers.ofString()),"reviewer denied delete");
            expect(200,client.send(req(base,admin,"/api/v1/scans/"+id).DELETE().build(),HttpResponse.BodyHandlers.ofString()),"admin delete");
            expect(200,client.send(req(base,admin,"/api/v1/session").DELETE().build(),HttpResponse.BodyHandlers.ofString()),"logout");
            expect(401,client.send(req(base,admin,"/api/v1/scans").GET().build(),HttpResponse.BodyHandlers.ofString()),"revocation");
            expect(200,client.send(HttpRequest.newBuilder(URI.create(base+"/access.js")).GET().build(),HttpResponse.BodyHandlers.ofString()),"access javascript served");
            // All static JS assets declared in index.html must actually be served.
            // Prevents the V1.2 regression where locale-fr.js was referenced but HTTP 404.
            var page=client.send(HttpRequest.newBuilder(URI.create(base+"/")).GET().build(),HttpResponse.BodyHandlers.ofString());
            expect(200,page,"dashboard html served");
            var scripts=java.util.regex.Pattern.compile("src=\"(/[^\"]+\\.js)\"")
                    .matcher(page.body());
            int scriptCount=0;
            while(scripts.find()) {
                String scriptPath=scripts.group(1);
                var script=client.send(HttpRequest.newBuilder(URI.create(base+scriptPath)).GET().build(),HttpResponse.BodyHandlers.ofString());
                expect(200,script,"referenced script "+scriptPath+" is served");
                if(!script.headers().firstValue("Content-Type").orElse("").startsWith("application/javascript"))
                    throw new AssertionError("Wrong Content-Type for "+scriptPath);
                if(scriptPath.equals("/locale-fr.js") && !script.body().contains("LegacyGuardFrench"))
                    throw new AssertionError("French translation module missing");
                scriptCount++;
            }
            if(scriptCount<5)throw new AssertionError("Expected five dashboard JavaScript assets, found "+scriptCount);

        }
        System.out.println("PASS "+n+" local session and role HTTP checks");
    }
}