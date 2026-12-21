package com.legacyguard;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.WeakHashMap;

/** Test-only HTTP client. Obtains a *real* admin cookie through the login endpoint. */
final class AuthTestClient {
    private record Credential(String cookie, String csrf) {}
    private static final Map<ApiServer,Map<LocalAccess.Role,Credential>> CACHE=new WeakHashMap<>();
    private AuthTestClient(){}
    static HttpRequest.Builder builder(ApiServer server,URI uri) { return builder(server,uri,LocalAccess.Role.ADMIN); }
    /** A real session of the given role (login endpoint, cookie and CSRF token). */
    static synchronized HttpRequest.Builder builder(ApiServer server,URI uri,LocalAccess.Role role) {
        Credential cred=CACHE.computeIfAbsent(server,k->new java.util.EnumMap<>(LocalAccess.Role.class)).get(role);
        if(cred==null){
            String base="http://127.0.0.1:"+server.port();
            var body=Json.stringify(Map.of("role",role.name(),"code",server.localCodeForTests(role)));
            var login=HttpRequest.newBuilder(URI.create(base+"/api/v1/session"))
                    .header("Origin",base).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body)).build();
            try {
                var res=HttpClient.newHttpClient().send(login,HttpResponse.BodyHandlers.ofString());
                if(res.statusCode()!=200)throw new AssertionError("Test login failed "+res.statusCode()+res.body());
                String cookie=res.headers().firstValue("Set-Cookie").orElseThrow().split(";",2)[0];
                String csrf=Json.string(Json.object(Json.parse(res.body())).get("csrfToken"));
                cred=new Credential(cookie,csrf);CACHE.get(server).put(role,cred);
            }catch(Exception e){throw new AssertionError("Unable to authenticate test client",e);}
        }
        return HttpRequest.newBuilder(uri).header("Cookie",cred.cookie()).header("Origin","http://127.0.0.1:"+server.port())
                .header("X-CSRF-Token",cred.csrf());
    }
}