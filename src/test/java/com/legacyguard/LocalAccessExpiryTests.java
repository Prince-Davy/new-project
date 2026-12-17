package com.legacyguard;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.concurrent.atomic.AtomicLong;

/** Deterministic server-side inactivity and absolute-expiration regression checks. */
public final class LocalAccessExpiryTests {
    private static void ok(boolean b, String msg) { if (!b) throw new AssertionError(msg); }
    private static int probeGet(HttpClient c,String base,String fullCookie)throws Exception {
        return c.send(HttpRequest.newBuilder(URI.create(base+"/whoami"))
            .header("Cookie",fullCookie.split(";",2)[0]).GET().build(),HttpResponse.BodyHandlers.ofString()).statusCode();
    }
    private static final class LocalProbe implements AutoCloseable {
        private final HttpServer server;
        LocalProbe(LocalAccess access)throws Exception {
            server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),8);
            server.createContext("/whoami",x->{
                int status=access.current(x)==null ? 401 : 200;
                x.sendResponseHeaders(status,-1);x.close();
            });
            server.start();
        }
        int port(){return server.getAddress().getPort();}
        public void close(){server.stop(0);}
    }
    public static void main(String[] args) throws Exception {
        AtomicLong clock = new AtomicLong(10000000L);
        LocalAccess access = new LocalAccess(clock::get);
        LocalAccess.Session first = access.signIn("ADMIN",access.testCode(LocalAccess.Role.ADMIN));
        ok(first.expiresAt() - clock.get() == 8*60*60*1000L,"Absolute expiry eight hours");
        ok(first.lastActivityAt().get() == clock.get(),"Last activity starts at login");
        clock.addAndGet(29*60*1000L);
        LocalAccess.Session second = access.signIn("VIEWER",access.testCode(LocalAccess.Role.VIEWER));
        ok(second.role() == LocalAccess.Role.VIEWER,"Viewer login available");
        clock.addAndGet(2*60*1000L);
        LocalAccess.Session third = access.signIn("REVIEWER",access.testCode(LocalAccess.Role.REVIEWER));
        ok(third != null && first.lastActivityAt().get()==10000000L,"Idle sessions not refreshed by unrelated logins");
        // Use real HttpExchange objects while advancing a fake clock; no sleeps required.
        try (var probe = new LocalProbe(access)) {
            String base = "http://127.0.0.1:" + probe.port();
            HttpClient probeClient = HttpClient.newHttpClient();
            ok(probeGet(probeClient, base, access.cookie(first)) == 401, "Idle session removed after 31 minutes");
            ok(probeGet(probeClient, base, access.cookie(second)) == 200, "Recent viewer session still valid");
            clock.addAndGet(29 * 60 * 1000L);
            ok(probeGet(probeClient, base, access.cookie(second)) == 200, "Activity extends idle deadline");
            clock.addAndGet(30 * 60 * 1000L);
            ok(probeGet(probeClient, base, access.cookie(second)) == 401, "Exactly thirty idle minutes expires");
            LocalAccess.Session steady = access.signIn("ADMIN",access.testCode(LocalAccess.Role.ADMIN));
            long issued = clock.get();
            for (int i = 1; i < 24; i++) {
                clock.set(issued + i * 20 * 60 * 1000L);
                ok(probeGet(probeClient, base, access.cookie(steady)) == 200, "Active session alive before absolute timeout: " + i);
            }
            clock.set(issued + 8 * 60 * 60 * 1000L);
            ok(probeGet(probeClient, base, access.cookie(steady)) == 401, "Absolute eight-hour expiry wins despite activity");
        }
        ok(access.cookie(third).contains("HttpOnly; SameSite=Strict"),"Cookie flags preserved");
        ok(access.clearCookie().contains("Max-Age=0"),"Logout cookie cleared");
        System.out.println("PASS V1.2 local idle and absolute expiration checks");
    }
}