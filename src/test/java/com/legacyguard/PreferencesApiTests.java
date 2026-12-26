package com.legacyguard;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 3.0, lot 1C-2, PR A, over real HTTP: /api/v1/preferences/display (public, the interface language only),
 * /api/v1/preferences (GET with a session; PUT with session, same origin, CSRF and the PREFERENCES_WRITE operation),
 * refusals N1 to N10 before any write (P8), and ?lang on the three JSON reads (J2, J3). Data and preferences live in a
 * temporary folder only.
 */
public final class PreferencesApiTests {
    private static int n;
    private static final HttpClient CLIENT = HttpClient.newBuilder().proxy(java.net.ProxySelector.of(null)).build();
    private static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); n++; }
    private static void expect(int wanted, HttpResponse<String> r, String what) {
        if (r.statusCode() != wanted) throw new AssertionError(what + " expected=" + wanted + " actual=" + r.statusCode() + " " + r.body());
        n++;
    }
    record Session(String cookie, String csrf) {}
    static Session login(String base, ApiServer srv, LocalAccess.Role role) throws Exception {
        var r = CLIENT.send(HttpRequest.newBuilder(URI.create(base + "/api/v1/session")).header("Content-Type", "application/json")
                .header("Origin", base).POST(HttpRequest.BodyPublishers.ofString(Json.stringify(Map.of("role", role.name(),
                        "code", srv.localCodeForTests(role))))).build(), HttpResponse.BodyHandlers.ofString());
        expect(200, r, "login " + role);
        return new Session(r.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0],
                Json.string(Json.object(Json.parse(r.body())).get("csrfToken")));
    }
    static HttpResponse<String> send(HttpRequest.Builder b) throws Exception { return CLIENT.send(b.build(), HttpResponse.BodyHandlers.ofString()); }
    static HttpRequest.Builder at(String base, String path) { return HttpRequest.newBuilder(URI.create(base + path)); }
    static HttpRequest.Builder signed(String base, Session s, String path) {
        return at(base, path).header("Cookie", s.cookie()).header("Origin", base).header("X-CSRF-Token", s.csrf());
    }
    static HttpRequest.BodyPublisher body(String s) { return HttpRequest.BodyPublishers.ofString(s); }
    static String digest(Path dir) throws Exception {
        var md = MessageDigest.getInstance("SHA-256");
        if (Files.isDirectory(dir)) try (var s = Files.walk(dir)) {
            for (Path p : s.sorted().toList()) {
                md.update(dir.relativize(p).toString().getBytes());
                if (Files.isRegularFile(p)) md.update(Files.readAllBytes(p));
            }
        }
        return HexFormat.of().formatHex(md.digest());
    }
    static final String OK_BODY = "{\"interfaceLanguage\":\"en\",\"reportLanguage\":\"en\"}";

    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("legacyguard-preferences-api-");
        Path data = root.resolve("scans");
        Path prefs = root.resolve("preferences.json");
        try (var srv = new ApiServer(0, Path.of("."), data, new ScanEngine())) {
            srv.start();
            String base = "http://127.0.0.1:" + srv.port();

            // Public display read: the interface language only, no session read or created, nothing else exposed.
            var d = send(at(base, "/api/v1/preferences/display").GET());
            expect(200, d, "display public");
            check(d.body().equals("{\"interfaceLanguage\":\"fr\"}"), "display: only the language code " + d.body());
            check(d.headers().firstValue("Set-Cookie").isEmpty() && "no-store".equals(d.headers().firstValue("Cache-Control").orElse("")),
                    "display: no cookie, no-store");
            check(!Files.exists(prefs), "a read creates no file");
            for (String m : List.of("POST", "PUT", "DELETE", "PATCH"))
                expect(405, send(at(base, "/api/v1/preferences/display").header("Origin", base).header("Content-Type", "application/json")
                        .method(m, body(OK_BODY))), "display " + m);
            check(!Files.exists(prefs), "display never writes");

            // GET /api/v1/preferences needs a session; it shows the source, never a path.
            expect(401, send(at(base, "/api/v1/preferences").GET()), "preferences without session");
            Session viewer = login(base, srv, LocalAccess.Role.VIEWER);
            Session reviewer = login(base, srv, LocalAccess.Role.REVIEWER);
            Session admin = login(base, srv, LocalAccess.Role.ADMIN);
            var g = send(signed(base, viewer, "/api/v1/preferences").GET());
            expect(200, g, "preferences viewer");
            check(Json.object(Json.parse(g.body())).equals(Map.of("schema", 1L, "interfaceLanguage", "fr", "reportLanguage", "fr",
                    "source", "DEFAULT_MISSING")) || g.body().equals("{\"schema\":1,\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"fr\",\"source\":\"DEFAULT_MISSING\"}"),
                    "preferences: defaults " + g.body());
            check(!g.body().contains(root.toString()) && !g.body().contains("preferences.json"), "never a path");

            // The new operation, declared explicitly to the interface (and only that one added).
            for (Session s : List.of(viewer, reviewer, admin)) {
                var ops = Json.object(Json.object(Json.parse(send(signed(base, s, "/api/v1/session").GET()).body())).get("operations"));
                var w = Json.object(ops.get("PREFERENCES_WRITE"));
                check(Boolean.TRUE.equals(w.get("allowed")) && "ALLOWED".equals(w.get("reason")), "PREFERENCES_WRITE allowed for every role " + w);
            }

            // Refusals, each before any write: the data folder (preferences included) is unchanged after each one (P8).
            String before = digest(root);
            record Case(String what, int status, HttpRequest.Builder request) {}
            List<Case> refusals = List.of(
                new Case("N1 no session", 401, at(base, "/api/v1/preferences").header("Origin", base).header("Content-Type", "application/json").PUT(body(OK_BODY))),
                new Case("N2 CSRF missing", 403, at(base, "/api/v1/preferences").header("Cookie", admin.cookie()).header("Origin", base)
                        .header("Content-Type", "application/json").PUT(body(OK_BODY))),
                new Case("N2 CSRF wrong", 403, at(base, "/api/v1/preferences").header("Cookie", admin.cookie()).header("Origin", base)
                        .header("X-CSRF-Token", "x" + admin.csrf()).header("Content-Type", "application/json").PUT(body(OK_BODY))),
                new Case("N2 CSRF of another session", 403, at(base, "/api/v1/preferences").header("Cookie", admin.cookie()).header("Origin", base)
                        .header("X-CSRF-Token", viewer.csrf()).header("Content-Type", "application/json").PUT(body(OK_BODY))),
                new Case("N2 other origin", 403, at(base, "/api/v1/preferences").header("Cookie", admin.cookie()).header("Origin", "https://evil.example")
                        .header("X-CSRF-Token", admin.csrf()).header("Content-Type", "application/json").PUT(body(OK_BODY))),
                new Case("N2 no origin", 403, at(base, "/api/v1/preferences").header("Cookie", admin.cookie())
                        .header("X-CSRF-Token", admin.csrf()).header("Content-Type", "application/json").PUT(body(OK_BODY))),
                new Case("N3 text/plain", 415, signed(base, admin, "/api/v1/preferences").header("Content-Type", "text/plain").PUT(body(OK_BODY))),
                new Case("N3 no type", 415, signed(base, admin, "/api/v1/preferences").PUT(body(OK_BODY))),
                new Case("N3 1 025 bytes", 413, signed(base, admin, "/api/v1/preferences").header("Content-Type", "application/json")
                        .PUT(body(OK_BODY + " ".repeat(1025 - OK_BODY.length())))),
                new Case("N5 POST", 405, signed(base, admin, "/api/v1/preferences").header("Content-Type", "application/json").POST(body(OK_BODY))),
                new Case("N5 PATCH", 405, signed(base, admin, "/api/v1/preferences").header("Content-Type", "application/json").method("PATCH", body(OK_BODY))),
                new Case("N5 DELETE", 405, signed(base, admin, "/api/v1/preferences").DELETE()));
            for (Case c : refusals) {
                var r = send(c.request());
                expect(c.status(), r, c.what());
                check(!r.body().contains(root.toString()), "no path in a refusal");
                check(digest(root).equals(before), c.what() + ": nothing written");
            }
            for (String bad : List.of("", "{}", "{\"interfaceLanguage\":\"EN\",\"reportLanguage\":\"en\"}", "{\"interfaceLanguage\":\"de\",\"reportLanguage\":\"en\"}",
                    "{\"interfaceLanguage\":\"\",\"reportLanguage\":\"en\"}", "{\"interfaceLanguage\":null,\"reportLanguage\":\"en\"}",
                    "{\"interfaceLanguage\":1,\"reportLanguage\":\"en\"}", "{\"interfaceLanguage\":[\"en\"],\"reportLanguage\":\"en\"}",
                    "{\"interfaceLanguage\":\"en\"}", "{\"interfaceLanguage\":\"en\",\"reportLanguage\":\"en\",\"theme\":\"x\"}",
                    "{\"interfaceLanguage\":\"en\",\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"en\"}", "not json")) {
                var r = send(signed(base, admin, "/api/v1/preferences").header("Content-Type", "application/json").PUT(body(bad)));
                expect(400, r, "N4 " + bad);
                check(digest(root).equals(before), "N4 nothing written " + bad);
            }

            // R2 (contre-audit #61): Content-Type parsed as media type + parameters (RFC 9110), never by removing spaces.
            // Malformed or other types: 415, nothing written.
            for (String type : List.of("application /json", "application/ json", "app lication/json", "application/js on",
                    "application/json charset=utf-8", "application/json;charset=latin-1", "application/json; charset = utf-8",
                    "application/json; charset =utf-8", "application/json; charset= utf-8", "application/jsonx", "application/json5",
                    "application/json;charset=utf-8;charset=utf-8", "application/json; foo=bar", "application/json;",
                    "application/json;;charset=utf-8", "text/json", "text/plain", "application/json, text/plain", "*/*",
                    "application/*", "application/json;charset=\"utf-8", "application/json;charset=utf-8\"", "application/x-json")) {
                var r = send(signed(base, admin, "/api/v1/preferences").header("Content-Type", type).PUT(body(OK_BODY)));
                expect(415, r, "R2 type " + type);
                check(digest(root).equals(before), "R2 nothing written for " + type);
            }
            var twoTypes = send(signed(base, admin, "/api/v1/preferences").header("Content-Type", "application/json")
                    .header("Content-Type", "application/json").PUT(body(OK_BODY)));
            expect(415, twoTypes, "R2 two Content-Type headers");
            check(digest(root).equals(before), "R2 nothing written for two headers");
            // Legitimate JSON types (case-insensitive type and charset, optional whitespace around ";", quoted value) stay accepted.
            for (String type : List.of("application/json", "Application/JSON", "application/json;charset=utf-8",
                    "application/json; charset=utf-8", "application/json ;charset=UTF-8", "application/json\t;\tcharset=Utf-8",
                    "application/json;charset=\"utf-8\"", "APPLICATION/JSON; CHARSET=UTF-8")) {
                var r = send(signed(base, viewer, "/api/v1/preferences").header("Content-Type", type)
                        .PUT(body("{\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"fr\"}")));
                expect(200, r, "R2 legitimate type " + type);
            }
            Files.deleteIfExists(prefs);
            check(digest(root).equals(before), "back to the initial folder");

            // D3: every signed-in role may write; the answer is the value read back.
            for (Session s : List.of(viewer, reviewer, admin)) {
                var r = send(signed(base, s, "/api/v1/preferences").header("Content-Type", "application/json; charset=utf-8")
                        .PUT(body("{\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}")));
                expect(200, r, "write " + s);
                check(r.body().equals("{\"schema\":1,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\",\"source\":\"FILE\"}"), "read back " + r.body());
            }
            check(Files.readString(prefs).equals("{\"schema\":1,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}\n"), "file written");
            check(send(at(base, "/api/v1/preferences/display").GET()).body().equals("{\"interfaceLanguage\":\"en\"}"), "display follows the file");

            // An invalid file: display falls back to French and still shows nothing else; the file is kept.
            Files.writeString(prefs, "{\"schema\":2,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"en\"}");
            check(send(at(base, "/api/v1/preferences/display").GET()).body().equals("{\"interfaceLanguage\":\"fr\"}"), "invalid → fr");
            check(send(signed(base, viewer, "/api/v1/preferences").GET()).body().contains("\"source\":\"DEFAULT_INVALID\""), "invalid source shown with session");
            check(Files.readString(prefs).contains("\"schema\":2"), "invalid file kept");

            // N7: write failure (injected), 500, old file intact, old value served.
            Files.writeString(prefs, "{\"schema\":1,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"en\"}\n");
            String old = digest(root);
            srv.preferencesForTests(new PreferencesStore(root, (s, t) -> { throw new IOException("échec d'écriture (test)"); }));
            var failed = send(signed(base, admin, "/api/v1/preferences").header("Content-Type", "application/json")
                    .PUT(body("{\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"fr\"}")));
            expect(500, failed, "N7 write failure");
            check(!failed.body().contains(root.toString()) && !failed.body().contains("test"), "500 without path or cause " + failed.body());
            check(digest(root).equals(old), "N7 old file intact");
            check(send(at(base, "/api/v1/preferences/display").GET()).body().equals("{\"interfaceLanguage\":\"en\"}"), "N7 old value served");
            srv.preferencesForTests(new PreferencesStore(root));

            // ?lang on the three JSON reads (J2, J3); preferences never change an API answer.
            String sample = Files.readString(Path.of("samples/graph-demo-sbom.json"));
            var created = send(signed(base, admin, "/api/v1/scans").header("Content-Type", "application/json").POST(body(sample)));
            expect(201, created, "scan created");
            String id = Json.string(Json.object(Json.parse(created.body())).get("id"));
            for (String route : List.of("", "/remediations", "/dependencies")) {
                String path = "/api/v1/scans/" + id + route;
                String plain = send(signed(base, viewer, path).GET()).body();
                expect(200, send(signed(base, viewer, path + "?lang=en").GET()), "lang=en " + route);
                check(send(signed(base, viewer, path + "?lang=fr").GET()).body().equals(plain), "lang=fr = default, byte for byte " + route);
                for (String bad : List.of("?lang", "?lang=", "?lang=EN", "?lang=de", "?lang=fr&lang=fr", "?lang=en&lang=fr"))
                    expect(400, send(signed(base, viewer, path + bad).GET()), "J3 " + route + bad);
            }
            // Preferences EN/EN: the API answers stay what they were without lang (exports included).
            String scanFr = send(signed(base, viewer, "/api/v1/scans/" + id).GET()).body();
            String reportFr = send(signed(base, viewer, "/api/v1/scans/" + id + "/report").GET()).body();
            expect(200, send(signed(base, admin, "/api/v1/preferences").header("Content-Type", "application/json").PUT(body(OK_BODY))), "EN/EN");
            check(send(signed(base, viewer, "/api/v1/scans/" + id).GET()).body().equals(scanFr), "preference never changes JSON");
            check(send(signed(base, viewer, "/api/v1/scans/" + id + "/report").GET()).body().equals(reportFr), "preference never changes an export");
            check(reportFr.contains("<html lang=\"fr\"") || reportFr.contains("lang='fr'") || reportFr.contains("lang=\"fr\""), "export without lang is French");
        }

        // A distribution without the PREFERENCES capability: the write is refused as unavailable, never by the fallback.
        Path root2 = Files.createTempDirectory("legacyguard-preferences-api-");
        var without = EnumSet.allOf(Capabilities.Capability.class);
        without.remove(Capabilities.Capability.PREFERENCES);
        var caps = Capabilities.of(Capabilities.Profile.STANDARD, without, null, c -> true);
        try (var srv = new ApiServer(0, Path.of("."), root2.resolve("scans"), new ScanEngine(), null, caps)) {
            srv.start();
            String base = "http://127.0.0.1:" + srv.port();
            Session admin = login(base, srv, LocalAccess.Role.ADMIN);
            var r = send(signed(base, admin, "/api/v1/preferences").header("Content-Type", "application/json").PUT(body(OK_BODY)));
            expect(403, r, "capability absent");
            var refusal = Json.object(Json.parse(r.body()));
            check("UNAVAILABLE".equals(refusal.get("reason")) && "PREFERENCES_WRITE".equals(refusal.get("operation")), "refusal UNAVAILABLE " + r.body());
            check(!Files.exists(root2.resolve("preferences.json")), "nothing written");
            check(send(at(base, "/api/v1/preferences/display").GET()).statusCode() == 200, "display still public");
        }
        check(ApiServer.operation("PUT", "/api/v1/preferences", URI.create("/api/v1/preferences")) == Capabilities.Operation.PREFERENCES_WRITE,
                "PUT mapped explicitly to PREFERENCES_WRITE");
        System.out.println("PreferencesApiTests: " + n + " checks passed");
    }
}
