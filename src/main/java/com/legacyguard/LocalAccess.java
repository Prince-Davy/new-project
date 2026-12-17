package com.legacyguard;

import com.sun.net.httpserver.HttpExchange;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Ephemeral localhost-only access control: no disk passwords or customer identities. */
final class LocalAccess {
    enum Role { VIEWER, REVIEWER, ADMIN;
        static Role read(String value) {
            for (Role role : values()) if (role.name().equals(value)) return role;
            throw new IllegalArgumentException("Unknown access role");
        }
        boolean allows(Role required) { return ordinal() >= required.ordinal(); }
    }
    record Session(String token, String csrf, Role role, long expiresAt) { }
    private static final long SESSION_MS = Duration.ofHours(8).toMillis();
    private static final int MAX_SESSIONS = 128;
    private final SecureRandom rng = new SecureRandom();
    private final Map<Role,String> codes = new EnumMap<>(Role.class);
    private final ConcurrentHashMap<String,Session> sessions = new ConcurrentHashMap<>();
    private int failedLogins;
    private long failureWindowStart = System.currentTimeMillis();

    LocalAccess() { for (Role role : Role.values()) codes.put(role, random(24)); }
    private String random(int n) { byte[] bytes = new byte[n]; rng.nextBytes(bytes); return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }
    String consoleHelp() { return "\nLegacyGuard V1.1 : acces local temporaire (8 h max, renouvele au redemarrage).\n"
         + "VISITEUR : " + codes.get(Role.VIEWER) + "\n"
         + "VALIDATEUR : " + codes.get(Role.REVIEWER) + "\n"
         + "ADMIN : " + codes.get(Role.ADMIN) + "\n"
         + "Ces codes restent sur cet ordinateur ; ne pas partager le terminal.\n"; }
    // Used by local HTTP integration tests, not exposed by any HTTP endpoint.
    String testCode(Role role) { return codes.get(role); }
    synchronized Session signIn(String requested, String code) {
        long now = System.currentTimeMillis();
        if (now - failureWindowStart >= 60_000L) { failureWindowStart = now; failedLogins = 0; }
        if (failedLogins >= 10) throw new IllegalArgumentException("Too many login attempts; try later");
        Role role;
        try { role = Role.read(requested); }
        catch (IllegalArgumentException ex) { failedLogins++; throw new IllegalArgumentException("Invalid credentials"); }
        String expected = codes.get(role);
        if (code == null || !MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),code.getBytes(StandardCharsets.UTF_8))) {
            failedLogins++; throw new IllegalArgumentException("Invalid credentials");
        }
        failedLogins = 0;
        sessions.entrySet().removeIf(entry -> entry.getValue().expiresAt() < now);
        if (sessions.size() >= MAX_SESSIONS) throw new IllegalArgumentException("Session capacity exceeded");
        Session session = new Session(random(32),random(24),role,now + SESSION_MS);
        sessions.put(session.token(),session);
        return session;
    }
    Session current(HttpExchange exchange) {
        String cookie = exchange.getRequestHeaders().getFirst("Cookie");
        if (cookie == null || cookie.length() > 4096) return null;
        String token = null;
        for (String part : cookie.split(";")) {
            String trimmed=part.trim();
            if (trimmed.startsWith("LG_SESSION=")) {
                if (token != null) return null;
                token = trimmed.substring("LG_SESSION=".length());
            }
        }
        if (token == null || token.length() != 43) return null;
        Session session = sessions.get(token);
        if (session != null && session.expiresAt() <= System.currentTimeMillis()) { sessions.remove(token); return null; }
        return session;
    }
    void signOut(Session session) { if(session != null) sessions.remove(session.token()); }
    String cookie(Session s) { return "LG_SESSION="+s.token()+"; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800"; }
    String clearCookie() { return "LG_SESSION=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"; }
    static boolean sameOrigin(HttpExchange x, int port) {
        java.util.List<String> origins=x.getRequestHeaders().get("Origin");
        return origins != null && origins.size() == 1 && ("http://127.0.0.1:"+port).equals(origins.get(0));
    }
    static boolean csrf(HttpExchange x, Session session) {
        String supplied=x.getRequestHeaders().getFirst("X-CSRF-Token");
        return supplied != null && supplied.length() == 32 &&
            MessageDigest.isEqual(supplied.getBytes(StandardCharsets.UTF_8),session.csrf().getBytes(StandardCharsets.UTF_8));
    }
}