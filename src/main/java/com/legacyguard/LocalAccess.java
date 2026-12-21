package com.legacyguard;

import com.sun.net.httpserver.HttpExchange;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

/** Ephemeral localhost-only access: possession codes are NOT business identities. */
final class LocalAccess {
    enum Role { VIEWER, REVIEWER, ADMIN;
        static Role read(String value) {
            for (Role role : values()) if (role.name().equals(value)) return role;
            throw new IllegalArgumentException("Unknown access role");
        }
        boolean allows(Role required) { return ordinal() >= required.ordinal(); }
    }
    record Session(String token, String csrf, Role role, long expiresAt, AtomicLong lastActivityAt) { }
    private static final long SESSION_MS = Duration.ofHours(8).toMillis();
    private static final long IDLE_MS = Duration.ofMinutes(30).toMillis();
    private static final int MAX_SESSIONS = 128;
    private final SecureRandom rng = new SecureRandom();
    private final Map<Role,String> codes = new EnumMap<>(Role.class);
    private final ConcurrentHashMap<String,Session> sessions = new ConcurrentHashMap<>();
    private final LongSupplier clock;
    private int failedLogins;
    private long failureWindowStart;

    LocalAccess() { this(System::currentTimeMillis); }
    /** Clock injection is test-only; timeouts remain entirely server-enforced. */
    LocalAccess(LongSupplier clock) {
        this.clock = Objects.requireNonNull(clock);
        this.failureWindowStart = clock.getAsLong();
        for (Role role : Role.values()) codes.put(role, random(24));
    }
    private String random(int n) { byte[] bytes = new byte[n]; rng.nextBytes(bytes); return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }
    String consoleHelp() { return "\nLegacyGuard " + AppInfo.version() + " : codes d'accès local temporaires (8 h au plus, 30 min d'inactivité).\n"
         + "LECTEUR : " + codes.get(Role.VIEWER) + "\n"
         + "VALIDATEUR : " + codes.get(Role.REVIEWER) + "\n"
         + "ADMIN : " + codes.get(Role.ADMIN) + "\n"
         + "Ces codes restent sur cet ordinateur ; ne pas partager le terminal.\n"; }
    String testCode(Role role) { return codes.get(role); } // Not an HTTP endpoint.

    synchronized Session signIn(String requested, String code) {
        long now = clock.getAsLong();
        if (now - failureWindowStart >= 60_000L || now < failureWindowStart) {
            failureWindowStart = now;
            failedLogins = 0;
        }
        if (failedLogins >= 10) throw new IllegalArgumentException("Too many login attempts; try later");
        Role role;
        try { role = Role.read(requested); }
        catch (IllegalArgumentException ex) { failedLogins++; throw new IllegalArgumentException("Invalid credentials"); }
        String expected = codes.get(role);
        if (code == null || !MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),code.getBytes(StandardCharsets.UTF_8))) {
            failedLogins++; throw new IllegalArgumentException("Invalid credentials");
        }
        failedLogins = 0;
        sessions.entrySet().removeIf(entry -> expired(entry.getValue(),now));
        if (sessions.size() >= MAX_SESSIONS) throw new IllegalArgumentException("Session capacity exceeded");
        Session session = new Session(random(32),random(24),role,now + SESSION_MS,new AtomicLong(now));
        sessions.put(session.token(),session);
        return session;
    }
    private static boolean expired(Session session, long now) {
        return now >= session.expiresAt() || now - session.lastActivityAt().get() >= IDLE_MS;
    }
    Session current(HttpExchange exchange) {
        var headers = exchange.getRequestHeaders().get("Cookie");
        if (headers == null || headers.size() != 1) return null;
        String cookie = headers.get(0);
        if (cookie == null || cookie.length() > 4096) return null;
        String token = null;
        for (String part : cookie.split(";")) {
            String trimmed=part.trim();
            if (trimmed.startsWith("LG_SESSION=")) {
                if (token != null) return null;
                token = trimmed.substring("LG_SESSION=".length());
            }
        }
        if (token == null || !token.matches("[A-Za-z0-9_-]{43}")) return null;
        Session session = sessions.get(token);
        if (session == null) return null;
        long now = clock.getAsLong();
        if (expired(session,now)) {
            sessions.remove(token,session);
            return null;
        }
        session.lastActivityAt().accumulateAndGet(now,Math::max);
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
        var headers=x.getRequestHeaders().get("X-CSRF-Token");
        if (headers == null || headers.size() != 1) return false;
        String supplied=headers.get(0);
        return supplied != null && supplied.matches("[A-Za-z0-9_-]{32}") &&
            MessageDigest.isEqual(supplied.getBytes(StandardCharsets.UTF_8),session.csrf().getBytes(StandardCharsets.UTF_8));
    }
}