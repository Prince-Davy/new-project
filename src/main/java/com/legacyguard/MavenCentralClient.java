package com.legacyguard;

import com.legacyguard.ScanModel.ReleaseEvidence;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the public Maven Central metadata (maven-metadata.xml) of vulnerable artifacts so that
 * remediation targets are real, published versions (OSV also cites commercial-only releases).
 * Only groupId/artifactId paths are requested; no SBOM, version inventory or code is sent.
 * An artifact whose metadata cannot be read after several attempts is reported as unreadable.
 */
public final class MavenCentralClient {
    private static final URI OFFICIAL = URI.create("https://repo.maven.apache.org/maven2/");
    private static final Pattern COORDINATE_PART = Pattern.compile("[A-Za-z0-9_.\\-]{1,120}");
    private static final Pattern VERSION = Pattern.compile("<version>\\s*([^<\\s]{1,100})\\s*</version>");
    private static final int MAX_ARTIFACTS = 300;
    private static final int MAX_RESPONSE = 1024 * 1024;
    private static final int PARALLEL = 4;
    private final HttpClient http;
    private final URI base;
    private final Clock clock;
    private final boolean enabled;
    private final Map<String, List<String>> memory = new ConcurrentHashMap<>();
    private final Map<String, String> poms = new ConcurrentHashMap<>();
    private final java.nio.file.Path pomCache;
    /** Published-version lists: fresh for 24 h; an older copy (30 days at most) stands in when Maven Central fails. */
    private final java.nio.file.Path metadataCache;
    static final Duration METADATA_FRESH = Duration.ofHours(24), METADATA_STALE_LIMIT = Duration.ofDays(30);
    private final java.util.concurrent.atomic.AtomicInteger retries = new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicInteger staleReads = new java.util.concurrent.atomic.AtomicInteger();

    /** Requests sent again after a network error, a timeout, 429 or 5xx, since this client was created. */
    public int retries() { return retries.get(); }
    /** Version lists served from an older cached copy because Maven Central could not be read. */
    public int staleReads() { return staleReads.get(); }

    public MavenCentralClient() {
        this(OFFICIAL, Clock.systemUTC(), true, defaultCache());
    }

    /** LEGACYGUARD_MAVEN_CACHE_DIR, else maven-pom-cache next to the scans directory. */
    private static java.nio.file.Path defaultCache() {
        String explicit = System.getenv().getOrDefault("LEGACYGUARD_MAVEN_CACHE_DIR", "");
        if (!explicit.isBlank()) return java.nio.file.Path.of(explicit).toAbsolutePath().normalize();
        return java.nio.file.Path.of(System.getenv().getOrDefault("LEGACYGUARD_DATA_DIR", "data/scans"))
                .toAbsolutePath().normalize().resolveSibling("maven-pom-cache");
    }
    /** Deterministic tests and offline callers never contact Maven Central. */
    static MavenCentralClient disabled() { return new MavenCentralClient(OFFICIAL, Clock.systemUTC(), false, null); }
    /** Testable with a local HTTP server; {@code base} must end with "/". */
    public MavenCentralClient(URI base, Clock clock) { this(base, clock, true, null); }
    /** Testable with a local HTTP server and a temporary POM cache directory. */
    public MavenCentralClient(URI base, Clock clock, java.nio.file.Path pomCache) { this(base, clock, true, pomCache); }
    private MavenCentralClient(URI base, Clock clock, boolean enabled, java.nio.file.Path pomCache) {
        this.pomCache = pomCache;
        this.metadataCache = pomCache == null ? null : pomCache.resolve(".metadata");
        this.base = base;
        this.clock = clock;
        this.enabled = enabled;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    /**
     * "group:artifact" coordinates; returns the published versions of every artifact that could be read.
     * An artifact absent from Maven Central (404) is simply not listed; one that still cannot be read
     * after {@value #ATTEMPTS} attempts (network error, timeout, 429, 5xx) is reported as unreadable,
     * so that a transient failure never silently changes a remediation target.
     */
    public ReleaseEvidence check(Collection<String> coordinates) {
        if (!enabled) return ReleaseEvidence.unavailable();
        List<String> wanted = coordinates.stream().filter(MavenCentralClient::valid).distinct().toList();
        if (wanted.isEmpty() || wanted.size() > MAX_ARTIFACTS) return ReleaseEvidence.unavailable();
        Semaphore slots = new Semaphore(PARALLEL);
        Map<String, CompletableFuture<List<String>>> pending = new LinkedHashMap<>();
        for (String coordinate : wanted) {
            List<String> cached = memory.get(coordinate);
            if (cached != null) { pending.put(coordinate, CompletableFuture.completedFuture(cached)); continue; }
            pending.put(coordinate, CompletableFuture.supplyAsync(() -> {
                slots.acquireUninterruptibly();
                try { return fetch(coordinate); } finally { slots.release(); }
            }));
        }
        Map<String, List<String>> versions = new LinkedHashMap<>();
        List<String> unreadable = new ArrayList<>();
        for (var entry : pending.entrySet()) {
            List<String> list;
            try { list = entry.getValue().get(); }
            catch (Exception ex) { list = null; }
            if (list == null) { unreadable.add(entry.getKey()); continue; }
            memory.put(entry.getKey(), list);
            if (!list.isEmpty()) versions.put(entry.getKey(), list);
        }
        if (versions.isEmpty() && unreadable.size() == wanted.size()) return ReleaseEvidence.unavailable();
        return new ReleaseEvidence(true, clock.instant().toString(), versions, unreadable);
    }

    static boolean valid(String coordinate) {
        String[] parts = coordinate == null ? new String[0] : coordinate.split(":");
        return parts.length == 2 && COORDINATE_PART.matcher(parts[0]).matches()
                && COORDINATE_PART.matcher(parts[1]).matches() && !parts[0].contains("..") && !parts[1].contains("..");
    }

    public boolean enabled() { return enabled; }

    /** Published versions of one artifact, or null when they cannot be read. */
    public List<String> versionsOf(String coordinate) {
        if (!enabled || !valid(coordinate)) return null;
        List<String> cached = memory.get(coordinate);
        if (cached != null) return cached;
        List<String> list = fetch(coordinate);
        if (list == null) return null;            // transient failure: retried on the next call
        memory.put(coordinate, list);
        return list;
    }

    private static final Pattern VERSION_TEXT = Pattern.compile("[A-Za-z0-9_.\\-]{1,100}");

    /**
     * Text of a published POM, or null. Released POMs are immutable, so they are cached on disk.
     * Only the groupId/artifactId/version path is requested.
     */
    public String pom(String coordinate, String version) {
        if (!enabled || !valid(coordinate) || version == null || !VERSION_TEXT.matcher(version).matches()) return null;
        String key = coordinate + ":" + version;
        String cached = poms.get(key);
        if (cached != null) return cached;
        String[] parts = coordinate.split(":");
        String relative = parts[0].replace('.', '/') + "/" + parts[1] + "/" + version + "/" + parts[1] + "-" + version + ".pom";
        java.nio.file.Path file = pomCache == null ? null : pomCache.resolve(relative).normalize();
        try {
            if (file != null && file.startsWith(pomCache) && java.nio.file.Files.isRegularFile(file)
                    && java.nio.file.Files.size(file) <= MAX_RESPONSE) {
                String text = java.nio.file.Files.readString(file, StandardCharsets.UTF_8);
                poms.put(key, text);
                return text;
            }
        } catch (Exception ignored) { /* unreadable cache: fetch again */ }
        String text = get(base.resolve(relative));
        if (text == null) return null;
        poms.put(key, text);
        if (file != null && file.startsWith(pomCache)) {
            try {
                java.nio.file.Files.createDirectories(file.getParent());
                java.nio.file.Path temp = java.nio.file.Files.createTempFile(file.getParent(), "pom-", ".tmp");
                try {
                    java.nio.file.Files.writeString(temp, text, StandardCharsets.UTF_8);
                    java.nio.file.Files.move(temp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                } finally { java.nio.file.Files.deleteIfExists(temp); }
            } catch (Exception ignored) { /* the result is usable without the cache */ }
        }
        return text;
    }

    static final int ATTEMPTS = 3;
    private static final long[] BACKOFF_MILLIS = {400, 1500};
    private static final String NOT_FOUND = "\u0000not-found";

    /** Body of a published file, or null when absent or unreadable. */
    private String get(URI uri) {
        String text = download(uri);
        return text == null || NOT_FOUND.equals(text) ? null : text;
    }

    /**
     * Published versions: the list, an empty list when the artifact is not on Maven Central,
     * or null when it could not be read.
     */
    private List<String> fetch(String coordinate) {
        String[] parts = coordinate.split(":");
        java.nio.file.Path cached = metadataCache == null ? null : metadataCache.resolve(parts[0] + "__" + parts[1] + ".xml").normalize();
        if (cached != null && !cached.startsWith(metadataCache)) cached = null;
        String copy = readCache(cached, METADATA_FRESH);
        if (copy != null) return parse(copy);
        String text = download(base.resolve(parts[0].replace('.', '/') + "/" + parts[1] + "/maven-metadata.xml"));
        if (text == null) {
            String stale = readCache(cached, METADATA_STALE_LIMIT);
            if (stale == null) return null;
            staleReads.incrementAndGet();
            return parse(stale);
        }
        if (NOT_FOUND.equals(text)) return List.of();
        writeCache(cached, text);
        return parse(text);
    }

    private String readCache(java.nio.file.Path file, Duration maxAge) {
        try {
            if (file == null || !java.nio.file.Files.isRegularFile(file) || java.nio.file.Files.size(file) > MAX_RESPONSE) return null;
            var age = Duration.between(java.nio.file.Files.getLastModifiedTime(file).toInstant(), clock.instant());
            return age.compareTo(maxAge) > 0 ? null : java.nio.file.Files.readString(file, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            return null;
        }
    }

    private static void writeCache(java.nio.file.Path file, String text) {
        if (file == null) return;
        try {
            java.nio.file.Files.createDirectories(file.getParent());
            java.nio.file.Path temp = java.nio.file.Files.createTempFile(file.getParent(), "meta-", ".tmp");
            try {
                java.nio.file.Files.writeString(temp, text, StandardCharsets.UTF_8);
                java.nio.file.Files.move(temp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            } finally { java.nio.file.Files.deleteIfExists(temp); }
        } catch (Exception ignored) { /* the result is usable without the cache */ }
    }

    /** 200 → body; 404/410 → NOT_FOUND (definitive); anything else is retried, then null. */
    private String download(URI uri) {
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            if (attempt > 0) {
                retries.incrementAndGet();
                try { Thread.sleep(BACKOFF_MILLIS[Math.min(attempt - 1, BACKOFF_MILLIS.length - 1)]); }
                catch (InterruptedException ex) { Thread.currentThread().interrupt(); return null; }
            }
            try {
                HttpRequest request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10))
                        .header("User-Agent", "LegacyGuard-Local").GET().build();
                HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
                byte[] data;
                try (InputStream input = response.body()) {
                    int status = response.statusCode();
                    if (status == 404 || status == 410) return NOT_FOUND;
                    if (status != 200) continue;
                    data = input.readNBytes(MAX_RESPONSE + 1);
                }
                if (data.length > MAX_RESPONSE) return null;   // oversized: not a transient failure
                return new String(data, StandardCharsets.UTF_8);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                return null;
            } catch (Exception ex) {
                // network error or timeout: next attempt
            }
        }
        return null;
    }

    /** Version list only, read with a bounded pattern: no XML parser, no DTD or entity expansion. */
    static List<String> parse(String xml) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        Matcher m = VERSION.matcher(xml);
        while (m.find() && out.size() < 5_000) out.add(m.group(1));
        return List.copyOf(new ArrayList<>(out));
    }
}
