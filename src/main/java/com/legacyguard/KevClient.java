package com.legacyguard;

import com.legacyguard.ScanModel.KevEvidence;
import com.legacyguard.ScanModel.Vulnerability;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Only correlates OSV CVE IDs/aliases against CISA's public KEV catalog.
 * No SBOM, component name, version or private code is sent to CISA.
 * A KEV listing documents observed exploitation in the wild, not exploitation
 * of this application or continuing activity at scan time. */
public final class KevClient {
    private static final URI OFFICIAL = URI.create(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
    private static final Duration TTL = Duration.ofHours(24);
    private static final int MAX_RESPONSE = 8 * 1024 * 1024;
    private static final Pattern CVE = Pattern.compile("CVE-[0-9]{4}-[0-9]{4,19}");
    private final HttpClient http;
    private final URI endpoint;
    private final Path cachePath;
    private final Clock clock;
    private final boolean enabled;
    private Snapshot memory;

    private record Snapshot(Instant fetchedAt, String catalogDate, Map<String,String> cves) {}

    /** Production instance: one local disk cache for all scans on this machine. */
    public KevClient() {
        this(OFFICIAL, Path.of(System.getenv().getOrDefault("LEGACYGUARD_DATA_DIR", "data/scans"))
                .toAbsolutePath().normalize().resolveSibling("kev-catalog-cache.json"), Clock.systemUTC(), true);
    }
    /** Existing deterministic OSV tests do not require live CISA network access. */
    static KevClient disabled() { return new KevClient(OFFICIAL, Path.of("kev-disabled.json"), Clock.systemUTC(), false); }

    /** Testable with a local HTTP server and a temporary cache path. */
    public KevClient(URI endpoint, Path cachePath, Clock clock) { this(endpoint, cachePath, clock, true); }
    private KevClient(URI endpoint, Path cachePath, Clock clock, boolean enabled) {
        this.endpoint = endpoint;
        this.cachePath = cachePath.toAbsolutePath().normalize();
        this.clock = clock;
        this.enabled = enabled;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    /** The result is deliberately unavailable when the feed is absent or outdated.
     * An absent KEV match must never be treated as proof of no exploitation. */
    public KevEvidence check(List<Vulnerability> advisories) {
        if (!enabled) return KevEvidence.unavailable();
        Set<String> mentioned = new LinkedHashSet<>();
        for (Vulnerability advisory : advisories) {
            if (advisory.withdrawn()) continue;
            addCve(mentioned, advisory.id());
            for (String alias : advisory.aliases()) addCve(mentioned, alias);
        }
        if (mentioned.isEmpty()) return KevEvidence.unavailable();
        Snapshot current = currentCatalog();
        if (current == null) return KevEvidence.unavailable();
        Map<String,String> matches = new LinkedHashMap<>();
        for (String cve : mentioned) {
            String added = current.cves().get(cve);
            if (added != null) matches.put(cve, added);
        }
        return new KevEvidence(true, current.fetchedAt().toString(),
                current.catalogDate(), Map.copyOf(matches));
    }

    private static void addCve(Set<String> out, String raw) {
        String value = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        if (CVE.matcher(value).matches()) out.add(value);
    }

    private synchronized Snapshot currentCatalog() {
        Instant now = clock.instant();
        if (fresh(memory, now)) return memory;
        try {
            Snapshot cached = readCache();
            if (fresh(cached, now)) {
                memory = cached;
                return cached;
            }
        } catch (IOException | RuntimeException ignored) {
            // A corrupted cache is never evidence; try the canonical source.
        }
        try {
            HttpRequest request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(12))
                    .header("Accept", "application/json").header("User-Agent", "LegacyGuard-Local")
                    .GET().build();
            HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
            byte[] data;
            try (InputStream input = response.body()) {
                if (response.statusCode() != 200) return null;
                data = input.readNBytes(MAX_RESPONSE + 1);
            }
            if (data.length > MAX_RESPONSE) return null;
            var feed = Json.object(Json.parse(new String(data, StandardCharsets.UTF_8)));
            Snapshot candidate = parseFeed(feed, now);
            memory = candidate;
            try { saveCache(feed, now); }
            catch (IOException ignored) { /* Network result is usable even if local cache is read-only. */ }
            return candidate;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return null;
        } catch (IOException | RuntimeException ex) {
            return null;
        }
    }

    private static boolean fresh(Snapshot snapshot, Instant now) {
        if (snapshot == null || snapshot.fetchedAt().isAfter(now)) return false;
        return now.isBefore(snapshot.fetchedAt().plus(TTL));
    }

    private Snapshot readCache() throws IOException {
        if (!Files.isRegularFile(cachePath) || Files.size(cachePath) > MAX_RESPONSE * 2L) return null;
        Map<String,Object> wrapper = Json.object(Json.parse(Files.readString(cachePath, StandardCharsets.UTF_8)));
        Instant fetched = Instant.parse(Json.string(wrapper.get("fetchedAt")));
        return parseFeed(Json.object(wrapper.get("feed")), fetched);
    }

    private void saveCache(Map<String,Object> feed, Instant fetchedAt) throws IOException {
        Path parent = cachePath.getParent();
        Files.createDirectories(parent);
        Path temp = Files.createTempFile(parent, "kev-", ".tmp");
        try {
            Files.writeString(temp, Json.stringify(Map.of("fetchedAt", fetchedAt.toString(), "feed", feed)),
                    StandardCharsets.UTF_8);
            try { Files.move(temp, cachePath, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
            catch (java.nio.file.AtomicMoveNotSupportedException ex) {
                Files.move(temp, cachePath, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally { Files.deleteIfExists(temp); }
    }

    private static Snapshot parseFeed(Map<String,Object> data, Instant fetchedAt) {
        String released = Json.string(data.get("dateReleased"));
        if (Json.string(data.get("catalogVersion")).isBlank()) throw new IllegalArgumentException("KEV version missing");
        Instant.parse(released); // Require a date supplied by the actual catalog.
        List<Object> rows = Json.array(data.get("vulnerabilities"));
        if (rows.isEmpty() || rows.size() > 40_000 || !(data.get("count") instanceof Number count)
                || count.longValue() != rows.size())
            throw new IllegalArgumentException("KEV catalog incomplete");
        Map<String,String> matches = new LinkedHashMap<>();
        for (Object row : rows) {
            var item = Json.object(row);
            String cve = Json.string(item.get("cveID")).toUpperCase(Locale.ROOT);
            String dateAdded = Json.string(item.get("dateAdded"));
            if (!CVE.matcher(cve).matches()) throw new IllegalArgumentException("Invalid KEV CVE");
            LocalDate.parse(dateAdded);
            if (matches.putIfAbsent(cve, dateAdded) != null)
                throw new IllegalArgumentException("Duplicate KEV CVE");
        }
        return new Snapshot(fetchedAt, released, Map.copyOf(matches));
    }
}
