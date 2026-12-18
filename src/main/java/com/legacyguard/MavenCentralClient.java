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
 * An artifact whose metadata cannot be read is simply "not checked": targets stay unverified.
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

    public MavenCentralClient() { this(OFFICIAL, Clock.systemUTC(), true); }
    /** Deterministic tests and offline callers never contact Maven Central. */
    static MavenCentralClient disabled() { return new MavenCentralClient(OFFICIAL, Clock.systemUTC(), false); }
    /** Testable with a local HTTP server; {@code base} must end with "/". */
    public MavenCentralClient(URI base, Clock clock) { this(base, clock, true); }
    private MavenCentralClient(URI base, Clock clock, boolean enabled) {
        this.base = base;
        this.clock = clock;
        this.enabled = enabled;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    /** "group:artifact" coordinates; returns the published versions of every artifact that could be read. */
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
        for (var entry : pending.entrySet()) {
            List<String> list;
            try { list = entry.getValue().get(); }
            catch (Exception ex) { list = null; }
            if (list == null || list.isEmpty()) continue;
            memory.put(entry.getKey(), list);
            versions.put(entry.getKey(), list);
        }
        if (versions.isEmpty()) return ReleaseEvidence.unavailable();
        return new ReleaseEvidence(true, clock.instant().toString(), versions);
    }

    static boolean valid(String coordinate) {
        String[] parts = coordinate == null ? new String[0] : coordinate.split(":");
        return parts.length == 2 && COORDINATE_PART.matcher(parts[0]).matches()
                && COORDINATE_PART.matcher(parts[1]).matches() && !parts[0].contains("..") && !parts[1].contains("..");
    }

    private List<String> fetch(String coordinate) {
        String[] parts = coordinate.split(":");
        URI uri = base.resolve(parts[0].replace('.', '/') + "/" + parts[1] + "/maven-metadata.xml");
        try {
            HttpRequest request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10))
                    .header("User-Agent", "LegacyGuard-Local").GET().build();
            HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
            byte[] data;
            try (InputStream input = response.body()) {
                if (response.statusCode() != 200) return null;
                data = input.readNBytes(MAX_RESPONSE + 1);
            }
            if (data.length > MAX_RESPONSE) return null;
            return parse(new String(data, StandardCharsets.UTF_8));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception ex) {
            return null;
        }
    }

    /** Version list only, read with a bounded pattern: no XML parser, no DTD or entity expansion. */
    static List<String> parse(String xml) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        Matcher m = VERSION.matcher(xml);
        while (m.find() && out.size() < 5_000) out.add(m.group(1));
        return List.copyOf(new ArrayList<>(out));
    }
}
