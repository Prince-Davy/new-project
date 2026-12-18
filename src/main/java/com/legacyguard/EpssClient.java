package com.legacyguard;

import com.legacyguard.ScanModel.EpssEvidence;
import com.legacyguard.ScanModel.EpssScore;
import com.legacyguard.ScanModel.Vulnerability;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Looks up FIRST EPSS scores for the CVE identifiers found in OSV advisories.
 * Only CVE identifiers are sent to FIRST: no SBOM, component name, version or code.
 * EPSS estimates the probability of exploitation activity in the next 30 days across
 * the internet; it is not a risk score for the analysed application.
 * Any failed request makes the whole snapshot unavailable: a missing score is never shown as "low". */
public final class EpssClient {
    private static final URI OFFICIAL = URI.create("https://api.first.org/data/v1/epss");
    /** FIRST documents a 2000-character maximum for the comma-separated cve parameter. */
    static final int MAX_CVE_PARAM_CHARS = 2000;
    /** Rows per response: each batch stays at or below this count so a single page is complete. */
    static final int MAX_BATCH = 100;
    /** Upper bound of CVEs per scan (about 5 to 10 requests); above it EPSS is reported as not evaluated. */
    static final int MAX_CVES = 1000;
    private static final Duration TTL = Duration.ofHours(24);
    private static final int MAX_RESPONSE = 2 * 1024 * 1024;
    private static final Pattern CVE = Pattern.compile("CVE-[0-9]{4}-[0-9]{4,19}");
    private final HttpClient http;
    private final URI endpoint;
    private final Clock clock;
    private final boolean enabled;
    private final Map<String, Cached> memory = new LinkedHashMap<>();

    private record Cached(Instant fetchedAt, String scoreDate, EpssScore score) {}

    public EpssClient() { this(OFFICIAL, Clock.systemUTC(), true); }
    /** Deterministic tests and offline callers never contact FIRST. */
    static EpssClient disabled() { return new EpssClient(OFFICIAL, Clock.systemUTC(), false); }
    /** Testable with a local HTTP server. */
    public EpssClient(URI endpoint, Clock clock) { this(endpoint, clock, true); }
    private EpssClient(URI endpoint, Clock clock, boolean enabled) {
        this.endpoint = endpoint;
        this.clock = clock;
        this.enabled = enabled;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    public EpssEvidence check(List<Vulnerability> advisories) {
        if (!enabled) return EpssEvidence.unavailable();
        Set<String> cves = new LinkedHashSet<>();
        for (Vulnerability advisory : advisories) {
            if (advisory.withdrawn()) continue;
            addCve(cves, advisory.id());
            for (String alias : advisory.aliases()) addCve(cves, alias);
        }
        if (cves.isEmpty() || cves.size() > MAX_CVES) return EpssEvidence.unavailable();
        return lookup(List.copyOf(cves));
    }

    private static void addCve(Set<String> out, String raw) {
        String value = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        if (CVE.matcher(value).matches()) out.add(value);
    }

    /** Splits CVEs so that each request has at most MAX_BATCH ids and a cve parameter of at most 2000 characters. */
    static List<List<String>> batches(List<String> cves) {
        List<List<String>> out = new ArrayList<>();
        List<String> current = new ArrayList<>();
        int length = 0;
        for (String cve : cves) {
            int added = current.isEmpty() ? cve.length() : cve.length() + 1;
            if (!current.isEmpty() && (current.size() >= MAX_BATCH || length + added > MAX_CVE_PARAM_CHARS)) {
                out.add(List.copyOf(current));
                current.clear();
                length = 0;
                added = cve.length();
            }
            current.add(cve);
            length += added;
        }
        if (!current.isEmpty()) out.add(List.copyOf(current));
        return List.copyOf(out);
    }

    private synchronized EpssEvidence lookup(List<String> cves) {
        Instant now = clock.instant();
        List<String> missing = new ArrayList<>();
        for (String cve : cves) {
            Cached cached = memory.get(cve);
            if (cached == null || !fresh(cached.fetchedAt(), now)) missing.add(cve);
        }
        Map<String, Cached> fetched = new LinkedHashMap<>();
        Set<String> answered = new LinkedHashSet<>();
        for (List<String> batch : batches(missing)) {
            Map<String, Cached> page = fetch(batch, now);
            if (page == null) return EpssEvidence.unavailable(); // Never publish a partial EPSS snapshot.
            fetched.putAll(page);
            answered.addAll(batch);
        }
        // CVEs without a published score are remembered as "no score" for the TTL to avoid refetching.
        for (String cve : answered) memory.put(cve, fetched.getOrDefault(cve, new Cached(now, "", null)));
        Map<String, EpssScore> scores = new LinkedHashMap<>();
        Instant oldest = now;
        String scoreDate = "";
        for (String cve : cves) {
            Cached cached = memory.get(cve);
            if (cached == null) return EpssEvidence.unavailable();
            if (cached.fetchedAt().isBefore(oldest)) oldest = cached.fetchedAt();
            if (cached.score() == null) continue;
            scores.put(cve, cached.score());
            if (cached.scoreDate().compareTo(scoreDate) > 0) scoreDate = cached.scoreDate();
        }
        if (scoreDate.isBlank()) scoreDate = LocalDate.ofInstant(oldest, java.time.ZoneOffset.UTC).toString();
        return new EpssEvidence(true, oldest.toString(), scoreDate, scores);
    }

    private static boolean fresh(Instant fetchedAt, Instant now) {
        return !fetchedAt.isAfter(now) && now.isBefore(fetchedAt.plus(TTL));
    }

    private Map<String, Cached> fetch(List<String> batch, Instant now) {
        String param = String.join(",", batch);
        if (param.length() > MAX_CVE_PARAM_CHARS) return null;
        URI uri = URI.create(endpoint + "?cve=" + URLEncoder.encode(param, StandardCharsets.UTF_8)
                + "&limit=" + MAX_BATCH);
        try {
            HttpRequest request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(12))
                    .header("Accept", "application/json").header("User-Agent", "LegacyGuard-Local")
                    .GET().build();
            HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
            byte[] data;
            try (InputStream input = response.body()) {
                if (response.statusCode() != 200) return null;
                data = input.readNBytes(MAX_RESPONSE + 1);
            }
            if (data.length > MAX_RESPONSE) return null;
            return parse(Json.object(Json.parse(new String(data, StandardCharsets.UTF_8))), batch, now);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return null;
        } catch (IOException | RuntimeException ex) {
            return null;
        }
    }

    private static Map<String, Cached> parse(Map<String, Object> body, List<String> requested, Instant now) {
        if (!"OK".equals(Json.string(body.get("status")))) throw new IllegalArgumentException("EPSS status");
        List<Object> rows = Json.array(body.get("data"));
        if (body.get("total") instanceof Number total && total.longValue() > rows.size())
            throw new IllegalArgumentException("EPSS page incomplete");
        Set<String> asked = Set.copyOf(requested);
        Map<String, Cached> out = new LinkedHashMap<>();
        for (Object row : rows) {
            Map<String, Object> item = Json.object(row);
            String cve = Json.string(item.get("cve")).toUpperCase(Locale.ROOT);
            if (!asked.contains(cve)) throw new IllegalArgumentException("Unrequested EPSS CVE");
            String date = Json.string(item.get("date"));
            LocalDate.parse(date);
            EpssScore score = new EpssScore(number(item.get("epss")), number(item.get("percentile")));
            out.put(cve, new Cached(now, date, score));
        }
        return out;
    }

    private static double number(Object value) {
        if (value instanceof Number n) return n.doubleValue();
        return Double.parseDouble(Json.string(value)); // FIRST returns decimal strings, e.g. "0.999990000".
    }
}
