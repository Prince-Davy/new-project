package com.legacyguard;

import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.Vulnerability;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.ExecutionException;

/** Opt-in OSV querybatch + bounded detail enrichment. Sends Maven coordinates, never source code. */
public final class OsvClient {
    /** Index refers to the original, deduplicated SBOM component list, not a Maven batch position. */
    public record QueryGap(int index, String reason) {}
    public record Result(List<Vulnerability> vulnerabilities, int queried, String warning, List<QueryGap> gaps) {
        public Result {
            vulnerabilities = List.copyOf(vulnerabilities);
            gaps = List.copyOf(gaps);
        }
        public Result(List<Vulnerability> vulnerabilities, int queried, String warning) {
            this(vulnerabilities, queried, warning, List.of());
        }
    }
    private static final int BATCH_SIZE = 100;
    private static final int MAX_COMPONENTS = 1000;
    private static final int MAX_DETAILS = 400;
    private static final int DETAIL_WORKERS = 4;
    private static final long DETAILS_BUDGET_NANOS = Duration.ofSeconds(45).toNanos();
    private static final int MAX_PAGES = 4;
    private static final int MAX_RESPONSE = 1_500_000;
    private static final Pattern SAFE_ID = Pattern.compile("[A-Za-z0-9._-]{1,120}");
    private final HttpClient http;
    private final URI endpoint;

    public OsvClient() { this(URI.create("https://api.osv.dev/v1/querybatch")); }
    public OsvClient(URI endpoint) {
        this.endpoint = endpoint;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(6)).build();
    }

    public Result check(List<Component> components) { return query(components, true); }

    /** Query IDs without fetching advisory details: appropriate for one-candidate verification. */
    public Result checkIds(List<Component> components) { return query(components, false); }

    private Result query(List<Component> components, boolean enrichDetails) {
        // Every input index is explicitly either fully queried or has a documented reason.
        // Partial pagination, unavailable OSV and unsupported ecosystems must never count as checked.
        boolean[] completed = new boolean[components.size()];
        Map<Integer,String> notQueried = new LinkedHashMap<>();
        List<Integer> eligible = new ArrayList<>();
        for (int i = 0; i < components.size(); i++) {
            Component c = components.get(i);
            if (c.name().isBlank() || c.group().isBlank()) {
                notQueried.put(i, "MISSING_COORDINATES");
            } else if (c.version().isBlank()) {
                notQueried.put(i, "MISSING_VERSION");
            } else if (!c.purl().isBlank() && !c.purl().startsWith("pkg:maven/")) {
                notQueried.put(i, "UNSUPPORTED_ECOSYSTEM");
            } else {
                eligible.add(i);
            }
        }
        StringBuilder warnings = new StringBuilder();
        if (eligible.isEmpty()) warning(warnings, "No queryable Maven components were identified");
        if (eligible.size() > MAX_COMPONENTS) {
            warning(warnings, "Online queries are capped at 1000 Maven components per scan");
            for (int i = MAX_COMPONENTS; i < eligible.size(); i++)
                notQueried.put(eligible.get(i), "QUERY_LIMIT");
        }
        int allowed = Math.min(eligible.size(), MAX_COMPONENTS);
        List<Vulnerability> found = new ArrayList<>();
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        for (int start = 0; start < allowed; start += BATCH_SIZE) {
            int end = Math.min(allowed, start + BATCH_SIZE);
            Map<Integer,String> pending = new LinkedHashMap<>();
            for (int i = start; i < end; i++) pending.put(eligible.get(i), "");
            boolean aborted = false;
            for (int page = 0; page < MAX_PAGES && !pending.isEmpty(); page++) {
                List<Integer> indices = new ArrayList<>(pending.keySet());
                List<Object> queries = new ArrayList<>();
                for (int index : indices) {
                    Component c = components.get(index);
                    Map<String,Object> query = new LinkedHashMap<>();
                    query.put("package", Map.of("ecosystem", "Maven", "name", c.coordinate()));
                    query.put("version", c.version());
                    if (!pending.get(index).isEmpty()) query.put("page_token", pending.get(index));
                    queries.add(query);
                }
                Map<String,Object> payload;
                try {
                    payload = postJson(Map.of("queries", queries));
                } catch (IOException | InterruptedException | IllegalArgumentException ex) {
                    if (ex instanceof InterruptedException) Thread.currentThread().interrupt();
                    warning(warnings, "OSV query failed; results may be incomplete");
                    for (int index : indices) notQueried.put(index, "OSV_REQUEST_FAILED");
                    aborted = true;
                    break;
                }
                List<Object> results = Json.arrayOrEmpty(payload.get("results"));
                if (results.size() != indices.size()) {
                    warning(warnings, "OSV returned a mismatched batch");
                    for (int index : indices) notQueried.put(index, "OSV_INVALID_RESPONSE");
                    aborted = true;
                    break;
                }
                Map<Integer,String> next = new LinkedHashMap<>();
                for (int i = 0; i < indices.size(); i++) {
                    int index = indices.get(i);
                    Object resultValue = results.get(i);
                    if (!(resultValue instanceof Map<?,?>)) {
                        notQueried.put(index, "OSV_INVALID_RESPONSE");
                        warning(warnings, "OSV returned a malformed component response");
                        continue;
                    }
                    Component c = components.get(index);
                    Map<String,Object> result = Json.objectOrEmpty(resultValue);
                    Object rawVulns = result.get("vulns");
                    Object rawToken = result.get("next_page_token");
                    if ((rawVulns != null && !(rawVulns instanceof List<?>))
                            || (rawToken != null && !(rawToken instanceof String))) {
                        notQueried.put(index, "OSV_INVALID_RESPONSE");
                        warning(warnings, "OSV returned an invalid component payload");
                        continue;
                    }
                    for (Object v : Json.arrayOrEmpty(rawVulns)) {
                        String id = Json.string(Json.objectOrEmpty(v).get("id"));
                        if (!SAFE_ID.matcher(id).matches()) continue;
                        String key = id + "|" + c.coordinate() + "|" + c.version();
                        if (seen.add(key)) found.add(new Vulnerability(id, c.coordinate(), c.version(),
                                "https://osv.dev/vulnerability/" + id));
                    }
                    String token = Json.string(rawToken);
                    if (token.length() > 300) {
                        notQueried.put(index, "OSV_INVALID_RESPONSE");
                        warning(warnings, "OSV returned an oversized pagination token");
                    } else if (!token.isBlank()) {
                        next.put(index, token);
                    } else {
                        completed[index] = true; // Entire page sequence was returned for this component.
                    }
                }
                pending = next;
            }
            if (!pending.isEmpty()) {
                if (!aborted) warning(warnings, "OSV batch pagination or availability prevented full coverage");
                for (int index : pending.keySet())
                    notQueried.putIfAbsent(index, aborted ? "OSV_REQUEST_FAILED" : "OSV_PAGINATION_LIMIT");
                aborted = true;
            }
            if (aborted) {
                for (int i = end; i < allowed; i++)
                    notQueried.put(eligible.get(i), "NOT_ATTEMPTED_AFTER_FAILURE");
                break;
            }
        }

        List<Vulnerability> output = found;
        if (!found.isEmpty() && enrichDetails) {
            // Keep detail fetching bounded and per-scan only. An advisory shared by
            // multiple components is fetched once; no cross-client/global cache.
            var distinct = new LinkedHashSet<String>();
            for (Vulnerability v : found) distinct.add(v.id());
            ExecutorService pool = Executors.newFixedThreadPool(DETAIL_WORKERS);
            Map<String,Future<Map<String,Object>>> lookups = new LinkedHashMap<>();
            long deadline = System.nanoTime() + DETAILS_BUDGET_NANOS;
            try {
                for (String id : distinct) {
                    if (lookups.size() >= MAX_DETAILS) break;
                    lookups.put(id, pool.submit(() -> {
                        try { return getDetail(id); }
                        catch (IOException | InterruptedException | IllegalArgumentException ex) {
                            if (ex instanceof InterruptedException) Thread.currentThread().interrupt();
                            return Map.of();
                        }
                    }));
                }
                List<Vulnerability> enriched = new ArrayList<>();
                int errors = 0;
                for (Vulnerability v : found) {
                    Map<String,Object> detail = Map.of();
                    Future<Map<String,Object>> task = lookups.get(v.id());
                    if (task != null && !Thread.currentThread().isInterrupted()) {
                        try {
                            long remaining = deadline - System.nanoTime();
                            if (remaining > 0) detail = task.get(remaining, TimeUnit.NANOSECONDS);
                        } catch (InterruptedException ex) {
                            Thread.currentThread().interrupt();
                        } catch (TimeoutException | ExecutionException ex) {
                            // Fail closed: preserve the advisory ID; no fabricated details.
                        }
                    }
                    if (detail.isEmpty()) { enriched.add(v); errors++; continue; }
                    try { enriched.add(OsvEnrichment.enrich(v, detail)); }
                    catch (IllegalArgumentException ex) { enriched.add(v); errors++; }
                }
                if (errors > 0) warning(warnings, errors
                        + " findings could not be enriched with OSV detail metadata"
                        + " (max " + MAX_DETAILS + " distinct advisories, 45s budget, 4 workers)");
                output = enriched;
            } finally {
                for (Future<?> task : lookups.values()) task.cancel(true);
                pool.shutdownNow();
            }
        }
        List<QueryGap> gaps = new ArrayList<>();
        int checked = 0;
        for (int i = 0; i < components.size(); i++) {
            if (completed[i]) checked++;
            else gaps.add(new QueryGap(i, notQueried.getOrDefault(i, "NOT_ATTEMPTED_AFTER_FAILURE")));
        }
        return new Result(List.copyOf(output), checked, warnings.toString(), List.copyOf(gaps));
    }

    /**
     * OSV details for advisories already found (e.g. on target versions): same bounds as a scan
     * (400 distinct advisories, 4 workers, 45 s). An advisory whose details cannot be read is returned as is.
     */
    public List<Vulnerability> enrich(List<Vulnerability> found) {
        if (found.isEmpty()) return List.of();
        var distinct = new LinkedHashSet<String>();
        for (Vulnerability v : found) if (SAFE_ID.matcher(v.id()).matches()) distinct.add(v.id());
        ExecutorService pool = Executors.newFixedThreadPool(DETAIL_WORKERS);
        Map<String,Future<Map<String,Object>>> lookups = new LinkedHashMap<>();
        long deadline = System.nanoTime() + DETAILS_BUDGET_NANOS;
        try {
            for (String id : distinct) {
                if (lookups.size() >= MAX_DETAILS) break;
                lookups.put(id, pool.submit(() -> {
                    try { return getDetail(id); }
                    catch (IOException | InterruptedException | IllegalArgumentException ex) {
                        if (ex instanceof InterruptedException) Thread.currentThread().interrupt();
                        return Map.of();
                    }
                }));
            }
            List<Vulnerability> out = new ArrayList<>();
            for (Vulnerability v : found) {
                Map<String,Object> detail = Map.of();
                Future<Map<String,Object>> task = lookups.get(v.id());
                if (task != null && !Thread.currentThread().isInterrupted()) {
                    try {
                        long remaining = deadline - System.nanoTime();
                        if (remaining > 0) detail = task.get(remaining, TimeUnit.NANOSECONDS);
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    } catch (TimeoutException | ExecutionException ex) {
                        // keep the bare advisory
                    }
                }
                try { out.add(detail.isEmpty() ? v : OsvEnrichment.enrich(v, detail)); }
                catch (IllegalArgumentException ex) { out.add(v); }
            }
            return List.copyOf(out);
        } finally {
            for (Future<?> task : lookups.values()) task.cancel(true);
            pool.shutdownNow();
        }
    }

    private Map<String,Object> postJson(Object value) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(endpoint)
                .timeout(Duration.ofSeconds(20)).header("Content-Type", "application/json")
                .header("Accept", "application/json").header("User-Agent", "LegacyGuard-MVP/0.4")
                .POST(HttpRequest.BodyPublishers.ofString(Json.stringify(value))).build();
        return sendJson(request);
    }
    private Map<String,Object> getDetail(String id) throws IOException, InterruptedException {
        URI uri = endpoint.resolve("vulns/" + id);
        HttpRequest request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(8))
                .header("Accept", "application/json").header("User-Agent", "LegacyGuard-MVP/0.4").GET().build();
        return sendJson(request);
    }
    static final int ATTEMPTS = 3;
    private final java.util.concurrent.atomic.AtomicInteger retries = new java.util.concurrent.atomic.AtomicInteger();
    /** Requests sent again after a network error, a timeout, 429 or 5xx, since this client was created. */
    public int retries() { return retries.get(); }
    private static final long[] BACKOFF_MILLIS = {500, 1500};

    /** A definitive answer (4xx other than 429, oversized body): retrying cannot change it. */
    private static final class FinalFailure extends IOException {
        FinalFailure(String message) { super(message); }
    }

    /**
     * Network errors, timeouts, 429 and 5xx are transient on a public API: the same idempotent request is
     * sent again (up to {@value #ATTEMPTS} times) before the component is reported as not checked.
     */
    private Map<String,Object> sendJson(HttpRequest request) throws IOException, InterruptedException {
        IOException last = null;
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            if (attempt > 0) retries.incrementAndGet();
            if (attempt > 0) Thread.sleep(BACKOFF_MILLIS[Math.min(attempt - 1, BACKOFF_MILLIS.length - 1)]);
            try {
                HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
                try (InputStream input = response.body()) {
                    int status = response.statusCode();
                    if (status == 429 || status >= 500) { last = new IOException("OSV HTTP " + status); continue; }
                    if (status != 200) throw new FinalFailure("OSV HTTP " + status);
                    byte[] data = input.readNBytes(MAX_RESPONSE + 1);
                    if (data.length > MAX_RESPONSE) throw new FinalFailure("OSV response exceeds size limit");
                    return Json.object(Json.parse(new String(data, StandardCharsets.UTF_8)));
                }
            } catch (FinalFailure ex) {
                throw ex;
            } catch (IOException ex) {
                last = ex;
            }
        }
        throw last == null ? new IOException("OSV unavailable") : last;
    }
    private static void warning(StringBuilder b, String value) {
        if (b.indexOf(value) >= 0 || b.length() > 3500) return; // Avoid repeated provider errors inflating stored reports.
        if (!b.isEmpty()) b.append("; ");
        b.append(value);
    }
}