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

/** Opt-in OSV querybatch + bounded detail enrichment. Sends Maven coordinates, never source code. */
public final class OsvClient {
    /** Index refers to the original, deduplicated SBOM component list, not a Maven batch position. */
    public record QueryGap(int index, String reason) {}
    /** Per-scan measured workload, not security coverage or a network benchmark. */
    public record Performance(int uniqueEligible, int reusedEntries, int batchRequests,
                              int detailRequests, long elapsedMillis) {
        public Performance {
            if (uniqueEligible < 0 || reusedEntries < 0 || batchRequests < 0
                    || detailRequests < 0 || elapsedMillis < 0)
                throw new IllegalArgumentException("Invalid OSV workload counters");
        }
    }
    public record Result(List<Vulnerability> vulnerabilities, int queried, String warning,
                         List<QueryGap> gaps, Performance performance) {
        public Result {
            vulnerabilities = List.copyOf(vulnerabilities);
            gaps = List.copyOf(gaps);
        }
        public Result(List<Vulnerability> vulnerabilities, int queried, String warning, List<QueryGap> gaps) {
            this(vulnerabilities, queried, warning, gaps, new Performance(0, 0, 0, 0, 0));
        }
        public Result(List<Vulnerability> vulnerabilities, int queried, String warning) {
            this(vulnerabilities, queried, warning, List.of());
        }
    }
    private static final int BATCH_SIZE = 100;
    private static final int MAX_COMPONENTS = 1000;
    private static final int MAX_DETAILS = 60;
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
        long started = System.nanoTime();
        int batchRequests = 0;
        int detailRequests = 0;
        // Every input index is explicitly either fully queried or has a documented reason.
        // Partial pagination, unavailable OSV and unsupported ecosystems must never count as checked.
        boolean[] completed = new boolean[components.size()];
        Map<Integer,String> notQueried = new LinkedHashMap<>();
        List<Integer> eligible = new ArrayList<>();
        // OSV's Maven query key is (groupId:artifactId, version); distinct SBOM
        // entries with different PURLs/metadata may still share the same query.
        // Keep one representative per key and fan its result out to all original indices.
        Map<List<String>,Integer> firstByKey = new LinkedHashMap<>();
        Map<Integer,List<Integer>> duplicates = new LinkedHashMap<>();
        int reusedEntries = 0;
        for (int i = 0; i < components.size(); i++) {
            Component c = components.get(i);
            if (c.name().isBlank() || c.group().isBlank()) {
                notQueried.put(i, "MISSING_COORDINATES");
            } else if (c.version().isBlank()) {
                notQueried.put(i, "MISSING_VERSION");
            } else if (!c.purl().isBlank() && !c.purl().startsWith("pkg:maven/")) {
                notQueried.put(i, "UNSUPPORTED_ECOSYSTEM");
            } else {
                Integer first = firstByKey.putIfAbsent(List.of(c.coordinate(), c.version()), i);
                if (first == null) eligible.add(i);
                else {
                    duplicates.computeIfAbsent(first, ignored -> new ArrayList<>()).add(i);
                    reusedEntries++;
                }
            }
        }
        StringBuilder warnings = new StringBuilder();
        if (eligible.isEmpty()) warning(warnings, "No queryable Maven components were identified");
        if (eligible.size() > MAX_COMPONENTS) {
            warning(warnings, "Online queries are capped at 1000 distinct Maven coordinates and versions per scan");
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
                    batchRequests++;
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
            Map<String,Map<String,Object>> cached = new HashMap<>();
            List<Vulnerability> enriched = new ArrayList<>();
            int errors = 0;
            for (Vulnerability v : found) {
                if (!cached.containsKey(v.id()) && cached.size() < MAX_DETAILS) {
                    try {
                        detailRequests++;
                        cached.put(v.id(), getDetail(v.id()));
                    } catch (IOException | InterruptedException | IllegalArgumentException ex) {
                        if (ex instanceof InterruptedException) Thread.currentThread().interrupt();
                        cached.put(v.id(), Map.of());
                    }
                }
                Map<String,Object> detail = cached.get(v.id());
                if (detail == null || detail.isEmpty()) { enriched.add(v); errors++; continue; }
                try { enriched.add(OsvEnrichment.enrich(v, detail)); }
                catch (IllegalArgumentException ex) { enriched.add(v); errors++; }
            }
            if (errors > 0) warning(warnings, errors + " findings could not be enriched with OSV detail metadata (limit " + MAX_DETAILS + " distinct advisories)");
            output = enriched;
        }
        // Propagate COMPLETE or the exact failure reason, not just a representative
        // count: OSV coverage and V1.4 gap diagnostics are per SBOM entry.
        for (var entry : duplicates.entrySet()) {
            int original = entry.getKey();
            for (int duplicate : entry.getValue()) {
                completed[duplicate] = completed[original];
                if (!completed[original])
                    notQueried.put(duplicate,
                            notQueried.getOrDefault(original, "NOT_ATTEMPTED_AFTER_FAILURE"));
            }
        }
        List<QueryGap> gaps = new ArrayList<>();
        int checked = 0;
        for (int i = 0; i < components.size(); i++) {
            if (completed[i]) checked++;
            else gaps.add(new QueryGap(i, notQueried.getOrDefault(i, "NOT_ATTEMPTED_AFTER_FAILURE")));
        }
        long millis = Math.max(0, (System.nanoTime() - started) / 1_000_000L);
        return new Result(List.copyOf(output), checked, warnings.toString(), List.copyOf(gaps),
                new Performance(eligible.size(), reusedEntries, batchRequests, detailRequests, millis));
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
    private Map<String,Object> sendJson(HttpRequest request) throws IOException, InterruptedException {
        HttpResponse<InputStream> response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream input = response.body()) {
            if (response.statusCode() != 200) throw new IOException("OSV HTTP " + response.statusCode());
            byte[] data = input.readNBytes(MAX_RESPONSE + 1);
            if (data.length > MAX_RESPONSE) throw new IOException("OSV response exceeds size limit");
            return Json.object(Json.parse(new String(data, StandardCharsets.UTF_8)));
        }
    }
    private static void warning(StringBuilder b, String value) {
        if (b.indexOf(value) >= 0 || b.length() > 3500) return; // Avoid repeated provider errors inflating stored reports.
        if (!b.isEmpty()) b.append("; ");
        b.append(value);
    }
}