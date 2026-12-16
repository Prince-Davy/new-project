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
    public record Result(List<Vulnerability> vulnerabilities, int queried, String warning) {}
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
        List<Component> allMaven = components.stream()
                .filter(c -> !c.version().isBlank() && !c.group().isBlank() && !c.name().isBlank())
                .filter(c -> c.purl().startsWith("pkg:maven/") || c.purl().isBlank()).toList();
        List<Component> maven = allMaven.stream().limit(MAX_COMPONENTS).toList();
        if (maven.isEmpty()) return new Result(List.of(), 0, "No queryable Maven components were identified");
        List<Vulnerability> found = new ArrayList<>();
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        StringBuilder warnings = new StringBuilder();
        int checked = 0;
        if (allMaven.size() > MAX_COMPONENTS) warning(warnings, "Online queries are capped at 1000 Maven components per scan");
        for (int start = 0; start < maven.size(); start += BATCH_SIZE) {
            List<Component> batch = maven.subList(start, Math.min(maven.size(), start + BATCH_SIZE));
            Map<Integer,String> pending = new LinkedHashMap<>();
            for (int i = 0; i < batch.size(); i++) pending.put(i, "");
            boolean complete = false;
            for (int page = 0; page < MAX_PAGES && !pending.isEmpty(); page++) {
                List<Integer> indices = new ArrayList<>(pending.keySet());
                List<Object> queries = new ArrayList<>();
                for (int index : indices) {
                    Component c = batch.get(index);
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
                    break;
                }
                List<Object> results = Json.arrayOrEmpty(payload.get("results"));
                if (results.size() != indices.size()) { warning(warnings, "OSV returned a mismatched batch"); break; }
                Map<Integer,String> next = new LinkedHashMap<>();
                for (int i = 0; i < indices.size(); i++) {
                    int index = indices.get(i);
                    Component c = batch.get(index);
                    Map<String,Object> result = Json.objectOrEmpty(results.get(i));
                    for (Object v : Json.arrayOrEmpty(result.get("vulns"))) {
                        String id = Json.string(Json.objectOrEmpty(v).get("id"));
                        if (!SAFE_ID.matcher(id).matches()) continue;
                        String key = id + "|" + c.coordinate() + "|" + c.version();
                        if (seen.add(key)) found.add(new Vulnerability(id, c.coordinate(), c.version(),
                                "https://osv.dev/vulnerability/" + id));
                    }
                    String token = Json.string(result.get("next_page_token"));
                    if (!token.isBlank() && token.length() <= 300) next.put(index, token);
                }
                pending = next;
                if (pending.isEmpty()) complete = true;
            }
            if (!complete) { warning(warnings, "OSV batch pagination or availability prevented full coverage"); break; }
            checked += batch.size();
        }
        if (found.isEmpty() || !enrichDetails) return new Result(List.copyOf(found), checked, warnings.toString());
        Map<String,Map<String,Object>> cached = new HashMap<>();
        List<Vulnerability> enriched = new ArrayList<>();
        int errors = 0;
        for (Vulnerability v : found) {
            if (!cached.containsKey(v.id()) && cached.size() < MAX_DETAILS) {
                try {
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
        return new Result(List.copyOf(enriched), checked, warnings.toString());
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
        if (!b.isEmpty()) b.append("; ");
        b.append(value);
    }
}