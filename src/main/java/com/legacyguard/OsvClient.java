package com.legacyguard;

import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.Vulnerability;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Sends Maven package coordinates only, never repository source code, to OSV.dev. */
public final class OsvClient {
    public record Result(List<Vulnerability> vulnerabilities, int queried, String warning) {}
    private final HttpClient http;
    private final URI endpoint;

    public OsvClient() { this(URI.create("https://api.osv.dev/v1/querybatch")); }
    public OsvClient(URI endpoint) {
        this.endpoint = endpoint;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(6)).build();
    }

    public Result check(List<Component> components) {
        List<Component> maven = components.stream()
                .filter(c -> !c.version().isBlank() && !c.group().isBlank() && !c.name().isBlank())
                .filter(c -> c.purl().startsWith("pkg:maven/") || c.purl().isBlank())
                .toList();
        if (maven.isEmpty()) return new Result(List.of(), 0, "No Maven components with coordinates could be checked");
        List<Vulnerability> found = new ArrayList<>();
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        int checked = 0;
        for (int start = 0; start < maven.size(); start += 100) {
            List<Component> batch = maven.subList(start, Math.min(maven.size(), start + 100));
            List<Object> queries = new ArrayList<>();
            for (Component c : batch) queries.add(Map.of("package", Map.of("ecosystem", "Maven", "name", c.coordinate()), "version", c.version()));
            String json = Json.stringify(Map.of("queries", queries));
            HttpRequest req = HttpRequest.newBuilder(endpoint)
                    .timeout(Duration.ofSeconds(20))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .header("User-Agent", "LegacyGuard-MVP/0.1")
                    .POST(HttpRequest.BodyPublishers.ofString(json)).build();
            try {
                HttpResponse<String> response = http.send(req, HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() != 200)
                    return new Result(List.copyOf(found), checked, "OSV returned HTTP " + response.statusCode() + "; results are incomplete");
                Map<String,Object> payload = Json.object(Json.parse(response.body()));
                List<Object> results = Json.arrayOrEmpty(payload.get("results"));
                if (results.size() != batch.size())
                    return new Result(List.copyOf(found), checked, "OSV returned a mismatched batch; results are incomplete");
                for (int i = 0; i < batch.size(); i++) {
                    Component c = batch.get(i);
                    Map<String,Object> result = Json.objectOrEmpty(results.get(i));
                    for (Object v : Json.arrayOrEmpty(result.get("vulns"))) {
                        String id = Json.string(Json.objectOrEmpty(v).get("id"));
                        if (id.isBlank() || id.length() > 200) continue;
                        String key = id + "|" + c.coordinate() + "|" + c.version();
                        if (seen.add(key)) found.add(new Vulnerability(id, c.coordinate(), c.version(),
                                "https://osv.dev/vulnerability/" + java.net.URLEncoder.encode(id, java.nio.charset.StandardCharsets.UTF_8)));
                    }
                }
                checked += batch.size();
            } catch (IOException ex) {
                return new Result(List.copyOf(found), checked, "OSV unavailable (network error); results are incomplete");
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                return new Result(List.copyOf(found), checked, "OSV query interrupted; results are incomplete");
            } catch (IllegalArgumentException ex) {
                return new Result(List.copyOf(found), checked, "OSV response could not be interpreted; results are incomplete");
            }
        }
        return new Result(List.copyOf(found), checked, "");
    }
}