package com.legacyguard;

import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Pure, conservative projection of an OSV detail record to a single affected Maven component. */
public final class OsvEnrichment {
    private OsvEnrichment() {}

    public static Vulnerability enrich(Vulnerability existing, Map<String,Object> detail) {
        if (!existing.id().equals(Json.string(detail.get("id"))))
            throw new IllegalArgumentException("OSV detail ID mismatch");
        LinkedHashSet<String> aliases = new LinkedHashSet<>();
        for (Object x : Json.arrayOrEmpty(detail.get("aliases"))) {
            String a = Json.string(x);
            if (!a.isBlank() && a.length() <= 100 && aliases.size() < 15) aliases.add(a);
        }
        String severity = severityValue(Json.objectOrEmpty(detail.get("database_specific")).get("severity"));
        String source = severity.equals("UNKNOWN") ? "" : "OSV database_specific";
        String vector = vector(Json.arrayOrEmpty(detail.get("severity")));
        LinkedHashSet<String> fixed = new LinkedHashSet<>();
        for (Object x : Json.arrayOrEmpty(detail.get("affected"))) {
            Map<String,Object> affected = Json.objectOrEmpty(x);
            Map<String,Object> pkg = Json.objectOrEmpty(affected.get("package"));
            if (!"Maven".equalsIgnoreCase(Json.string(pkg.get("ecosystem"))) ||
                    !existing.component().equals(Json.string(pkg.get("name")))) continue;
            if (severity.equals("UNKNOWN")) {
                severity = severityValue(Json.objectOrEmpty(affected.get("ecosystem_specific")).get("severity"));
                if (!severity.equals("UNKNOWN")) source = "OSV ecosystem_specific";
            }
            if (severity.equals("UNKNOWN")) {
                severity = severityValue(Json.objectOrEmpty(affected.get("database_specific")).get("severity"));
                if (!severity.equals("UNKNOWN")) source = "OSV affected.database_specific";
            }
            if (vector.isBlank()) vector = vector(Json.arrayOrEmpty(affected.get("severity")));
            for (Object rangeObj : Json.arrayOrEmpty(affected.get("ranges"))) {
                Map<String,Object> range = Json.objectOrEmpty(rangeObj);
                if (!"ECOSYSTEM".equals(Json.string(range.get("type")))) continue;
                for (Object eventObj : Json.arrayOrEmpty(range.get("events"))) {
                    String value = Json.string(Json.objectOrEmpty(eventObj).get("fixed"));
                    if (!value.isBlank() && value.length() < 100 && fixed.size() < 12) fixed.add(value);
                }
            }
        }
        return new Vulnerability(existing.id(), existing.component(), existing.version(), existing.sourceUrl(),
                limit(Json.string(detail.get("summary")), 400), List.copyOf(aliases), severity,
                source, limit(vector, 250), List.copyOf(fixed), limit(Json.string(detail.get("published")), 60),
                true, !Json.string(detail.get("withdrawn")).isBlank());
    }

    private static String limit(String s, int max) { return s.length() > max ? s.substring(0, max) : s; }
    private static String severityValue(Object raw) {
        if (!(raw instanceof String s)) return "UNKNOWN";
        String normalized = s.trim().toUpperCase(Locale.ROOT);
        return switch (normalized) {
            case "CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW" -> normalized;
            default -> "UNKNOWN";
        };
    }
    private static String vector(List<Object> severity) {
        for (Object s : severity) {
            Map<String,Object> item = Json.objectOrEmpty(s);
            String score = Json.string(item.get("score"));
            String type = Json.string(item.get("type"));
            if (type.startsWith("CVSS") && (score.startsWith("CVSS:") || score.matches("[0-9]+(\\.[0-9]+)?")))
                return score;
        }
        return "";
    }
}