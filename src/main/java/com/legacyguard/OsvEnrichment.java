package com.legacyguard;

import com.legacyguard.ScanModel.AffectedRange;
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
        var affectedWithVectors = new ArrayList<Map<String,Object>>();
        LinkedHashSet<String> fixed = new LinkedHashSet<>();
        List<AffectedRange> ranges = new ArrayList<>();
        boolean rangesTruncated = false;
        for (Object x : Json.arrayOrEmpty(detail.get("affected"))) {
            Map<String,Object> affected = Json.objectOrEmpty(x);
            Map<String,Object> pkg = Json.objectOrEmpty(affected.get("package"));
            if (!"Maven".equalsIgnoreCase(Json.string(pkg.get("ecosystem"))) ||
                    !existing.component().equals(Json.string(pkg.get("name")))) continue;
            if (!Json.arrayOrEmpty(affected.get("severity")).isEmpty())
                affectedWithVectors.add(affected);
            if (severity.equals("UNKNOWN")) {
                severity = severityValue(Json.objectOrEmpty(affected.get("ecosystem_specific")).get("severity"));
                if (!severity.equals("UNKNOWN")) source = "OSV ecosystem_specific";
            }
            if (severity.equals("UNKNOWN")) {
                severity = severityValue(Json.objectOrEmpty(affected.get("database_specific")).get("severity"));
                if (!severity.equals("UNKNOWN")) source = "OSV affected.database_specific";
            }
            for (Object rangeObj : Json.arrayOrEmpty(affected.get("ranges"))) {
                Map<String,Object> range = Json.objectOrEmpty(rangeObj);
                if (!"ECOSYSTEM".equals(Json.string(range.get("type")))) continue;
                String introduced = null;
                for (Object eventObj : Json.arrayOrEmpty(range.get("events"))) {
                    Map<String,Object> event = Json.objectOrEmpty(eventObj);
                    String value = Json.string(event.get("fixed"));
                    if (!value.isBlank() && value.length() < 100 && fixed.size() < MAX_FIXED) fixed.add(value);
                    String intro = Json.string(event.get("introduced"));
                    String last = Json.string(event.get("last_affected"));
                    if (!intro.isBlank()) {
                        if (introduced != null) rangesTruncated |= !add(ranges, new AffectedRange(introduced, "", ""));
                        introduced = intro;
                    } else if (introduced != null && (!value.isBlank() || !last.isBlank())) {
                        rangesTruncated |= !add(ranges, new AffectedRange(introduced, value, value.isBlank() ? last : ""));
                        introduced = null;
                    }
                }
                if (introduced != null) rangesTruncated |= !add(ranges, new AffectedRange(introduced, "", ""));
            }
        }
        if (!affectedWithVectors.isEmpty()) {
            // OSV package-level vectors supersede global vectors for the matching Maven package.
            // If several entries claim different versions, do not guess which one the query matched.
            Map<String,Object> applicable = affectedWithVectors.size() == 1
                    ? affectedWithVectors.get(0) : null;
            if (affectedWithVectors.size() > 1) {
                var explicit = affectedWithVectors.stream()
                        .filter(a -> Json.arrayOrEmpty(a.get("versions")).stream()
                                .anyMatch(v -> existing.version().equals(Json.string(v)))).toList();
                if (explicit.size() == 1) applicable = explicit.get(0);
            }
            vector = applicable == null ? "" : vector(Json.arrayOrEmpty(applicable.get("severity")));
        }
        var calculated = CvssV3.assess(vector);
        if (calculated.isPresent()) {
            severity = calculated.get().severity();
            source = "CVSS v" + calculated.get().version() + " base calculé depuis le vecteur OSV";
        }
        return new Vulnerability(existing.id(), existing.component(), existing.version(), existing.sourceUrl(),
                limit(Json.string(detail.get("summary")), 400), List.copyOf(aliases), severity,
                source, limit(vector, 250), List.copyOf(fixed), limit(Json.string(detail.get("published")), 60),
                true, !Json.string(detail.get("withdrawn")).isBlank(),
                rangesTruncated ? List.of() : List.copyOf(ranges)); // Incomplete ranges are never used as evidence.
    }

    private static final int MAX_FIXED = 64;
    private static final int MAX_RANGES = 64;

    /** Adds a well-formed range; returns false when the record cannot be represented faithfully. */
    private static boolean add(List<AffectedRange> ranges, AffectedRange range) {
        if (ranges.size() >= MAX_RANGES) return false;
        try {
            ranges.add(new AffectedRange(range.introduced(), range.fixed(), range.lastAffected()));
            return true;
        } catch (IllegalArgumentException ex) {
            return false;
        }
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
        String best = "";
        double bestScore = -1;
        String unscored = "";
        for (Object entry : severity) {
            var item = Json.objectOrEmpty(entry);
            String type = Json.string(item.get("type"));
            String score = Json.string(item.get("score"));
            if (score.length() > 250) continue;
            if ("CVSS_V3".equals(type)) {
                var parsed = CvssV3.assess(score);
                if (parsed.isPresent() && parsed.get().base() > bestScore) {
                    best = score;
                    bestScore = parsed.get().base();
                } else if (unscored.isBlank() && score.startsWith("CVSS:3.")) {
                    unscored = score;
                }
            } else if ("CVSS_V4".equals(type) && score.startsWith("CVSS:4.")
                    && unscored.isBlank()) {
                // Stored for evidence; no CVSS v4 interpretation by this engine.
                unscored = score;
            }
        }
        return !best.isBlank() ? best : unscored;
    }
}
