package com.legacyguard;

import com.legacyguard.ScanModel.KevEvidence;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Groups CISA KEV matches per component so that every exploited component reaches the summary.
 * Ordering is deterministic: highest calculated CVSS base first, then component name. */
public final class KevPriority {
    /** Number of KEV components named in the executive summary before an overflow line. */
    public static final int MAX_SUMMARY_LINES = 3;

    private KevPriority() {}

    /** One component@version with all its CVEs listed in the KEV snapshot. */
    public record Group(String component, String version, List<String> cves, double maxCvss) {}

    /** All CVE identifiers of a non-withdrawn advisory that are listed in the KEV snapshot. */
    public static List<String> matchedCves(Vulnerability advisory, KevEvidence evidence) {
        if (advisory.withdrawn() || !evidence.available()) return List.of();
        Set<String> out = new LinkedHashSet<>();
        List<String> ids = new ArrayList<>();
        ids.add(advisory.id());
        ids.addAll(advisory.aliases());
        for (String raw : ids) {
            String id = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
            if (evidence.matchedCves().containsKey(id)) out.add(id);
        }
        return List.copyOf(out);
    }

    public static boolean isKev(Vulnerability advisory, KevEvidence evidence) {
        return !matchedCves(advisory, evidence).isEmpty();
    }

    private static double cvss(Vulnerability advisory) {
        return CvssV3.assess(advisory.cvssVector()).map(CvssV3.Score::base).orElse(-1.0);
    }

    /** KEV components ordered by their highest CVSS base score, CVEs ordered likewise inside a group. */
    public static List<Group> groups(List<Vulnerability> advisories, KevEvidence evidence) {
        Map<String, Map<String, Double>> byComponent = new LinkedHashMap<>();
        Map<String, String[]> coordinates = new LinkedHashMap<>();
        for (Vulnerability advisory : advisories) {
            List<String> cves = matchedCves(advisory, evidence);
            if (cves.isEmpty()) continue;
            String key = advisory.component() + "\u0000" + advisory.version();
            coordinates.putIfAbsent(key, new String[] {advisory.component(), advisory.version()});
            Map<String, Double> scores = byComponent.computeIfAbsent(key, k -> new LinkedHashMap<>());
            double score = cvss(advisory);
            for (String cve : cves) scores.merge(cve, score, Math::max);
        }
        List<Group> result = new ArrayList<>();
        for (var entry : byComponent.entrySet()) {
            List<String> ordered = entry.getValue().entrySet().stream()
                    .sorted(Map.Entry.<String, Double>comparingByValue().reversed()
                            .thenComparing(Map.Entry.comparingByKey()))
                    .map(Map.Entry::getKey).toList();
            double max = entry.getValue().values().stream().mapToDouble(Double::doubleValue).max().orElse(-1.0);
            String[] c = coordinates.get(entry.getKey());
            result.add(new Group(c[0], c[1], ordered, max));
        }
        result.sort(Comparator.comparingDouble(Group::maxCvss).reversed()
                .thenComparing(Group::component).thenComparing(Group::version));
        return List.copyOf(result);
    }

    /** Summary lines: up to {@link #MAX_SUMMARY_LINES} named components, then one overflow line. */
    public static List<String> summaryLines(List<Vulnerability> advisories, KevEvidence evidence) {
        List<Group> groups = groups(advisories, evidence);
        List<String> lines = new ArrayList<>();
        for (Group group : groups.subList(0, Math.min(MAX_SUMMARY_LINES, groups.size())))
            lines.add("CISA KEV : " + group.component() + " @ " + group.version()
                    + " (" + String.join(", ", group.cves()) + ") : exploitation observée dans la nature ; "
                    + "prioriser l'analyse de l'exposition et la correction.");
        int hidden = groups.size() - MAX_SUMMARY_LINES;
        if (hidden > 0)
            lines.add("CISA KEV : " + hidden + (hidden == 1 ? " autre composant" : " autres composants")
                    + " avec exploitation observée ; voir le détail des avis.");
        return List.copyOf(lines);
    }

    /** Stable order for tables and exports: KEV-listed advisories first, existing order otherwise. */
    public static List<Vulnerability> kevFirst(List<Vulnerability> advisories, KevEvidence evidence) {
        List<Vulnerability> copy = new ArrayList<>(advisories);
        copy.sort(Comparator.comparingInt((Vulnerability v) -> isKev(v, evidence) ? 0 : 1));
        return List.copyOf(copy);
    }
}
