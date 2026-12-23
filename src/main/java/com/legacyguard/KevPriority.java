package com.legacyguard;

import static com.legacyguard.ReportText.t;

import com.legacyguard.ScanModel.EpssEvidence;
import com.legacyguard.ScanModel.EpssScore;
import com.legacyguard.ScanModel.KevEvidence;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Exploitation signals used to order findings: CISA KEV (observed exploitation) first,
 * then FIRST EPSS at or above {@link #EPSS_ATTENTION}, then the existing severity triage.
 * KEV groups are deterministic: highest calculated CVSS base first, then component name. */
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

    /** KEV findings grouped by family (same groupId and version: spring-beans and spring-webmvc 5.3.7 are one
     * line), highest CVSS base first; CVEs ordered likewise inside a group. */
    public static List<Group> groups(List<Vulnerability> advisories, KevEvidence evidence) {
        Map<String, Map<String, Double>> byFamily = new LinkedHashMap<>();
        Map<String, String[]> coordinates = new LinkedHashMap<>();
        Map<String, Set<String>> artifacts = new LinkedHashMap<>();
        for (Vulnerability advisory : advisories) {
            List<String> cves = matchedCves(advisory, evidence);
            if (cves.isEmpty()) continue;
            int colon = advisory.component().indexOf(':');
            String group = colon > 0 ? advisory.component().substring(0, colon) : advisory.component();
            String key = group + "\u0000" + advisory.version();
            coordinates.putIfAbsent(key, new String[] {group, advisory.version()});
            artifacts.computeIfAbsent(key, k -> new java.util.TreeSet<>()).add(advisory.component());
            Map<String, Double> scores = byFamily.computeIfAbsent(key, k -> new LinkedHashMap<>());
            double score = cvss(advisory);
            for (String cve : cves) scores.merge(cve, score, Math::max);
        }
        List<Group> result = new ArrayList<>();
        for (var entry : byFamily.entrySet()) {
            List<String> ordered = entry.getValue().entrySet().stream()
                    .sorted(Map.Entry.<String, Double>comparingByValue().reversed()
                            .thenComparing(Map.Entry.comparingByKey()))
                    .map(Map.Entry::getKey).toList();
            double max = entry.getValue().values().stream().mapToDouble(Double::doubleValue).max().orElse(-1.0);
            String[] c = coordinates.get(entry.getKey());
            Set<String> members = artifacts.get(entry.getKey());
            String label = members.size() == 1 ? members.iterator().next()
                    : c[0] + " (" + String.join(", ", members.stream().map(m -> m.substring(m.indexOf(':') + 1)).toList()) + ")";
            result.add(new Group(label, c[1], ordered, max));
        }
        result.sort(Comparator.comparingDouble(Group::maxCvss).reversed()
                .thenComparing(Group::component).thenComparing(Group::version));
        return List.copyOf(result);
    }

    /** At most {@link #MAX_SUMMARY_LINES} lines: every family when they fit, else the first ones and an overflow
     * line, so that the EPSS and Spring Boot decisions always stay visible in a five-line summary. */
    public static List<String> summaryLines(List<Vulnerability> advisories, KevEvidence evidence) {
        List<Group> groups = groups(advisories, evidence);
        int named = groups.size() <= MAX_SUMMARY_LINES ? groups.size() : MAX_SUMMARY_LINES - 1;
        List<String> lines = new ArrayList<>();
        for (Group group : groups.subList(0, named))
            lines.add(t("kev.line", "CISA KEV : {0} @ {1} ({2}) : exploitation observée dans la nature ; "
                    + "prioriser l'analyse de l'exposition et la correction.", group.component(), group.version(), String.join(", ", group.cves())));
        int hidden = groups.size() - named;
        if (hidden > 0)
            lines.add(hidden == 1 ? t("kev.more.one", "CISA KEV : {0} autre composant avec exploitation observée ; voir le détail des avis.", hidden)
                    : t("kev.more.many", "CISA KEV : {0} autres composants avec exploitation observée ; voir le détail des avis.", hidden));
        return List.copyOf(lines);
    }

    /** Indicative EPSS threshold (10 % probability of exploitation activity within 30 days). */
    public static final double EPSS_ATTENTION = 0.10;

    /** Highest EPSS score among the advisory's CVE identifiers, when the snapshot has one. */
    public static Optional<EpssScore> epss(Vulnerability advisory, EpssEvidence evidence) {
        if (advisory.withdrawn() || !evidence.available()) return Optional.empty();
        List<String> ids = new ArrayList<>();
        ids.add(advisory.id());
        ids.addAll(advisory.aliases());
        EpssScore best = null;
        for (String raw : ids) {
            EpssScore score = evidence.scores().get(raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT));
            if (score != null && (best == null || score.epss() > best.epss())) best = score;
        }
        return Optional.ofNullable(best);
    }

    private static double epssValue(Vulnerability advisory, EpssEvidence evidence) {
        return epss(advisory, evidence).map(EpssScore::epss).orElse(-1.0);
    }

    /** 0 = CISA KEV, 1 = EPSS at or above the attention threshold, 2 = everything else. */
    public static int exploitTier(Vulnerability advisory, KevEvidence kev, EpssEvidence epss) {
        if (isKev(advisory, kev)) return 0;
        return epssValue(advisory, epss) >= EPSS_ATTENTION ? 1 : 2;
    }

    /** Ordering for tables and exports: exploitation tier, then the caller's order, then EPSS descending. */
    public static Comparator<Vulnerability> exploitOrder(KevEvidence kev, EpssEvidence epss,
                                                         Comparator<Vulnerability> then) {
        return Comparator.comparingInt((Vulnerability v) -> exploitTier(v, kev, epss))
                .thenComparing(then)
                .thenComparing(Comparator.comparingDouble((Vulnerability v) -> epssValue(v, epss)).reversed());
    }

    /** Stable order for exports: KEV, then EPSS ≥ threshold (highest first), then the original order. */
    public static List<Vulnerability> exploitFirst(List<Vulnerability> advisories, KevEvidence kev, EpssEvidence epss) {
        List<Vulnerability> copy = new ArrayList<>(advisories);
        copy.sort(Comparator.comparingInt((Vulnerability v) -> exploitTier(v, kev, epss))
                .thenComparing((a, b) -> exploitTier(a, kev, epss) == 1
                        ? Double.compare(epssValue(b, epss), epssValue(a, epss)) : 0));
        return List.copyOf(copy);
    }

    private static String shortName(String component) {
        int colon = component.lastIndexOf(':');
        return colon >= 0 ? component.substring(colon + 1) : component;
    }

    /** One summary line for non-KEV advisories with EPSS at or above the threshold, or none. */
    public static Optional<String> epssSummaryLine(List<Vulnerability> advisories, KevEvidence kev, EpssEvidence epss) {
        Map<String, Double> components = new LinkedHashMap<>();
        int count = 0;
        for (Vulnerability v : advisories) {
            if (exploitTier(v, kev, epss) != 1) continue;
            count++;
            components.merge(shortName(v.component()) + " " + v.version(), epssValue(v, epss), Math::max);
        }
        if (count == 0) return Optional.empty();
        List<String> names = components.entrySet().stream()
                .sorted(Map.Entry.<String, Double>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                .map(Map.Entry::getKey).toList();
        String listed = String.join(", ", names.subList(0, Math.min(3, names.size())))
                + (names.size() > 3 ? " (+" + (names.size() - 3) + ")" : "");
        return Optional.of(t("epss.line", "EPSS ≥ 10 % : {0} avis hors KEV avec une probabilité élevée d'exploitation sous 30 jours ({1}) ; "
                + "à traiter juste après les failles KEV.", count, listed));
    }

    /** Stable order for tables and exports: KEV-listed advisories first, existing order otherwise. */
    public static List<Vulnerability> kevFirst(List<Vulnerability> advisories, KevEvidence evidence) {
        List<Vulnerability> copy = new ArrayList<>(advisories);
        copy.sort(Comparator.comparingInt((Vulnerability v) -> isKev(v, evidence) ? 0 : 1));
        return List.copyOf(copy);
    }
}
