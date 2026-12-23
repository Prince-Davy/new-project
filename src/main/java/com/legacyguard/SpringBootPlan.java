package com.legacyguard;

import static com.legacyguard.ReportText.t;

import com.legacyguard.ScanModel.BootOption;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * "Upgrade Spring Boot instead of 30 dependencies": for every Spring Boot line read at scan time,
 * how many known advisories disappear once the BOM-managed versions are applied, and which remain.
 * Computed from OSV affected ranges; not a compatibility or exploitability verdict.
 */
public final class SpringBootPlan {
    private SpringBootPlan() {}

    private record Group(String component, String version, List<Vulnerability> active) {}

    public static Map<String,Object> forScan(Scan scan) {
        var evidence = scan.bootEvidence();
        if (!evidence.available() || "NOT_CHECKED".equals(scan.status())) return Map.of("available", false);
        Map<String, Group> groups = new LinkedHashMap<>();
        for (Vulnerability v : scan.vulnerabilities()) {
            if (v.withdrawn()) continue;
            groups.computeIfAbsent(v.component() + "\u0000" + v.version(),
                    k -> new Group(v.component(), v.version(), new ArrayList<>())).active().add(v);
        }
        // Without OSV ranges (older scans) nothing can be counted reliably.
        if (groups.isEmpty() || groups.values().stream().anyMatch(g -> g.active().stream().anyMatch(v -> v.affectedRanges().isEmpty())))
            return Map.of("available", false);
        Set<String> allIds = new LinkedHashSet<>();
        for (Group g : groups.values()) g.active().forEach(v -> allIds.add(v.id()));
        // Advisories found on probed target versions also count once a Boot line brings those versions.
        Map<String, List<Vulnerability>> known = new LinkedHashMap<>();
        for (var e : groups.entrySet()) known.put(e.getKey(), RemediationPlanner.known(scan, e.getValue().component(), e.getValue().active()));

        String current = evidence.currentVersion();
        List<Map<String,Object>> options = new ArrayList<>();
        for (BootOption option : evidence.options()) {
            Set<String> remaining = new LinkedHashSet<>(), remainingManaged = new LinkedHashSet<>();
            Map<String, List<String>> remainingByComponent = new TreeMap<>();
            List<String> outside = new ArrayList<>();
            for (var ge : groups.entrySet()) {
                Group g = ge.getValue();
                String managed = option.managed().get(g.component());
                String effective = managed == null || MavenVersion.compare(managed, g.version()) < 0 ? g.version() : managed;
                List<String> left = RemediationPlanner.stillAffecting(effective, known.get(ge.getKey()));
                remaining.addAll(left);
                if (managed != null) remainingManaged.addAll(left);
                else outside.add(g.component() + "@" + g.version());
                if (!left.isEmpty()) remainingByComponent.put(g.component() + " " + effective, left);
            }
            // Artifacts not vulnerable today that this line would move to a version with known advisories.
            Set<String> covered = new java.util.HashSet<>();
            for (Group g : groups.values()) covered.add(g.component() + "@" + g.version());
            for (var c : scan.components()) {
                String coordinate = c.group() + ":" + c.name();
                String managed = option.managed().get(coordinate);
                if (managed == null || covered.contains(coordinate + "@" + c.version()) || MavenVersion.compare(managed, c.version()) <= 0) continue;
                List<String> left = RemediationPlanner.stillAffecting(managed, RemediationPlanner.known(scan, coordinate, List.of()));
                if (left.isEmpty()) continue;
                remaining.addAll(left);
                remainingManaged.addAll(left);
                remainingByComponent.put(coordinate + " " + managed, left);
            }
            Map<String,Object> o = new LinkedHashMap<>();
            o.put("version", option.version());
            o.put("change", MavenVersion.changeKind(current, option.version()));
            o.put("migrationNote", migrationNote(current, option.version()));
            o.put("clearedAdvisories", (int) allIds.stream().filter(id -> !remaining.contains(id)).count());
            o.put("remainingAdvisories", remaining.size());
            o.put("remainingOnBomManaged", remainingManaged.size());
            o.put("outsideBom", outside);
            o.put("remainingByComponent", remainingByComponent);
            options.add(o);
        }
        Map<String,Object> bestSameMajor = null, fullFix = null, fewest = null;
        for (var o : options) {
            int left = (Integer) o.get("remainingAdvisories"), managedLeft = (Integer) o.get("remainingOnBomManaged");
            if (!"MAJOR".equals(o.get("change"))
                    && (bestSameMajor == null || left <= (Integer) bestSameMajor.get("remainingAdvisories"))) bestSameMajor = o;
            if (fullFix == null && managedLeft == 0) fullFix = o;
            if (fewest == null || managedLeft < (Integer) fewest.get("remainingOnBomManaged")) fewest = o;
        }
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("available", true);
        out.put("currentVersion", current);
        out.put("totalAdvisories", allIds.size());
        out.put("options", options);
        out.put("bestSameMajor", bestSameMajor == null ? "" : bestSameMajor.get("version"));
        out.put("fullFixOnBomManaged", fullFix == null ? "" : fullFix.get("version"));
        out.put("fewestOnBomManaged", fewest == null ? "" : fewest.get("version"));
        out.put("summaryLine", summary(current, allIds.size(), bestSameMajor, fullFix != null ? fullFix : fewest, fullFix != null));
        out.put("notice", t("boot.notice", "Versions gérées lues dans les BOM Spring Boot publiés (spring-boot-dependencies et BOM importés). "
                + "Une version fixée explicitement dans votre pom.xml n'est pas remplacée par le BOM. Compatibilité non testée."));
        return out;
    }

    static String migrationNote(String current, String target) {
        String from = MavenVersion.segment(current, 0), to = MavenVersion.segment(target, 0);
        if (from.equals(to)) return t("boot.note.sameMajor", "Même version majeure : suivre les notes de version de chaque ligne mineure.");
        if ("2".equals(from)) return t("boot.note.boot3", "Spring Boot 3+ : Java 17 minimum et migration javax → jakarta ; suivre le guide de migration officiel.");
        return t("boot.note.major", "Changement de version majeure : suivre le guide de migration Spring Boot officiel.");
    }

    private static String summary(String current, int total, Map<String,Object> sameMajor, Map<String,Object> best, boolean full) {
        StringBuilder b = new StringBuilder(t("boot.summary.start", "Spring Boot {0} : ", current));
        if (sameMajor != null)
            b.append(t("boot.summary.sameMajor", "passer à {0} corrige {1} avis sur {2}", sameMajor.get("version"), sameMajor.get("clearedAdvisories"), total));
        if (best != null && (sameMajor == null || !best.get("version").equals(sameMajor.get("version")))) {
            if (sameMajor != null) b.append(t("boot.summary.sep", " ; "));
            b.append(t("boot.summary.best", "{0} corrige {1} avis", best.get("version"), best.get("clearedAdvisories")))
                    .append(full ? t("boot.summary.full", " (toutes les dépendances gérées par Spring Boot)") : "")
                    .append("MAJOR".equals(best.get("change")) ? t("boot.summary.major", ", migration majeure") : "");
        }
        int outside = best == null ? 0 : ((List<?>) best.get("outsideBom")).size();
        if (outside > 0) b.append(t("boot.summary.outside", " ; {0} dépendance(s) hors BOM à mettre à jour séparément", outside));
        return b.append(".").toString();
    }
}
