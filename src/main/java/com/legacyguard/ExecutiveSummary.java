package com.legacyguard;

import com.legacyguard.ScanModel.BootOption;
import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Executive summary model (3.0 lot 1C-S, PR 1): a pure, deterministic computation over a stored scan and the
 * existing plans ({@link SpringBootPlan}, {@link OverrideSnippets}). No network, no file, no text: codes and
 * numbers only, rendered later in French or English. Rules: docs/SYNTHESE_DIRIGEANT_MODELE.md.
 *
 * <p>Principles. A missing value is never a zero: unverified counts are absent, unavailable catalogues are
 * {@code NOT_EVALUATED}. An estimate is never a fix: remediation paths list what would remain, with their new
 * advisories and their limits. A KEV conclusion only covers the CVEs identified at scan time. An advisory absent
 * from a later scan is never proof of a fix.
 */
public final class ExecutiveSummary {
    private ExecutiveSummary() {}

    /** Coverage states, decided in this order: the first matching rule wins. */
    public enum Coverage { UNMEASURED, UNVERIFIED, PARTIAL, COMPLETE }

    /** Causes shown when coverage is not complete, from the existing OSV diagnostics. */
    public enum Cause { NONE, MEASUREMENT_ABSENT, OFFLINE, OSV_UNREACHABLE, INVENTORY_NOT_QUERYABLE, QUERY_LIMIT,
        OSV_RESPONSE_INCOMPLETE, INVENTORY_MISMATCH, MULTIPLE, UNAVAILABLE }

    public enum Severity { CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN }

    static final double EPSS_THRESHOLD = 0.10;
    static final int PRIORITY_ROWS = 8;

    private static final Map<String, Cause> REASONS = Map.of(
            "NOT_REQUESTED", Cause.OFFLINE,
            "OSV_REQUEST_FAILED", Cause.OSV_UNREACHABLE, "OSV_INVALID_RESPONSE", Cause.OSV_UNREACHABLE,
            "NOT_ATTEMPTED_AFTER_FAILURE", Cause.OSV_UNREACHABLE, "OSV_PAGINATION_LIMIT", Cause.OSV_UNREACHABLE,
            "MISSING_COORDINATES", Cause.INVENTORY_NOT_QUERYABLE, "MISSING_VERSION", Cause.INVENTORY_NOT_QUERYABLE,
            "UNSUPPORTED_ECOSYSTEM", Cause.INVENTORY_NOT_QUERYABLE, "QUERY_LIMIT", Cause.QUERY_LIMIT);

    /** One advisory on one full coordinate and version (exact duplicates merged). */
    record Occurrence(String id, String coordinate, String version) {
        String key() { return id + "|" + coordinate + "|" + version; }
    }

    // ---------------------------------------------------------------------------------------------------------
    // Coverage

    static Severity severity(String raw) {
        String s = raw == null ? "" : raw.trim().toUpperCase(java.util.Locale.ROOT);
        if (s.equals("MODERATE")) return Severity.MEDIUM;
        for (Severity v : Severity.values()) if (v.name().equals(s)) return v;
        return Severity.UNKNOWN;
    }

    static Severity worst(Collection<Severity> values) {
        Severity out = null;
        for (Severity s : values) if (s != Severity.UNKNOWN && (out == null || s.ordinal() < out.ordinal())) out = s;
        return out == null ? Severity.UNKNOWN : out;
    }

    /** Inventory entries: distinct coordinate@version pairs, the denominator of every coverage figure. */
    static List<Component> inventory(Scan scan) {
        Map<String, Component> out = new LinkedHashMap<>();
        for (Component c : scan.components()) out.putIfAbsent(c.group() + ":" + c.name() + "@" + c.version(), c);
        return List.copyOf(out.values());
    }

    static Map<String,Object> coverage(Scan scan) {
        var cov = scan.osvCoverage();
        int inventory = scan.components().size();
        Map<String,Integer> reasons = new TreeMap<>();
        for (var g : scan.osvDiagnostics().gaps()) reasons.merge(g.reason(), 1, Integer::sum);
        Set<Cause> causes = new TreeSet<>();
        for (String r : reasons.keySet()) causes.add(REASONS.getOrDefault(r, Cause.UNAVAILABLE));

        Coverage state;
        Cause cause;
        if (!cov.available()) {
            state = Coverage.UNMEASURED; cause = Cause.MEASUREMENT_ABSENT;
        } else if ("NOT_CHECKED".equals(scan.status()) || cov.queried() == 0 || inventory == 0) {
            state = Coverage.UNVERIFIED;
            cause = causes.size() > 1 ? Cause.MULTIPLE : causes.size() == 1 ? causes.iterator().next()
                    : "NOT_CHECKED".equals(scan.status()) ? Cause.OFFLINE : Cause.UNAVAILABLE;
        } else if (!"CHECKED".equals(scan.status()) || cov.total() != inventory || cov.queried() < inventory || !reasons.isEmpty()) {
            state = Coverage.PARTIAL;
            if (causes.size() > 1) cause = Cause.MULTIPLE;
            else if (causes.size() == 1) cause = causes.iterator().next();
            else if (cov.total() != inventory) cause = Cause.INVENTORY_MISMATCH;
            else if (!"CHECKED".equals(scan.status())) cause = Cause.OSV_RESPONSE_INCOMPLETE;
            else cause = Cause.UNAVAILABLE;
        } else {
            state = Coverage.COMPLETE; cause = Cause.NONE;
        }
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("state", state.name());
        out.put("cause", cause.name());
        out.put("inventory", inventory);
        out.put("measured", cov.available());
        out.put("queried", cov.available() ? cov.queried() : null);
        // Always against the real inventory, never against a smaller announced total.
        out.put("notQueried", cov.available() ? inventory - cov.queried() : null);
        out.put("announcedTotal", cov.available() ? cov.total() : null);
        out.put("reasons", reasons);
        List<Map<String,Object>> gaps = new ArrayList<>();
        for (var g : scan.osvDiagnostics().gaps())
            gaps.add(Map.of("component", g.component(), "version", g.version(), "reason", g.reason()));
        out.put("gaps", gaps);
        return out;
    }

    // ---------------------------------------------------------------------------------------------------------
    // Measured counts

    private static List<Vulnerability> active(Scan scan) {
        return scan.vulnerabilities().stream().filter(v -> !v.withdrawn()).toList();
    }

    private static Map<String, Occurrence> occurrences(List<Vulnerability> active) {
        Map<String, Occurrence> out = new TreeMap<>();
        for (Vulnerability v : active) {
            Occurrence o = new Occurrence(v.id(), v.component(), v.version());
            out.putIfAbsent(o.key(), o);
        }
        return out;
    }

    /** Worst severity per occurrence key and per distinct id, over exact duplicates. */
    private static Map<String, Severity> severityBy(List<Vulnerability> active, boolean perId) {
        Map<String, List<Severity>> raw = new TreeMap<>();
        for (Vulnerability v : active)
            raw.computeIfAbsent(perId ? v.id() : new Occurrence(v.id(), v.component(), v.version()).key(),
                    k -> new ArrayList<>()).add(severity(v.severity()));
        Map<String, Severity> out = new TreeMap<>();
        raw.forEach((k, list) -> out.put(k, worst(list)));
        return out;
    }

    private static Set<String> names(Vulnerability v) {
        Set<String> out = new TreeSet<>(v.aliases());
        out.add(v.id());
        return out;
    }

    /** Distinct KEV CVEs among the measured occurrences (one CVE counted once, whatever its ids or components). */
    static Set<String> kevCves(Scan scan, Collection<Vulnerability> records) {
        Set<String> out = new TreeSet<>();
        if (!scan.kevEvidence().available()) return out;
        for (Vulnerability v : records)
            for (String n : names(v)) if (scan.kevEvidence().matchedCves().containsKey(n)) out.add(n);
        return out;
    }

    // ---------------------------------------------------------------------------------------------------------
    // Remediation paths

    /** Advisory records on an exact coordinate@version: installed occurrences and target probes. */
    private static Map<String, List<Vulnerability>> evidence(Scan scan) {
        Map<String, List<Vulnerability>> out = new LinkedHashMap<>();
        for (Vulnerability v : scan.vulnerabilities())
            if (!v.withdrawn()) out.computeIfAbsent(v.component() + "@" + v.version(), k -> new ArrayList<>()).add(v);
        for (Vulnerability v : scan.targetEvidence().advisories())
            if (!v.withdrawn()) out.computeIfAbsent(v.component() + "@" + v.version(), k -> new ArrayList<>()).add(v);
        return out;
    }

    /**
     * One path: effective versions (coordinate -> version), then every advisory still affecting each effective
     * version, qualified by the records of that exact coordinate@version only (never by other target versions).
     */
    private static Map<String,Object> path(Scan scan, String label, String change, Map<String,String> effective,
                                           List<ScanModel.Incoming> incoming, String incomingState,
                                           Collection<String> planIds, Set<String> initialIds, Set<String> identifiedKev) {
        Map<String, List<Vulnerability>> evidence = evidence(scan);
        Map<String, List<Vulnerability>> installedActive = new LinkedHashMap<>();
        for (Vulnerability v : active(scan)) installedActive.computeIfAbsent(v.component() + "@" + v.version(), k -> new ArrayList<>()).add(v);

        Map<String, List<Severity>> sevById = new TreeMap<>();
        Map<String, Set<String>> namesById = new TreeMap<>();
        Set<String> unqualified = new TreeSet<>();
        int moved = 0, probed = 0;
        for (Component c : inventory(scan)) {
            String coordinate = c.group() + ":" + c.name();
            String version = effective.getOrDefault(coordinate, c.version());
            if (!version.equals(c.version())) {
                moved++;
                if (scan.targetEvidence().probed(coordinate, version)) probed++;
            }
            var known = RemediationPlanner.known(scan, coordinate,
                    installedActive.getOrDefault(coordinate + "@" + c.version(), List.of()));
            for (String id : RemediationPlanner.stillAffecting(version, known))
                qualify(id, coordinate + "@" + version, evidence, sevById, namesById, unqualified);
        }
        for (var in : incoming)
            for (String id : in.advisoryIds()) qualify(id, in.coordinate() + "@" + in.version(), evidence, sevById, namesById, unqualified);

        Set<String> ids = new TreeSet<>(sevById.keySet());
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("path", label);
        out.put("nature", "ESTIMATE");
        out.put("change", change);
        out.put("remaining", ids.size());
        out.put("consistentWithPlan", planIds == null || new TreeSet<>(planIds).equals(ids));
        Set<String> fresh = new TreeSet<>(ids);
        fresh.removeAll(initialIds);
        out.put("newAdvisories", fresh.size());
        out.put("newAdvisoryIds", List.copyOf(fresh));
        Map<String,Integer> bySeverity = new LinkedHashMap<>();
        for (Severity s : Severity.values()) bySeverity.put(s.name(), 0);
        sevById.forEach((id, list) -> bySeverity.merge(worst(list).name(), 1, Integer::sum));
        out.put("bySeverity", bySeverity);
        out.put("unqualifiedAdvisoryIds", List.copyOf(unqualified));
        out.put("kev", kevPath(scan, ids, namesById, unqualified, identifiedKev));
        out.put("movedTargets", moved);
        out.put("probedTargets", probed);
        out.put("incoming", incomingState);
        out.put("partialEstimate", probed < moved || !incomingState.equals("COMPLETE") || !unqualified.isEmpty());
        return out;
    }

    private static void qualify(String id, String pair, Map<String, List<Vulnerability>> evidence,
                                Map<String, List<Severity>> sevById, Map<String, Set<String>> namesById, Set<String> unqualified) {
        List<Severity> sev = sevById.computeIfAbsent(id, k -> new ArrayList<>());
        boolean found = false;
        for (Vulnerability v : evidence.getOrDefault(pair, List.of()))
            if (v.id().equals(id)) {
                found = true;
                sev.add(severity(v.severity()));
                namesById.computeIfAbsent(id, k -> new TreeSet<>()).addAll(names(v));
            }
        if (!found) { sev.add(Severity.UNKNOWN); unqualified.add(id); }
    }

    /** KEV on a path: only the CVEs identified at scan time can be concluded; any other CVE is not evaluated. */
    private static Map<String,Object> kevPath(Scan scan, Set<String> ids, Map<String, Set<String>> namesById,
                                              Set<String> unqualified, Set<String> identifiedKev) {
        // CVEs already present at scan time were looked up in the catalogue; only those met on target versions were not.
        Set<String> lookedUp = new TreeSet<>();
        for (Vulnerability v : active(scan)) lookedUp.addAll(names(v));
        Map<String,Object> out = new LinkedHashMap<>();
        if (!scan.kevEvidence().available()) { out.put("status", "NOT_EVALUATED"); return out; }
        Set<String> remaining = new TreeSet<>(), notEvaluated = new TreeSet<>();
        for (String id : ids)
            for (String n : namesById.getOrDefault(id, Set.of()))
                if (identifiedKev.contains(n)) remaining.add(n);
                else if (n.startsWith("CVE-") && !lookedUp.contains(n)) notEvaluated.add(n);
        out.put("status", "IDENTIFIED_ONLY");
        out.put("identified", identifiedKev.size());
        out.put("identifiedRemaining", remaining.size());
        out.put("identifiedRemainingCves", List.copyOf(remaining));
        out.put("cvesNotEvaluated", notEvaluated.size());
        out.put("cvesNotEvaluatedIds", List.copyOf(notEvaluated));
        out.put("advisoriesWithoutAliases", (int) ids.stream().filter(unqualified::contains).count());
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String,Object>> paths(Scan scan, Set<String> initialIds, Set<String> identifiedKev) {
        List<Map<String,Object>> out = new ArrayList<>();
        var boot = SpringBootPlan.forScan(scan);
        var overrides = OverrideSnippets.forScan(scan);
        Map<String, BootOption> options = new LinkedHashMap<>();
        for (BootOption o : scan.bootEvidence().options()) options.put(o.version(), o);
        Map<String, Map<String,Object>> bootOptions = new LinkedHashMap<>();
        if (Boolean.TRUE.equals(boot.get("available")))
            for (Object o : Json.arrayOrEmpty(boot.get("options"))) bootOptions.put(Json.string(Json.object(o).get("version")), Json.object(o));

        String same = Json.string(boot.get("bestSameMajor"));
        if (bootOptions.containsKey(same) && options.containsKey(same)) out.add(bootPath(scan, bootOptions.get(same), options.get(same), initialIds, identifiedKev));

        if (Boolean.TRUE.equals(overrides.get("available"))) {
            for (String mode : List.of("compatible", "extended")) {
                Map<String,Object> block = Json.objectOrEmpty(overrides.get(mode));
                if (!(block.get("predictedAdvisoryIds") instanceof List<?> predicted)) continue;
                Map<String,String> effective = blockEffective(scan, overrides, mode);
                Set<String> movedPairs = new LinkedHashSet<>();
                effective.forEach((coordinate, version) -> movedPairs.add(coordinate + "@" + version));
                var incoming = OverrideSnippets.incoming(scan, movedPairs);
                String state = !scan.targetEvidence().incomingChecked() ? "NOT_ASSESSED"
                        : scan.targetEvidence().incomingComplete() ? "COMPLETE" : "INCOMPLETE";
                out.add(path(scan, mode, mode.equals("compatible") ? "PATCH" : "MINOR", effective, incoming, state,
                        (List<String>) (List<?>) predicted, initialIds, identifiedKev));
            }
        }
        String full = Json.string(boot.get("fullFixOnBomManaged"));
        if (!full.equals(same) && bootOptions.containsKey(full) && options.containsKey(full))
            out.add(bootPath(scan, bootOptions.get(full), options.get(full), initialIds, identifiedKev));
        return out;
    }

    /**
     * Versions a block moves (coordinate -> version), by the rule of {@link OverrideSnippets}: the override, else the
     * shifted version, else the version the block's Spring Boot parent manages when higher. Spring Boot-managed
     * moves count as targets too, not only the overrides.
     */
    static Map<String,String> blockEffective(Scan scan, Map<String,Object> overrides, String mode) {
        Map<String, BootOption> options = new LinkedHashMap<>();
        for (BootOption o : scan.bootEvidence().options()) options.put(o.version(), o);
        BootOption reference = options.get(Json.string(overrides.get("springBootParent")));
        Map<String,String> entries = new LinkedHashMap<>();
        for (Object e : Json.arrayOrEmpty(Json.objectOrEmpty(overrides.get(mode)).get("entries"))) {
            var m = Json.object(e);
            entries.put(Json.string(m.get("coordinate")), Json.string(m.get("to")));
        }
        Map<String,String> shifted = scan.targetEvidence().shiftedIn(mode);
        Map<String,String> effective = new TreeMap<>();
        for (Component c : inventory(scan)) {
            String coordinate = c.group() + ":" + c.name(), version = c.version();
            if (entries.containsKey(coordinate)) version = entries.get(coordinate);
            else if (shifted.containsKey(coordinate)) version = shifted.get(coordinate);
            else if (reference != null && reference.managed().containsKey(coordinate)
                    && MavenVersion.compare(reference.managed().get(coordinate), version) > 0)
                version = reference.managed().get(coordinate);
            if (!version.equals(c.version())) effective.put(coordinate, version);
        }
        return effective;
    }

    /** Versions a Spring Boot line moves: the managed version when higher than the installed one. */
    static Map<String,String> bootEffective(Scan scan, BootOption option) {
        Map<String,String> effective = new TreeMap<>();
        for (Component c : inventory(scan)) {
            String coordinate = c.group() + ":" + c.name(), managed = option.managed().get(coordinate);
            if (managed != null && MavenVersion.compare(managed, c.version()) > 0) effective.put(coordinate, managed);
        }
        return effective;
    }

    private static Map<String,Object> bootPath(Scan scan, Map<String,Object> plan, BootOption option,
                                               Set<String> initialIds, Set<String> identifiedKev) {
        Map<String,String> effective = bootEffective(scan, option);
        Set<String> planIds = new TreeSet<>();
        for (Object ids : Json.objectOrEmpty(plan.get("remainingByComponent")).values())
            for (Object id : Json.arrayOrEmpty(ids)) planIds.add(Json.string(id));
        // Spring Boot lines: the dependencies a new line brings in are not assessed by the plan.
        var out = path(scan, "spring-boot:" + option.version(), Json.string(plan.get("change")), effective, List.of(),
                "NOT_ASSESSED", planIds, initialIds, identifiedKev);
        List<String> outside = new ArrayList<>();
        for (String key : Json.objectOrEmpty(plan.get("remainingByComponent")).keySet()) {
            String coordinate = key.substring(0, key.indexOf(' '));
            if (!option.managed().containsKey(coordinate)) outside.add(coordinate);
        }
        out.put("remainingOutsideBom", outside);
        return out;
    }

    // ---------------------------------------------------------------------------------------------------------
    // The summary

    public static Map<String,Object> forScan(Scan scan) {
        Map<String,Object> coverage = coverage(scan);
        Coverage state = Coverage.valueOf((String) coverage.get("state"));
        List<Vulnerability> active = active(scan);
        Map<String, Occurrence> occ = occurrences(active);
        Map<String, Severity> byId = severityBy(active, true), byOcc = severityBy(active, false);
        Set<String> kev = kevCves(scan, active);
        Set<String> kevIds = new TreeSet<>();
        for (Vulnerability v : active) for (String n : names(v)) if (kev.contains(n)) kevIds.add(v.id());

        Map<String,Object> out = new LinkedHashMap<>();
        out.put("scanId", scan.id());
        out.put("project", scan.project());
        out.put("createdAt", scan.createdAt());
        out.put("coverage", coverage);
        boolean verified = state != Coverage.UNVERIFIED;
        String qualifier = state == Coverage.COMPLETE ? "EXACT" : "AT_LEAST";

        Map<String,Object> counts = new LinkedHashMap<>();
        if (!verified) counts.put("status", "NOT_VERIFIED");
        else {
            counts.put("status", "MEASURED");
            counts.put("qualifier", qualifier);
            counts.put("distinct", byId.size());
            counts.put("occurrences", occ.size());
            counts.put("affectedComponents", (int) occ.values().stream().map(o -> o.coordinate() + "@" + o.version()).distinct().count());
            counts.put("withdrawn", (int) scan.vulnerabilities().stream().filter(Vulnerability::withdrawn).map(Vulnerability::id).distinct().count());
            Map<String, Map<String,Integer>> sev = new LinkedHashMap<>();
            for (Severity s : Severity.values()) {
                Map<String,Integer> m = new LinkedHashMap<>();
                m.put("distinct", (int) byId.values().stream().filter(s::equals).count());
                m.put("occurrences", (int) byOcc.values().stream().filter(s::equals).count());
                sev.put(s.name(), m);
            }
            counts.put("bySeverity", sev);
        }
        out.put("counts", counts);

        Map<String,Object> kevOut = new LinkedHashMap<>();
        if (!verified) kevOut.put("status", "NOT_VERIFIED");
        else if (!scan.kevEvidence().available()) kevOut.put("status", "NOT_EVALUATED");
        else {
            kevOut.put("status", "MEASURED");
            kevOut.put("qualifier", qualifier);
            kevOut.put("catalogDate", scan.kevEvidence().catalogDate());
            kevOut.put("cves", kev.size());
            kevOut.put("cveIds", List.copyOf(kev));
            kevOut.put("occurrences", (int) occ.values().stream().filter(o -> kevIds.contains(o.id())).count());
            kevOut.put("components", occ.values().stream().filter(o -> kevIds.contains(o.id())).map(Occurrence::coordinate).distinct().sorted().toList());
        }
        out.put("kev", kevOut);

        Map<String,Object> epss = new LinkedHashMap<>();
        if (!verified) epss.put("status", "NOT_VERIFIED");
        else if (!scan.epssEvidence().available()) epss.put("status", "NOT_EVALUATED");
        else {
            Map<String, Double> best = new TreeMap<>();
            Set<String> nonKev = new TreeSet<>();
            for (Vulnerability v : active) {
                if (kevIds.contains(v.id())) continue;
                nonKev.add(v.id());
                for (String n : names(v)) {
                    var s = scan.epssEvidence().scores().get(n);
                    if (s != null) best.merge(v.id(), s.epss(), Math::max);
                }
            }
            epss.put("status", "MEASURED");
            epss.put("qualifier", qualifier);
            epss.put("scoreDate", scan.epssEvidence().scoreDate());
            epss.put("threshold", EPSS_THRESHOLD);
            epss.put("atOrAboveThreshold", (int) best.values().stream().filter(x -> x >= EPSS_THRESHOLD).count());
            // An advisory without an EPSS score is counted apart, never as a zero score.
            epss.put("withoutScore", (int) nonKev.stream().filter(id -> !best.containsKey(id)).count());
        }
        out.put("epss", epss);

        // Global paths only on complete coverage: on a partial scope they would understate what remains.
        List<Map<String,Object>> paths = state == Coverage.COMPLETE ? paths(scan, byId.keySet(), kev) : List.of();
        out.put("paths", paths);
        out.put("pathsHiddenReason", state == Coverage.COMPLETE ? "" : "COVERAGE_" + state.name());
        out.put("priorityComponents", verified ? priority(scan, occ, byId, kevIds) : List.of());
        out.put("proof", proof());
        out.put("decisions", decisions(state, kevOut, paths));
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String,Object>> priority(Scan scan, Map<String, Occurrence> occ, Map<String, Severity> byId, Set<String> kevIds) {
        Map<String, Map<String,Object>> compatible = new LinkedHashMap<>();
        var overrides = OverrideSnippets.forScan(scan);
        for (Object e : Json.arrayOrEmpty(Json.objectOrEmpty(overrides.get("compatible")).get("entries"))) {
            var m = Json.object(e);
            compatible.put(Json.string(m.get("coordinate")), m);
        }
        Map<String, Set<String>> ids = new TreeMap<>();
        Map<String, Integer> count = new TreeMap<>();
        for (Occurrence o : occ.values()) {
            String key = o.coordinate() + "@" + o.version();
            ids.computeIfAbsent(key, k -> new TreeSet<>()).add(o.id());
            count.merge(key, 1, Integer::sum);
        }
        List<Map<String,Object>> rows = new ArrayList<>();
        for (var e : ids.entrySet()) {
            String coordinate = e.getKey().substring(0, e.getKey().lastIndexOf('@')), version = e.getKey().substring(e.getKey().lastIndexOf('@') + 1);
            List<Severity> sev = e.getValue().stream().map(byId::get).toList();
            Map<String,Object> row = new LinkedHashMap<>();
            row.put("coordinate", coordinate);
            row.put("version", version);
            row.put("distinct", e.getValue().size());
            row.put("occurrences", count.get(e.getKey()));
            row.put("maxSeverity", worst(sev).name());
            row.put("critical", (int) sev.stream().filter(Severity.CRITICAL::equals).count());
            row.put("kev", e.getValue().stream().anyMatch(kevIds::contains));
            var entry = compatible.get(coordinate);
            row.put("compatibleTarget", entry == null ? "" : Json.string(entry.get("to")));
            // A component-level remainder is stated only when its target was actually queried on OSV.
            boolean verifiedTarget = entry != null && scan.targetEvidence().probed(coordinate, Json.string(entry.get("to")));
            row.put("targetVerified", verifiedTarget);
            row.put("remainingAtTarget", verifiedTarget ? Json.arrayOrEmpty(entry.get("remainingAdvisories")).size() : null);
            rows.add(row);
        }
        rows.sort((a, b) -> {
            int c = Boolean.compare((Boolean) b.get("kev"), (Boolean) a.get("kev"));
            if (c == 0) c = Integer.compare((Integer) b.get("critical"), (Integer) a.get("critical"));
            if (c == 0) c = Integer.compare((Integer) b.get("distinct"), (Integer) a.get("distinct"));
            if (c == 0) c = ((String) a.get("coordinate")).compareTo((String) b.get("coordinate"));
            return c;
        });
        return rows.subList(0, Math.min(PRIORITY_ROWS, rows.size()));
    }

    /** Three independent findings. Without documented evidence, none is asserted. */
    static Map<String,Object> proof() {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("rescan", "COMPARABLE_RESCAN_NOT_DOCUMENTED");
        out.put("build", "NOT_VERIFIED");
        out.put("tests", "NOT_VERIFIED");
        return out;
    }

    private static List<String> decisions(Coverage state, Map<String,Object> kev, List<Map<String,Object>> paths) {
        List<String> out = new ArrayList<>();
        if (state != Coverage.COMPLETE) out.add("RERUN_AFTER_CAUSE");
        if (state != Coverage.UNVERIFIED && "MEASURED".equals(kev.get("status")) && ((Integer) kev.get("cves")) > 0)
            out.add("CHECK_KEV_EXPOSURE");
        if (paths.stream().anyMatch(p -> p.get("path").equals("compatible"))) out.add("TEST_CANDIDATE_BLOCK_ON_BRANCH");
        if (paths.stream().anyMatch(p -> Json.string(p.get("path")).startsWith("spring-boot:") && "MAJOR".equals(p.get("change"))))
            out.add("PLAN_MAJOR_MIGRATION");
        return out;
    }

    // ---------------------------------------------------------------------------------------------------------
    // A later scan

    /**
     * What a later scan may say about a remediation. {@code lineageEstablished} is the caller's documented link
     * between the two scans (a project name alone is not enough). Never a verified fix: at best, advisories not
     * found again in a comparable scan, with the new ones and the scope. Build and tests stay separate findings.
     */
    public static Map<String,Object> rescan(Scan before, Scan after, boolean lineageEstablished) {
        Map<String,Object> out = new LinkedHashMap<>();
        List<String> reasons = new ArrayList<>();
        if (!lineageEstablished) reasons.add("LINEAGE_NOT_ESTABLISHED");
        if (!before.project().equals(after.project())) reasons.add("PROJECT_DIFFERS");
        if (!"COMPLETE".equals(coverage(before).get("state")) || !"COMPLETE".equals(coverage(after).get("state")))
            reasons.add("COVERAGE_NOT_COMPLETE");
        if (after.createdAt().compareTo(before.createdAt()) <= 0) reasons.add("NOT_LATER");
        Set<String> scopeBefore = new TreeSet<>(), scopeAfter = new TreeSet<>();
        for (Component c : before.components()) scopeBefore.add(c.group() + ":" + c.name());
        for (Component c : after.components()) scopeAfter.add(c.group() + ":" + c.name());
        if (!scopeAfter.containsAll(scopeBefore)) reasons.add("SCOPE_DIFFERS");
        out.put("build", "NOT_VERIFIED");
        out.put("tests", "NOT_VERIFIED");
        if (!reasons.isEmpty()) {
            out.put("rescan", "NOT_COMPARABLE");
            out.put("reasons", reasons);
            return out;
        }
        Set<String> was = new TreeSet<>(), now = new TreeSet<>();
        for (Vulnerability v : active(before)) was.add(v.id());
        for (Vulnerability v : active(after)) now.add(v.id());
        Set<String> gone = new TreeSet<>(was), fresh = new TreeSet<>(now);
        gone.removeAll(now);
        fresh.removeAll(was);
        out.put("rescan", "ADVISORIES_NOT_FOUND_IN_COMPARABLE_SCAN");
        out.put("notFoundAgain", gone.size());
        out.put("newAdvisories", fresh.size());
        out.put("addedComponents", scopeAfter.size() - scopeBefore.size());
        return out;
    }
}
