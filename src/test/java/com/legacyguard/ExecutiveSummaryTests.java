package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.zip.GZIPInputStream;

/**
 * Executive summary model (3.0 lot 1C-S, PR 1). Pure computation on real fixtures and on in-memory variants of them:
 * no network, no file written. Rules: docs/SYNTHESE_DIRIGEANT_MODELE.md.
 */
public final class ExecutiveSummaryTests {
    private static final Path PETCLINIC = Path.of("tests/fixtures/petclinic-28ea39c/scan.json.gz");
    private static final Path PARTIAL = Path.of("tests/fixtures/executive-summary/petclinic-partial-simulated.json.gz");
    private static final Path OFFLINE = Path.of("tests/fixtures/reports-1b/v2.3.2/scans/f11ff0b4-b7bb-45a8-88e7-75a6164bbdc1.json");
    private static final Path OSV_FAILED = Path.of("tests/fixtures/reports-1b/lot1/scans/c6f02c06-ceb2-4ab4-8bab-2bcc53294335.json");
    private static int checks = 0;

    private static void ok(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    private static void eq(Object expected, Object actual, String message) {
        ok(java.util.Objects.equals(expected, actual), message + ": expected " + expected + ", got " + actual);
    }

    // ---------------------------------------------------------------------------------------------------------
    // Fixtures

    static Map<String,Object> raw(Path path) throws Exception {
        byte[] bytes = Files.readAllBytes(path);
        if (path.toString().endsWith(".gz")) bytes = new GZIPInputStream(new java.io.ByteArrayInputStream(bytes)).readAllBytes();
        return Json.object(Json.parse(new String(bytes, StandardCharsets.UTF_8)));
    }

    /** A deep, mutable copy (JSON round trip), changed by {@code edit}, then read as a stored scan is read. */
    static Scan variant(Path path, Consumer<Map<String,Object>> edit) throws Exception {
        Map<String,Object> data = Json.object(Json.parse(Json.stringify(raw(path))));
        edit.accept(data);
        return Scan.fromMap(data);
    }

    static Scan scan(Path path) throws Exception { return variant(path, d -> {}); }

    @SuppressWarnings("unchecked")
    static List<Object> list(Map<String,Object> m, String key) { return (List<Object>) m.get(key); }

    @SuppressWarnings("unchecked")
    static Map<String,Object> map(Object o) { return (Map<String,Object>) o; }

    static Map<String,Object> path(Map<String,Object> summary, String name) {
        for (Object p : list(summary, "paths")) if (name.equals(map(p).get("path"))) return map(p);
        throw new AssertionError("no path " + name);
    }

    static int sev(Map<String,Object> path, String severity) { return (Integer) map(path.get("bySeverity")).get(severity); }

    static Map<String,Object> copy(Map<String,Object> m) { return Json.object(Json.parse(Json.stringify(m))); }

    static Map<String,Object> advisory(String id, String component, String version, String severity, String alias,
                                       String introduced, String lastAffected) {
        Map<String,Object> v = new LinkedHashMap<>();
        v.put("id", id); v.put("component", component); v.put("version", version);
        v.put("sourceUrl", "https://osv.dev/vulnerability/" + id); v.put("summary", "Injected test advisory");
        v.put("aliases", alias.isEmpty() ? List.of() : List.of(alias)); v.put("severity", severity);
        v.put("severitySource", "OSV database_specific"); v.put("cvssVector", ""); v.put("fixedVersions", List.of());
        v.put("published", "2026-12-20T00:00:00Z"); v.put("enriched", true); v.put("withdrawn", false);
        v.put("affectedRanges", List.of(Map.of("introduced", introduced, "fixed", "", "lastAffected", lastAffected)));
        return v;
    }

    static List<Object> targets(Map<String,Object> data) { return list(map(data.get("targetEvidence")), "advisories"); }

    // ---------------------------------------------------------------------------------------------------------

    public static void main(String[] args) throws Exception {
        realPetclinic();
        traceability();
        severityOfEffectiveTarget();
        kevCountingUnit();
        unavailableCatalogues();
        newAdvisoriesOnTargets();
        incomingDependencies();
        coverageStates();
        movedAndProbedTargets();
        withheldWhenInconsistent();
        proofAndRescan();
        determinism();
        System.out.println("ExecutiveSummaryTests: " + checks + " checks passed");
    }

    /** S1: measured figures and the four paths on the real PetClinic scan, equal to the existing plans. */
    static void realPetclinic() throws Exception {
        Scan scan = scan(PETCLINIC);
        var s = ExecutiveSummary.forScan(scan);
        var cov = map(s.get("coverage"));
        eq("COMPLETE", cov.get("state"), "PetClinic coverage");
        eq(86, cov.get("inventory"), "inventory");
        eq(86, cov.get("queried"), "queried");
        var counts = map(s.get("counts"));
        eq("EXACT", counts.get("qualifier"), "qualifier");
        eq(142, counts.get("distinct"), "distinct advisories");
        eq(149, counts.get("occurrences"), "occurrences");
        eq(28, counts.get("affectedComponents"), "affected components");
        var bySev = map(counts.get("bySeverity"));
        eq(Map.of("distinct", 22, "occurrences", 27), bySev.get("CRITICAL"), "critical");
        eq(Map.of("distinct", 62, "occurrences", 63), bySev.get("HIGH"), "high");
        var kev = map(s.get("kev"));
        eq("MEASURED", kev.get("status"), "KEV status");
        eq(3, kev.get("cves"), "distinct KEV CVEs");
        eq(5, kev.get("occurrences"), "KEV occurrences");
        eq(4, list(kev, "components").size(), "KEV components");
        var epss = map(s.get("epss"));
        eq(14, epss.get("atOrAboveThreshold"), "EPSS >= 10% outside KEV");
        eq(1, epss.get("withoutScore"), "advisories without EPSS score, counted apart");
        eq("APPLIED", epss.get("kevExclusion"), "EPSS: KEV advisories excluded");
        var kevOff = map(ExecutiveSummary.forScan(variant(PETCLINIC, d -> d.put("kevEvidence", Map.of("available", false)))).get("epss"));
        eq("NOT_EVALUATED", kevOff.get("kevExclusion"), "EPSS without KEV: exclusion not evaluated");
        eq(17, kevOff.get("atOrAboveThreshold"), "EPSS without KEV: every advisory counted, never called outside KEV");

        Object[][] expected = {
                // path, remaining, new, critical, KEV identified remaining, incoming
                {"spring-boot:2.7.18", 118, 5, 17, 1, "NOT_ASSESSED"},
                {"compatible", 69, 1, 5, 0, "INCOMPLETE"},
                {"extended", 43, 1, 2, 0, "INCOMPLETE"},
                {"spring-boot:4.0.11", 4, 0, 3, 0, "NOT_ASSESSED"}};
        eq(expected.length, list(s, "paths").size(), "four paths");
        for (Object[] e : expected) {
            var p = path(s, (String) e[0]);
            eq(e[1], p.get("remaining"), e[0] + " remaining");
            eq(e[2], p.get("newAdvisories"), e[0] + " new advisories");
            eq(e[3], sev(p, "CRITICAL"), e[0] + " critical");
            eq(0, sev(p, "UNKNOWN"), e[0] + " unknown severity");
            eq(e[4], map(p.get("kev")).get("identifiedRemaining"), e[0] + " identified KEV remaining");
            eq(3, map(p.get("kev")).get("identified"), e[0] + " identified KEV");
            eq(e[5], p.get("incoming"), e[0] + " incoming state");
            eq(true, p.get("partialEstimate"), e[0] + " is a partial estimate");
            eq(true, p.get("consistentWithPlan"), e[0] + " same advisories as the existing plan");
            eq("BOUNDED_PROJECTION", p.get("nature"), e[0] + " nature");
            eq("ESTIMATED", p.get("status"), e[0] + " status");
        }
        // The plans' own figures (rapport technique): 69 and 43 after the blocks, 118 for 2.7.18 alone.
        var overrides = OverrideSnippets.forScan(scan);
        eq(69L, map(overrides.get("compatible")).get("predictedAdvisoriesAfter"), "plan compatible");
        eq(43L, map(overrides.get("extended")).get("predictedAdvisoriesAfter"), "plan extended");
        eq(List.of("mysql:mysql-connector-java", "org.thymeleaf:thymeleaf-spring5"),
                path(s, "spring-boot:4.0.11").get("remainingOutsideBom"), "4.0.11 remaining outside the BOM");
        eq(List.of("CHECK_KEV_EXPOSURE", "TEST_CANDIDATE_BLOCK_ON_BRANCH", "PLAN_MAJOR_MIGRATION"), s.get("decisions"),
                "KEV exposure first, then the candidate block on a branch, then the migration");
        eq(8, list(s, "priorityComponents").size(), "eight priority rows");
        var first = map(list(s, "priorityComponents").get(0));
        eq("org.apache.tomcat.embed:tomcat-embed-core", first.get("coordinate"), "full coordinates, KEV first");
    }

    /** GHSA-ggg2-9786-hwc8 (CVE-2026-41001): a new advisory kept by the compatible block, traced to 2.7.18. */
    static void traceability() throws Exception {
        Scan scan = scan(PETCLINIC);
        var s = ExecutiveSummary.forScan(scan);
        String id = "GHSA-ggg2-9786-hwc8", coordinate = "org.springframework.boot:spring-boot-autoconfigure";
        eq(List.of(id), path(s, "compatible").get("newAdvisoryIds"), "the only new advisory of the compatible block");
        eq("2.7.18", ExecutiveSummary.blockEffective(scan, OverrideSnippets.forScan(scan), "compatible").get(coordinate + "@2.6.3"),
                "the block moves spring-boot-autoconfigure to 2.7.18 through its Spring Boot parent");
        var record = scan.targetEvidence().advisories().stream()
                .filter(v -> v.id().equals(id) && v.component().equals(coordinate) && v.version().equals("2.7.18")).findFirst();
        ok(record.isPresent(), "a target record exists on the exact effective pair autoconfigure@2.7.18");
        ok(record.get().affectedRanges().stream().anyMatch(r -> r.contains("2.7.18")), "its OSV range covers 2.7.18");
        ok(record.get().aliases().contains("CVE-2026-41001"), "alias CVE-2026-41001");
        ok(scan.vulnerabilities().stream().noneMatch(v -> v.id().equals(id)), "absent from the installed versions");
        eq(List.of("CVE-2026-41001"), map(path(s, "compatible").get("kev")).get("cvesNotEvaluatedIds"),
                "its CVE was never looked up in the KEV catalogue: not evaluated");
    }

    /**
     * Severity of a remaining advisory comes from the record of the effective coordinate@version only: an initial
     * MEDIUM that is CRITICAL on its effective target counts CRITICAL, and the reverse; a CRITICAL record on another
     * (non-retained) target version changes nothing; no record on the effective pair gives UNKNOWN.
     */
    static void severityOfEffectiveTarget() throws Exception {
        Scan base = scan(PETCLINIC);
        var effective = ExecutiveSummary.blockEffective(base, OverrideSnippets.forScan(base), "compatible");
        var baseSummary = ExecutiveSummary.forScan(base);
        int baseCritical = sev(path(baseSummary, "compatible"), "CRITICAL");
        int baseMedium = sev(path(baseSummary, "compatible"), "MEDIUM");
        Map<String, String> initialSeverity = new LinkedHashMap<>();
        for (var v : base.vulnerabilities()) initialSeverity.merge(v.id(), v.severity(), (a, b) -> a);

        // Candidates: target records on an effective pair, whose id is also an initial advisory, still affecting.
        String up = null, down = null;
        List<String> remaining = OverrideSnippets.forScan(base).get("compatible") instanceof Map<?,?> m
                ? Json.arrayOrEmpty(((Map<?,?>) m).get("predictedAdvisoryIds")).stream().map(Json::string).toList() : List.of();
        for (var t : base.targetEvidence().advisories()) {
            if (!retained(effective, t.component(), t.version()) || !remaining.contains(t.id())) continue;
            if (!initialSeverity.containsKey(t.id())) continue;
            long sameId = base.vulnerabilities().stream().filter(v -> v.id().equals(t.id())).count()
                    + base.targetEvidence().advisories().stream().filter(v -> v.id().equals(t.id())
                    && retained(effective, v.component(), v.version())).count();
            if (sameId != 2) continue; // one installed record, one effective target record: an unambiguous case
            if (up == null && "MEDIUM".equals(t.severity()) && "MEDIUM".equals(initialSeverity.get(t.id()))) up = t.id() + "|" + t.component() + "|" + t.version();
            if (down == null && "CRITICAL".equals(t.severity()) && "CRITICAL".equals(initialSeverity.get(t.id()))) down = t.id() + "|" + t.component() + "|" + t.version();
        }
        ok(up != null && down != null, "PetClinic offers both cases (" + up + ", " + down + ")");

        String[] u = up.split("\\|"), d = down.split("\\|");
        var raised = ExecutiveSummary.forScan(variant(PETCLINIC, data -> setSeverity(data, u, "CRITICAL")));
        eq(baseCritical + 1, sev(path(raised, "compatible"), "CRITICAL"), "initial MEDIUM, CRITICAL on its effective target: CRITICAL");
        eq(baseMedium - 1, sev(path(raised, "compatible"), "MEDIUM"), "and no longer MEDIUM");
        var lowered = ExecutiveSummary.forScan(variant(PETCLINIC, data -> setSeverity(data, d, "MEDIUM")));
        eq(baseCritical - 1, sev(path(lowered, "compatible"), "CRITICAL"), "initial CRITICAL, MEDIUM on its effective target: MEDIUM");

        // A CRITICAL record on a target version the block does not retain: no effect.
        var alternative = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            Map<String,Object> extra = advisory(u[0], u[1], "0.0.1-alternative", "CRITICAL", "", "0", "0.0.1-alternative");
            targets(data).add(extra);
        }));
        eq(baseCritical, sev(path(alternative, "compatible"), "CRITICAL"), "alternative target severities are not pooled");

        // No record on the exact effective pair (the range stays known): UNKNOWN, and the estimate is partial.
        var unknown = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            for (Object o : targets(data)) {
                var t = map(o);
                if (t.get("id").equals(u[0]) && t.get("component").equals(u[1]) && t.get("version").equals(u[2])) t.put("version", "0.0.2-elsewhere");
            }
        }));
        var p = path(unknown, "compatible");
        eq(1, sev(p, "UNKNOWN"), "no evidence on the effective pair: unknown severity");
        eq(List.of(u[0]), p.get("unqualifiedAdvisoryIds"), "listed as unqualified");
        eq(true, p.get("partialEstimate"), "partial estimate");
    }

    /** Whether {@code coordinate@version} is the effective target of one of the installed pairs of that coordinate. */
    static boolean retained(Map<String,String> effective, String coordinate, String version) {
        return effective.entrySet().stream().anyMatch(e -> e.getKey().startsWith(coordinate + "@") && e.getValue().equals(version));
    }

    static void setSeverity(Map<String,Object> data, String[] key, String severity) {
        int changed = 0;
        for (Object o : targets(data)) {
            var t = map(o);
            if (t.get("id").equals(key[0]) && t.get("component").equals(key[1]) && t.get("version").equals(key[2])) { t.put("severity", severity); changed++; }
        }
        if (changed != 1) throw new AssertionError("expected one record to change for " + String.join("|", key));
    }

    /** One CVE on two OSV ids or on several components counts once; exact duplicates add nothing. */
    static void kevCountingUnit() throws Exception {
        var base = ExecutiveSummary.forScan(scan(PETCLINIC));
        // CVE-2022-22965 is carried by three components: one CVE.
        eq(List.of("CVE-2022-22965", "CVE-2023-45648", "CVE-2025-24813"), map(base.get("kev")).get("cveIds"), "three distinct KEV CVEs");

        var duplicated = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            var vulns = list(data, "vulnerabilities");
            for (Object o : new ArrayList<>(vulns))
                if (list(map(o), "aliases").contains("CVE-2025-24813")) { vulns.add(copy(map(o))); break; }
        }));
        eq(149, map(duplicated.get("counts")).get("occurrences"), "an exact duplicate adds no occurrence");
        eq(5, map(duplicated.get("kev")).get("occurrences"), "nor a KEV occurrence");
        eq(3, map(duplicated.get("kev")).get("cves"), "nor a KEV CVE");
        eq(45, map(list(duplicated, "priorityComponents").get(0)).get("occurrences"), "nor a component occurrence");

        // A second OSV id carrying the same KEV CVE on the same component, still affecting 2.7.18's Tomcat.
        var twoIds = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            var vulns = list(data, "vulnerabilities");
            Map<String,Object> source = null;
            for (Object o : vulns) if (list(map(o), "aliases").contains("CVE-2025-24813")) { source = map(o); break; }
            var clone = copy(source);
            clone.put("id", "GHSA-test-same-kev-cve");
            vulns.add(clone);
            for (Object o : new ArrayList<>(targets(data)))
                if (list(map(o), "aliases").contains("CVE-2025-24813")) { var t = copy(map(o)); t.put("id", "GHSA-test-same-kev-cve"); targets(data).add(t); }
        }));
        eq(143, map(twoIds.get("counts")).get("distinct"), "two OSV ids: two distinct advisories");
        eq(3, map(twoIds.get("kev")).get("cves"), "but still three KEV CVEs");
        var p = path(twoIds, "spring-boot:2.7.18");
        eq(1, map(p.get("kev")).get("identifiedRemaining"), "one residual KEV CVE, not two");
        eq(3, map(p.get("kev")).get("identified"), "three identified, not four");
    }

    /** OSV complete but KEV or EPSS unavailable: never a zero, never a KEV conclusion, nowhere. */
    static void unavailableCatalogues() throws Exception {
        var s = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            data.put("kevEvidence", Map.of("available", false));
            data.put("epssEvidence", Map.of("available", false));
        }));
        eq("COMPLETE", map(s.get("coverage")).get("state"), "OSV coverage stays complete");
        eq(Map.of("status", "NOT_EVALUATED"), s.get("kev"), "KEV not evaluated, no count");
        eq(Map.of("status", "NOT_EVALUATED"), s.get("epss"), "EPSS not evaluated, no count");
        for (Object o : list(s, "paths")) eq(Map.of("status", "NOT_EVALUATED"), map(o).get("kev"), map(o).get("path") + ": KEV not evaluated");
        eq(List.of("TEST_CANDIDATE_BLOCK_ON_BRANCH", "PLAN_MAJOR_MIGRATION"), s.get("decisions"), "no KEV decision without a catalogue");
        for (Object o : list(s, "priorityComponents")) eq(null, map(o).get("kev"), "KEV unknown without a catalogue, not false");
    }

    /** New advisories on a retained target: counted, qualified by their own record, KEV not evaluated. */
    static void newAdvisoriesOnTargets() throws Exception {
        String tomcat = "org.apache.tomcat.embed:tomcat-embed-core";
        // S13: a new CRITICAL advisory with a CVE alias on Tomcat 9.0.125 (the compatible target).
        var critical = ExecutiveSummary.forScan(variant(PETCLINIC, data ->
                targets(data).add(advisory("TEST-NEW-CRIT-0001", tomcat, "9.0.125", "CRITICAL", "CVE-2099-0001", "9.0.100", "9.0.125"))));
        var p = path(critical, "compatible");
        eq(70, p.get("remaining"), "70 remaining");
        eq(2, p.get("newAdvisories"), "2 new");
        eq(6, sev(p, "CRITICAL"), "6 critical");
        eq(0, map(p.get("kev")).get("identifiedRemaining"), "0 of the identified KEV CVEs");
        eq(List.of("CVE-2026-41001", "CVE-2099-0001"), map(p.get("kev")).get("cvesNotEvaluatedIds"), "the new CVE is not evaluated");
        var tomcatRow = map(list(critical, "priorityComponents").get(0));
        eq(tomcat, tomcatRow.get("coordinate"), "Tomcat row");
        ok(!Integer.valueOf(0).equals(tomcatRow.get("remainingAtTarget")), "Tomcat no longer reports zero at its target: " + tomcatRow);

        // A new MEDIUM advisory with a CVE alias: not critical, KEV still not evaluated.
        var medium = ExecutiveSummary.forScan(variant(PETCLINIC, data ->
                targets(data).add(advisory("TEST-NEW-MED-0002", tomcat, "9.0.125", "MEDIUM", "CVE-2099-0002", "9.0.100", "9.0.125"))));
        var q = path(medium, "compatible");
        eq(5, sev(q, "CRITICAL"), "critical unchanged");
        eq(2, map(q.get("kev")).get("cvesNotEvaluated"), "new alias not evaluated");
        eq(2, q.get("newAdvisories"), "2 new");
    }

    /** An incoming dependency brought by a retained target: its advisories count, qualified by their own record. */
    static void incomingDependencies() throws Exception {
        var base = path(ExecutiveSummary.forScan(scan(PETCLINIC)), "compatible");
        var s = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            var te = map(data.get("targetEvidence"));
            List<Object> incoming = new ArrayList<>(list(te, "incoming"));
            incoming.add(Map.of("coordinate", "org.example:brought-in", "version", "1.2.3",
                    "via", "org.apache.tomcat.embed:tomcat-embed-core@9.0.125", "advisoryIds", List.of("TEST-INCOMING-0001")));
            te.put("incoming", incoming);
            targets(data).add(advisory("TEST-INCOMING-0001", "org.example:brought-in", "1.2.3", "HIGH", "CVE-2099-0003", "1.0.0", "1.2.3"));
        }));
        var p = path(s, "compatible");
        eq((Integer) base.get("remaining") + 1, p.get("remaining"), "the incoming advisory remains");
        eq((Integer) base.get("newAdvisories") + 1, p.get("newAdvisories"), "as a new advisory");
        eq(sev(base, "HIGH") + 1, sev(p, "HIGH"), "with the severity of its own record");
        eq(true, p.get("consistentWithPlan"), "the plan counts it too");
        ok(list(map(p.get("kev")), "cvesNotEvaluatedIds").contains("CVE-2099-0003"), "its KEV status is not evaluated");
    }

    /** Coverage states and causes, decided on the real inventory. */
    static void coverageStates() throws Exception {
        var partial = ExecutiveSummary.forScan(scan(PARTIAL));
        var c = map(partial.get("coverage"));
        eq("PARTIAL", c.get("state"), "simulated partial");
        eq("OSV_UNREACHABLE", c.get("cause"), "cause");
        eq(61, c.get("queried"), "61 queried");
        eq(25, c.get("notQueried"), "25 not queried");
        eq(25, list(c, "gaps").size(), "the 25 gaps are listed");
        eq("AT_LEAST", map(partial.get("counts")).get("qualifier"), "minimums");
        eq(120, map(partial.get("counts")).get("distinct"), "at least 120");
        eq(List.of(), partial.get("paths"), "no global path on partial coverage");
        eq("COVERAGE_PARTIAL", partial.get("pathsHiddenReason"), "and why");
        eq(List.of("RERUN_AFTER_CAUSE", "CHECK_KEV_EXPOSURE"), partial.get("decisions"), "rerun first");

        // Announced 85/85 for an inventory of 86: the real inventory decides.
        var mismatch = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            data.put("osvCoverage", Map.of("available", true, "total", 85, "queried", 85));
            data.put("osvDiagnostics", Map.of("available", true, "gaps", List.of()));
        }));
        c = map(mismatch.get("coverage"));
        eq("UNMEASURED", c.get("state"), "85/85 announced, 86 in the inventory: counters unusable");
        eq("INVENTORY_MISMATCH", c.get("cause"), "cause");
        eq(86, c.get("inventory"), "the real inventory is visible");
        eq(null, c.get("notQueried"), "no number derived from inconsistent counters");
        eq(Map.of("total", 85, "queried", 85), c.get("announced"), "raw counters kept apart");
        eq(List.of(), mismatch.get("paths"), "no global path");

        var enrichment = ExecutiveSummary.forScan(variant(PETCLINIC, data -> data.put("status", "PARTIAL")));
        c = map(enrichment.get("coverage"));
        eq("PARTIAL", c.get("state"), "86/86 but PARTIAL: stays partial");
        eq("OSV_RESPONSE_INCOMPLETE", c.get("cause"), "cause");
        eq(List.of(), enrichment.get("paths"), "no global path");

        var archive = ExecutiveSummary.forScan(variant(PETCLINIC, data -> { data.remove("osvCoverage"); data.remove("osvDiagnostics"); }));
        c = map(archive.get("coverage"));
        eq("UNMEASURED", c.get("state"), "archive without counters");
        eq(null, c.get("queried"), "not 0 queried");
        eq("AT_LEAST", map(archive.get("counts")).get("qualifier"), "recorded advisories are minimums");
        eq(List.of(), archive.get("paths"), "no global path");

        var checkedWithGap = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            data.put("osvCoverage", Map.of("available", true, "total", 86, "queried", 85));
            data.put("osvDiagnostics", Map.of("available", true, "gaps", List.of(Map.of("index", 0,
                    "component", "org.example:not-maven", "version", "1.0", "reason", "UNSUPPORTED_ECOSYSTEM"))));
        }));
        c = map(checkedWithGap.get("coverage"));
        eq("PARTIAL", c.get("state"), "CHECKED with an excluded entry is never complete");
        eq("INVENTORY_NOT_QUERYABLE", c.get("cause"), "cause");
        eq(Map.of("UNSUPPORTED_ECOSYSTEM", 1), c.get("reasons"), "reason visible");

        var offline = ExecutiveSummary.forScan(scan(OFFLINE));
        eq("UNVERIFIED", map(offline.get("coverage")).get("state"), "offline");
        eq("OFFLINE", map(offline.get("coverage")).get("cause"), "offline cause");
        eq(Map.of("status", "NOT_VERIFIED"), offline.get("counts"), "no vulnerability value");
        eq(Map.of("status", "NOT_VERIFIED"), offline.get("kev"), "no KEV value");
        eq(List.of(), offline.get("priorityComponents"), "no rows");
        eq(List.of("RERUN_AFTER_CAUSE"), offline.get("decisions"), "rerun only");

        var unreachable = ExecutiveSummary.forScan(scan(OSV_FAILED));
        eq("UNVERIFIED", map(unreachable.get("coverage")).get("state"), "PARTIAL with no answer: not verified");
        eq("OSV_UNREACHABLE", map(unreachable.get("coverage")).get("cause"), "OSV unreachable");

        var inventory = ExecutiveSummary.forScan(variant(OFFLINE, data -> {
            data.put("status", "PARTIAL");
            int k = 0;
            for (Object g : list(map(data.get("osvDiagnostics")), "gaps")) map(g).put("reason", k++ < 2 ? "MISSING_COORDINATES" : "UNSUPPORTED_ECOSYSTEM");
        }));
        eq("INVENTORY_NOT_QUERYABLE", map(inventory.get("coverage")).get("cause"), "inventory not queryable");

        var mixed = ExecutiveSummary.forScan(variant(PARTIAL, data -> {
            int k = 0;
            for (Object g : list(map(data.get("osvDiagnostics")), "gaps")) if (k++ % 2 == 0) map(g).put("reason", "MISSING_VERSION");
        }));
        eq("MULTIPLE", map(mixed.get("coverage")).get("cause"), "several causes");
    }

    /** Targets moved by the Spring Boot parent count; a component remainder needs a queried target. */
    static void movedAndProbedTargets() throws Exception {
        Scan base = scan(PETCLINIC);
        var s = ExecutiveSummary.forScan(base);
        var compatible = path(s, "compatible");
        int entries = Json.arrayOrEmpty(map(OverrideSnippets.forScan(base).get("compatible")).get("entries")).size();
        ok((Integer) compatible.get("movedTargets") > entries, "moved targets include Spring Boot-managed versions, not only the "
                + entries + " overrides: " + compatible.get("movedTargets"));
        eq(compatible.get("movedTargets"), compatible.get("probedTargets"), "all queried on PetClinic");

        var unprobed = ExecutiveSummary.forScan(variant(PETCLINIC, data ->
                list(map(data.get("targetEvidence")), "probed").remove("org.apache.tomcat.embed:tomcat-embed-core@9.0.125")));
        var row = map(list(unprobed, "priorityComponents").get(0));
        eq(false, row.get("targetVerified"), "Tomcat target not queried");
        eq(null, row.get("remainingAtTarget"), "no zero announced for an unverified target");
        var p = path(unprobed, "compatible");
        eq((Integer) p.get("movedTargets") - 1, p.get("probedTargets"), "one target not queried");
        eq(true, p.get("partialEstimate"), "partial estimate");
    }

    /** A path that disagrees with its plan is withheld: no contradicting figure, a diagnostic and a decision. */
    @SuppressWarnings("unchecked")
    static void withheldWhenInconsistent() throws Exception {
        var s = ExecutiveSummary.forScan(scan(PETCLINIC));
        var compatible = path(s, "compatible");
        var ids = new ArrayList<>((List<String>) compatible.get("advisoryIds"));
        String dropped = ids.remove(0);
        ids.add("TEST-ONLY-IN-PLAN");
        var withheld = ExecutiveSummary.reconcile(compatible, ids);
        eq("WITHHELD_INCONSISTENT_WITH_PLAN", withheld.get("status"), "withheld");
        eq(false, withheld.get("consistentWithPlan"), "flagged");
        ok(!withheld.containsKey("remaining") && !withheld.containsKey("bySeverity") && !withheld.containsKey("kev"), "no figure published");
        eq(List.of("TEST-ONLY-IN-PLAN"), withheld.get("onlyInPlan"), "diagnostic: only in the plan");
        eq(List.of(dropped), withheld.get("onlyInSummary"), "diagnostic: only in the summary");
        eq("ESTIMATED", ExecutiveSummary.reconcile(compatible, (List<String>) compatible.get("advisoryIds")).get("status"), "same ids: usable");
    }

    /** No proof is ever deduced: default not documented; a same-name rescan is not enough. */
    static void proofAndRescan() throws Exception {
        Scan before = scan(PETCLINIC);
        var s = ExecutiveSummary.forScan(before);
        eq(Map.of("rescan", "COMPARABLE_RESCAN_NOT_DOCUMENTED", "build", "NOT_VERIFIED", "tests", "NOT_VERIFIED"), s.get("proof"),
                "default proof: comparable rescan not documented, build and tests not verified");

        Scan later = variant(PETCLINIC, data -> {
            data.put("id", "test-later");
            data.put("createdAt", "2026-12-22T00:00:00Z");
            var vulns = list(data, "vulnerabilities");
            vulns.removeIf(o -> "org.apache.tomcat.embed:tomcat-embed-core".equals(map(o).get("component")));
        });
        var noLineage = ExecutiveSummary.rescan(before, later, false);
        eq("NOT_COMPARABLE", noLineage.get("rescan"), "same project name, lineage not established");
        eq(List.of("LINEAGE_NOT_ESTABLISHED"), noLineage.get("reasons"), "reason");

        Scan otherScope = variant(PETCLINIC, data -> {
            data.put("id", "test-other-scope");
            data.put("createdAt", "2026-12-22T00:00:00Z");
            list(data, "components").remove(0);
            data.put("osvCoverage", Map.of("available", true, "total", 85, "queried", 85));
            data.put("osvDiagnostics", Map.of("available", true, "gaps", List.of()));
        });
        var scope = ExecutiveSummary.rescan(before, otherScope, true);
        eq("NOT_COMPARABLE", scope.get("rescan"), "different scope");
        ok(list(scope, "reasons").contains("SCOPE_DIFFERS"), "scope differs");

        Scan partialAfter = variant(PARTIAL, data -> { data.put("createdAt", "2026-12-22T00:00:00Z"); data.put("project", before.project()); });
        ok(list(ExecutiveSummary.rescan(before, partialAfter, true), "reasons").contains("COVERAGE_NOT_COMPLETE"), "partial rescan");

        var comparable = ExecutiveSummary.rescan(before, later, true);
        eq("ADVISORIES_NOT_FOUND_IN_COMPARABLE_SCAN", comparable.get("rescan"), "at best: not found again");
        eq(45, comparable.get("notFoundAgain"), "45 not found again");
        eq("NOT_VERIFIED", comparable.get("build"), "build stays separate");
        eq("NOT_VERIFIED", comparable.get("tests"), "tests stay separate");
        ok(!Json.stringify(comparable).contains("FIXED") && !Json.stringify(comparable).contains("\"VERIFIED"), "never a fix");
    }

    /** Same input, same output; the scan is not altered. */
    static void determinism() throws Exception {
        Scan scan = scan(PETCLINIC);
        String before = Json.stringify(scan.toMap(true));
        String a = Json.stringify(ExecutiveSummary.forScan(scan)), b = Json.stringify(ExecutiveSummary.forScan(scan(PETCLINIC)));
        eq(a, b, "deterministic");
        eq(before, Json.stringify(scan.toMap(true)), "scan unchanged");
        for (String word : List.of("FIXED", "SECURE", "COMPLIANT", "VERIFIED_FIX")) ok(!a.contains(word), "no " + word);
    }
}
