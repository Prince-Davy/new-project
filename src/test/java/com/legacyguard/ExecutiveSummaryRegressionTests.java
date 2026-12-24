package com.legacyguard;

import static com.legacyguard.ExecutiveSummaryTests.advisory;
import static com.legacyguard.ExecutiveSummaryTests.list;
import static com.legacyguard.ExecutiveSummaryTests.map;
import static com.legacyguard.ExecutiveSummaryTests.path;
import static com.legacyguard.ExecutiveSummaryTests.scan;
import static com.legacyguard.ExecutiveSummaryTests.sev;
import static com.legacyguard.ExecutiveSummaryTests.targets;
import static com.legacyguard.ExecutiveSummaryTests.variant;

import com.legacyguard.ScanModel.Scan;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Counter-examples of the PR #58 counter-audit (four families), on deterministic variants of real fixtures, through
 * the public model only ({@link ExecutiveSummary#forScan}). Every case runs, then the failures are listed: on the
 * reviewed SHA 4ba1351 each family fails; after the fix all pass.
 */
public final class ExecutiveSummaryRegressionTests {
    private static final Path PETCLINIC = Path.of("tests/fixtures/petclinic-28ea39c/scan.json.gz");
    private static final Path OFFLINE = Path.of("tests/fixtures/reports-1b/v2.3.2/scans/f11ff0b4-b7bb-45a8-88e7-75a6164bbdc1.json");
    private static final String AUTOCONFIGURE = "org.springframework.boot:spring-boot-autoconfigure";
    private static final String TOMCAT = "org.apache.tomcat.embed:tomcat-embed-core";
    private static final String WEBMVC = "org.springframework:spring-webmvc";
    private static int checks = 0;

    interface Case { void run() throws Exception; }

    private static void ok(boolean value, String message) {
        checks++;
        if (!value) throw new AssertionError(message);
    }

    private static void eq(Object expected, Object actual, String message) {
        ok(Objects.equals(expected, actual), message + ": expected " + expected + ", got " + actual);
    }

    public static void main(String[] args) {
        Map<String, Case> cases = new LinkedHashMap<>();
        cases.put("1a same coordinate in two versions, upper one not moved down", ExecutiveSummaryRegressionTests::upperVersionKept);
        cases.put("1b target pairs counted once", ExecutiveSummaryRegressionTests::targetPairsDeduplicated);
        cases.put("2a identified KEV CVE kept without an exact target record", ExecutiveSummaryRegressionTests::kevKeptWithoutExactRecord);
        cases.put("2b advisory without any record: KEV not concluded", ExecutiveSummaryRegressionTests::kevWithoutAnyRecord);
        cases.put("2c new advisory without a CVE alias: counted apart", ExecutiveSummaryRegressionTests::newAdvisoryWithoutCve);
        cases.put("2d incoming id qualified only on another version: unknown", ExecutiveSummaryRegressionTests::incomingOtherVersion);
        cases.put("3a offline archive without coverage: not verified", ExecutiveSummaryRegressionTests::offlineArchive);
        cases.put("3b counters inconsistent with the inventory: unknown, raw kept apart", ExecutiveSummaryRegressionTests::inconsistentCounters);
        cases.put("4a component row uses its own occurrences", ExecutiveSummaryRegressionTests::componentOwnSeverity);
        cases.put("4b no KEV catalogue: component KEV unknown, not false", ExecutiveSummaryRegressionTests::componentKevUnknown);
        List<String> failures = new ArrayList<>();
        for (var e : cases.entrySet()) {
            try { e.getValue().run(); System.out.println("PASS " + e.getKey()); }
            catch (Throwable t) { failures.add(e.getKey()); System.out.println("FAIL " + e.getKey() + " — " + t); }
        }
        System.out.println("ExecutiveSummaryRegressionTests: " + (cases.size() - failures.size()) + "/" + cases.size()
                + " cases, " + checks + " checks");
        if (!failures.isEmpty()) throw new AssertionError("failed: " + failures);
    }

    // ---------------------------------------------------------------------------------------------------------

    /** Adds installed {@code coordinate@version} entries to the inventory, with consistent coverage counters. */
    static void addInventory(Map<String,Object> data, String coordinate, String... versions) {
        var components = list(data, "components");
        Map<String,Object> source = null;
        for (Object o : components) if ((map(o).get("group") + ":" + map(o).get("name")).equals(coordinate)) { source = map(o); break; }
        for (String version : versions) {
            var copy = ExecutiveSummaryTests.copy(source);
            copy.put("version", version);
            copy.put("purl", "pkg:maven/" + coordinate.replace(':', '/') + "@" + version);
            components.add(copy);
        }
        data.put("osvCoverage", Map.of("available", true, "total", components.size(), "queried", components.size()));
        data.put("osvDiagnostics", Map.of("available", true, "gaps", List.of()));
    }

    static Map<String,Object> installed(String id, String component, String version, String severity, String alias,
                                        String introduced, String lastAffected) {
        return advisory(id, component, version, severity, alias, introduced, lastAffected);
    }

    static void sameAsPlans(Scan scan, Map<String,Object> s) {
        var boot = SpringBootPlan.forScan(scan);
        for (Object o : Json.arrayOrEmpty(boot.get("options"))) {
            var opt = Json.object(o);
            String name = "spring-boot:" + opt.get("version");
            for (Object p : list(s, "paths"))
                if (name.equals(map(p).get("path"))) {
                    eq(opt.get("remainingAdvisories"), map(p).get("remaining"), name + " remaining = plan");
                    eq(true, map(p).get("consistentWithPlan"), name + " consistent with its plan");
                }
        }
        var overrides = OverrideSnippets.forScan(scan);
        for (String mode : List.of("compatible", "extended")) {
            long plan = (Long) map(overrides.get(mode)).get("predictedAdvisoriesAfter");
            eq((int) plan, path(s, mode).get("remaining"), mode + " remaining = plan");
            eq(true, path(s, mode).get("consistentWithPlan"), mode + " consistent with its plan");
        }
    }

    static void upperVersionKept() throws Exception {
        Scan scan = variant(PETCLINIC, data -> {
            addInventory(data, AUTOCONFIGURE, "3.5.16");
            list(data, "vulnerabilities").add(installed("TEST-UPPER", AUTOCONFIGURE, "3.5.16", "CRITICAL", "", "3.5.16", "3.5.16"));
        });
        var s = ExecutiveSummary.forScan(scan);
        eq("COMPLETE", map(s.get("coverage")).get("state"), "87/87");
        eq(119, path(s, "spring-boot:2.7.18").get("remaining"), "2.7.18 keeps TEST-UPPER (3.5.16 is not moved down)");
        ok(list(path(s, "spring-boot:2.7.18"), "advisoryIds").contains("TEST-UPPER"), "TEST-UPPER listed");
        sameAsPlans(scan, s);
    }

    static void targetPairsDeduplicated() throws Exception {
        var base = path(ExecutiveSummary.forScan(scan(PETCLINIC)), "spring-boot:2.7.18");
        // 2.5.0 and 2.6.3 both move to 2.7.18 under Spring Boot 2.7.18: one target pair, queried once.
        Scan scan = variant(PETCLINIC, data -> addInventory(data, AUTOCONFIGURE, "2.5.0"));
        var p = path(ExecutiveSummary.forScan(scan), "spring-boot:2.7.18");
        eq(base.get("movedTargets"), p.get("movedTargets"), "same target pairs");
        eq(base.get("probedTargets"), p.get("probedTargets"), "same queried pairs");
        sameAsPlans(scan, ExecutiveSummary.forScan(scan));
    }

    static void kevKeptWithoutExactRecord() throws Exception {
        // GHSA-83qj-6fr2-vhqg = CVE-2025-24813 (KEV), still affecting Tomcat 9.0.83 under Spring Boot 2.7.18.
        var s = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            int moved = 0;
            for (Object o : targets(data)) {
                var t = map(o);
                if ("GHSA-83qj-6fr2-vhqg".equals(t.get("id")) && TOMCAT.equals(t.get("component")) && "9.0.83".equals(t.get("version"))) {
                    t.put("version", "9.0.0-elsewhere"); moved++;
                }
            }
            if (moved != 1) throw new AssertionError("expected the 9.0.83 record, moved " + moved);
        }));
        var p = path(s, "spring-boot:2.7.18");
        ok(list(p, "unqualifiedAdvisoryIds").contains("GHSA-83qj-6fr2-vhqg"), "severity unknown on the exact pair");
        var kev = map(p.get("kev"));
        eq(1, kev.get("identifiedRemaining"), "the known CVE-2025-24813 still remains");
        eq(List.of("CVE-2025-24813"), kev.get("identifiedRemainingCves"), "which one");
    }

    static void kevWithoutAnyRecord() throws Exception {
        var s = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            var te = map(data.get("targetEvidence"));
            List<Object> incoming = new ArrayList<>(list(te, "incoming"));
            incoming.add(Map.of("coordinate", "org.example:brought-in", "version", "1.2.3",
                    "via", TOMCAT + "@9.0.125", "advisoryIds", List.of("TEST-NO-RECORD")));
            te.put("incoming", incoming);
        }));
        var kev = map(path(s, "compatible").get("kev"));
        eq(1, kev.get("advisoriesWithoutRecord"), "an advisory known by id only");
        eq(false, kev.get("conclusive"), "the KEV figure is not conclusive");
    }

    static void newAdvisoryWithoutCve() throws Exception {
        var s = ExecutiveSummary.forScan(variant(PETCLINIC, data ->
                targets(data).add(advisory("TEST-NO-CVE", TOMCAT, "9.0.125", "HIGH", "", "9.0.100", "9.0.125"))));
        var kev = map(path(s, "compatible").get("kev"));
        eq(1, kev.get("newAdvisoriesWithoutCve"), "a new advisory without a CVE alias, counted apart");
        eq(0, kev.get("identifiedRemaining"), "identified KEV CVEs unchanged");
    }

    static void incomingOtherVersion() throws Exception {
        var base = path(ExecutiveSummary.forScan(scan(PETCLINIC)), "compatible");
        var s = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            var te = map(data.get("targetEvidence"));
            List<Object> incoming = new ArrayList<>(list(te, "incoming"));
            incoming.add(Map.of("coordinate", "org.example:brought-in", "version", "1.2.3",
                    "via", TOMCAT + "@9.0.125", "advisoryIds", List.of("TEST-INCOMING-OTHER")));
            te.put("incoming", incoming);
            targets(data).add(advisory("TEST-INCOMING-OTHER", "org.example:brought-in", "1.2.4", "HIGH", "", "1.2.4", "1.2.4"));
        }));
        var p = path(s, "compatible");
        eq(70, p.get("remaining"), "70 remaining");
        eq(sev(base, "UNKNOWN") + 1, sev(p, "UNKNOWN"), "severity unknown: the HIGH record is on 1.2.4, not 1.2.3");
        eq(sev(base, "HIGH"), sev(p, "HIGH"), "not counted HIGH");
        ok(list(p, "unqualifiedAdvisoryIds").contains("TEST-INCOMING-OTHER"), "unqualified");
    }

    static void offlineArchive() throws Exception {
        var s = ExecutiveSummary.forScan(variant(OFFLINE, data -> { data.remove("osvCoverage"); data.remove("osvDiagnostics"); }));
        eq(Map.of("status", "NOT_VERIFIED"), s.get("counts"), "an offline archive stays not verified");
        eq(Map.of("status", "NOT_VERIFIED"), s.get("kev"), "no KEV value");
        eq(Map.of("status", "NOT_VERIFIED"), s.get("epss"), "no EPSS value");
        eq(false, map(s.get("coverage")).get("measured"), "coverage measurement unavailable, separately");
        eq("UNVERIFIED", map(s.get("coverage")).get("state"), "state");
    }

    static void inconsistentCounters() throws Exception {
        var s = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            data.put("osvCoverage", Map.of("available", true, "total", 87, "queried", 87));
            data.put("osvDiagnostics", Map.of("available", true, "gaps", List.of()));
        }));
        var c = map(s.get("coverage"));
        ok(!"COMPLETE".equals(c.get("state")), "never complete");
        eq("INVENTORY_MISMATCH", c.get("cause"), "explicit diagnostic");
        eq(null, c.get("queried"), "queried unknown, not 87");
        eq(null, c.get("notQueried"), "not queried unknown, never -1");
        eq(Map.of("total", 87, "queried", 87), c.get("announced"), "raw counters kept apart");
        eq(86, c.get("inventory"), "inventory");
        eq(List.of(), s.get("paths"), "no global path");
    }

    static Map<String,Object> row(Map<String,Object> s, String coordinate) {
        for (Object o : list(s, "priorityComponents")) if (coordinate.equals(map(o).get("coordinate"))) return map(o);
        throw new AssertionError("no row " + coordinate);
    }

    static void componentOwnSeverity() throws Exception {
        var base = ExecutiveSummary.forScan(scan(PETCLINIC));
        var s = ExecutiveSummary.forScan(variant(PETCLINIC, data -> {
            var v = list(data, "vulnerabilities");
            v.add(installed("TEST-SHARED-ID", TOMCAT, "9.0.56", "LOW", "", "9.0.0", "9.0.56"));
            v.add(installed("TEST-SHARED-ID", WEBMVC, "5.3.15", "CRITICAL", "", "5.3.0", "5.3.15"));
        }));
        eq(row(base, TOMCAT).get("critical"), row(s, TOMCAT).get("critical"), "Tomcat got a LOW: critical count unchanged");
        eq((Integer) row(base, WEBMVC).get("critical") + 1, row(s, WEBMVC).get("critical"), "spring-webmvc got the CRITICAL");
        eq((Integer) map(map(map(base.get("counts")).get("bySeverity")).get("CRITICAL")).get("distinct") + 1,
                map(map(map(s.get("counts")).get("bySeverity")).get("CRITICAL")).get("distinct"), "global card: worst per id");
    }

    static void componentKevUnknown() throws Exception {
        var s = ExecutiveSummary.forScan(variant(PETCLINIC, data -> data.put("kevEvidence", Map.of("available", false))));
        for (Object o : list(s, "priorityComponents")) eq(null, map(o).get("kev"), map(o).get("coordinate") + ": KEV unknown, not false");
    }
}
