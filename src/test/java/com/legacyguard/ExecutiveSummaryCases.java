package com.legacyguard;

import static com.legacyguard.ExecutiveSummaryTests.advisory;
import static com.legacyguard.ExecutiveSummaryTests.list;
import static com.legacyguard.ExecutiveSummaryTests.map;
import static com.legacyguard.ExecutiveSummaryTests.targets;
import static com.legacyguard.ExecutiveSummaryTests.variant;

import com.legacyguard.ScanModel.Scan;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The executive summary cases (PR 2): real fixtures and deterministic in-memory variants of them, each simulated
 * case marked in the document itself. {@code main(dir)} writes their FR and EN HTML for the browser checks
 * (tests/executive_summary_print.py).
 */
public final class ExecutiveSummaryCases {
    static final Path PETCLINIC = Path.of("tests/fixtures/petclinic-28ea39c/scan.json.gz");
    static final Path PARTIAL = Path.of("tests/fixtures/executive-summary/petclinic-partial-simulated.json.gz");
    static final Path OFFLINE = Path.of("tests/fixtures/reports-1b/v2.3.2/scans/f11ff0b4-b7bb-45a8-88e7-75a6164bbdc1.json");
    static final Path NO_ADVISORY = Path.of("tests/fixtures/reports-1b/v2.3.2/scans/4da60641-ddbf-411a-b63e-dbdc8e3f79e8.json");
    static final Path OSV_FAILED = Path.of("tests/fixtures/reports-1b/lot1/scans/c6f02c06-ceb2-4ab4-8bab-2bcc53294335.json");

    /** A case: its scan, an optional summary edit (to withhold a path), and the simulation note in both languages. */
    record Case(Scan scan, java.util.function.UnaryOperator<Map<String,Object>> edit, String noteFr, String noteEn) {
        String note(ReportLanguage lang) { return noteFr == null ? null : lang == ReportLanguage.EN ? noteEn : noteFr; }
        Map<String,Object> summary() { var s = ExecutiveSummary.forScan(scan); return edit == null ? s : edit.apply(s); }
        String html(ReportLanguage lang) { return ExecutiveSummaryHtml.render(scan, summary(), lang, note(lang)); }
    }

    static Map<String, Case> cases() throws Exception {
        Map<String, Case> out = new LinkedHashMap<>();
        out.put("01-petclinic", new Case(variant(PETCLINIC, d -> {}), null, null, null));
        out.put("02-petclinic-partiel", new Case(variant(PARTIAL, d -> {}), null,
                "fixture PetClinic, 25 composants mis en échec OSV", "PetClinic fixture, 25 components set to OSV failure"));
        out.put("03-petclinic-reponse-incomplete", new Case(variant(PETCLINIC, d -> d.put("status", "PARTIAL")), null,
                "fixture PetClinic, 86/86 interrogés, statut PARTIAL", "PetClinic fixture, 86/86 queried, PARTIAL status"));
        out.put("04-petclinic-archive", new Case(variant(PETCLINIC, d -> { d.remove("osvCoverage"); d.remove("osvDiagnostics"); }), null,
                "fixture PetClinic sans mesure de couverture", "PetClinic fixture without coverage measurement"));
        out.put("05-lacunes-nom-long", new Case(variant(PETCLINIC, d -> {
            d.put("project", "plateforme-facturation-recouvrement-multi-entites-service-historique-java");
            var comps = list(d, "components");
            int n = comps.size();
            List<Object> gaps = new ArrayList<>();
            String[] reasons = {"OSV_REQUEST_FAILED", "MISSING_VERSION", "UNSUPPORTED_ECOSYSTEM"};
            java.util.Set<String> failed = new java.util.HashSet<>();
            for (int i = 0, k = 0; i < n; i++) if (i % 3 == 0 || i % 7 == 1) {
                var c = map(comps.get(i));
                String coordinate = c.get("group") + ":" + c.get("name");
                failed.add(coordinate + "@" + c.get("version"));
                gaps.add(Map.of("index", i, "component", coordinate, "version", c.get("version"), "reason", reasons[k++ % 3]));
            }
            list(d, "vulnerabilities").removeIf(v -> failed.contains(map(v).get("component") + "@" + map(v).get("version")));
            d.put("status", "PARTIAL");
            d.put("osvCoverage", Map.of("available", true, "total", n, "queried", n - gaps.size()));
            d.put("osvDiagnostics", Map.of("available", true, "gaps", gaps));
            d.put("kevEvidence", Map.of("available", false));
            d.put("epssEvidence", Map.of("available", false));
        }), null, "fixture PetClinic, lacunes de 3 types, KEV et EPSS indisponibles, nom long",
                "PetClinic fixture, gaps of 3 kinds, KEV and EPSS unavailable, long name"));
        out.put("06-payment-hors-ligne", new Case(variant(OFFLINE, d -> {}), null, null, null));
        out.put("07-payment-osv-injoignable", new Case(variant(OSV_FAILED, d -> {}), null, null, null));
        out.put("08-payment-inventaire", new Case(variant(OFFLINE, d -> {
            d.put("status", "PARTIAL");
            int k = 0;
            for (Object g : list(map(d.get("osvDiagnostics")), "gaps")) map(g).put("reason", k++ < 2 ? "MISSING_COORDINATES" : "UNSUPPORTED_ECOSYSTEM");
        }), null, "fixture hors ligne, motifs d’inventaire non interrogeable", "offline fixture, non-queryable inventory reasons"));
        out.put("09-nouvel-avis-critique", new Case(variant(PETCLINIC, d -> targets(d).add(advisory("TEST-NEW-CRIT-0001",
                "org.apache.tomcat.embed:tomcat-embed-core", "9.0.125", "CRITICAL", "CVE-2099-0001", "9.0.100", "9.0.125"))), null,
                "test négatif, avis critique injecté sur une cible", "negative test, critical advisory injected on a target"));
        out.put("10-compteurs-incoherents", new Case(variant(PETCLINIC, d -> {
            d.put("osvCoverage", Map.of("available", true, "total", 87, "queried", 87));
            d.put("osvDiagnostics", Map.of("available", true, "gaps", List.of()));
        }), null, "fixture PetClinic, compteurs annoncés 87/87 pour 86 composants", "PetClinic fixture, counters announced 87/87 for 86 components"));
        out.put("11-trajectoire-retenue", new Case(variant(PETCLINIC, d -> {}), s -> {
            @SuppressWarnings("unchecked") var paths = new ArrayList<>((List<Map<String,Object>>) s.get("paths"));
            for (int i = 0; i < paths.size(); i++)
                if ("compatible".equals(paths.get(i).get("path"))) {
                    @SuppressWarnings("unchecked") var ids = new ArrayList<>((List<String>) paths.get(i).get("advisoryIds"));
                    ids.add("TEST-ONLY-IN-PLAN");
                    paths.set(i, ExecutiveSummary.reconcile(paths.get(i), ids));
                }
            var copy = new LinkedHashMap<>(s);
            copy.put("paths", paths);
            List<String> decisions = new ArrayList<>(List.of("CHECK_KEV_EXPOSURE", "INVESTIGATE_PLAN_INCONSISTENCY", "PLAN_MAJOR_MIGRATION"));
            copy.put("decisions", decisions);
            return copy;
        }, "fixture PetClinic, trajectoire du bloc compatible retenue (désaccord simulé avec le plan)",
                "PetClinic fixture, compatible block path withheld (simulated disagreement with the plan)"));
        out.put("12-aucun-avis", new Case(variant(NO_ADVISORY, d -> {}), null, null, null));
        out.put("13-kev-seul-indisponible", new Case(variant(PETCLINIC, d -> d.put("kevEvidence", Map.of("available", false))), null,
                "fixture PetClinic, catalogue KEV retiré, scores EPSS conservés", "PetClinic fixture, KEV catalogue removed, EPSS scores kept"));
        out.put("14-sans-parent-boot", new Case(variant(PETCLINIC, d -> { d.remove("bootEvidence"); d.put("springBootVersion", null); }), null,
                "fixture PetClinic, version et BOM Spring Boot retirés", "PetClinic fixture, Spring Boot version and BOM removed"));
        out.put("15-boot-connu-sans-parent", new Case(variant(PETCLINIC, d -> d.remove("bootEvidence")), null,
                "fixture PetClinic, BOM Spring Boot retiré (version 2.6.3 conservée)", "PetClinic fixture, Spring Boot BOM removed (version 2.6.3 kept)"));
        out.put("16-hors-ligne-causes-multiples", new Case(variant(OFFLINE, d -> {
            d.put("status", "PARTIAL");
            @SuppressWarnings("unchecked") var gaps = (List<Map<String,Object>>) ((Map<String,Object>) d.get("osvDiagnostics")).get("gaps");
            for (int i = 0; i < gaps.size(); i++) gaps.get(i).put("reason", i < 2 ? "OSV_REQUEST_FAILED" : "MISSING_VERSION");
        }), null, "analyse hors ligne réelle, 2 requêtes OSV en échec et 3 versions absentes simulées",
                "real offline scan, 2 failed OSV requests and 3 missing versions simulated"));
        return out;
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args.length > 0 ? args[0] : "build/executive-summary");
        Files.createDirectories(dir);
        for (var e : cases().entrySet())
            for (ReportLanguage lang : ReportLanguage.values())
                Files.writeString(dir.resolve(e.getKey() + "-" + lang.code() + ".html"), e.getValue().html(lang), StandardCharsets.UTF_8);
        System.out.println("ExecutiveSummaryCases: " + cases().size() * 2 + " documents in " + dir);
    }
}
