package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * PR 3: the technical HTML report states projections as projections. The advisories that a Boot line or a block is
 * estimated to remove are never a net reduction nor a verified fix; occurrences, distinct advisories and distinct CVE
 * are told apart; no absence of verification is shown as a nil result. The shared producers (SpringBootPlan.summaryLine,
 * used by the API and the interface) are left as they are.
 *
 * <p>Run with -Dcollect=true to list every failed check instead of stopping at the first (red evidence on an older build).
 */
public final class TechnicalReportWordingTests {
    private static final Path PETCLINIC = ExecutiveSummaryCases.PETCLINIC;
    private static final Path PARTIAL = ExecutiveSummaryCases.PARTIAL;
    private static final Path OFFLINE = ExecutiveSummaryCases.OFFLINE;
    private static final Path OSV_FAILED = ExecutiveSummaryCases.OSV_FAILED;
    private static final Path NO_ADVISORY = ExecutiveSummaryCases.NO_ADVISORY;
    private static final boolean COLLECT = Boolean.getBoolean("collect");
    private static final List<String> FAILED = new ArrayList<>();
    private static int checks = 0;

    private TechnicalReportWordingTests() {}

    public static void main(String[] args) throws Exception {
        Scan petclinic = ExecutiveSummaryTests.variant(PETCLINIC, d -> {});
        String fr = text(HtmlReport.render(petclinic, ReportLanguage.FR)), en = text(HtmlReport.render(petclinic, ReportLanguage.EN));

        // 1. Boot plan: initial advisories estimated absent, remaining and new ones; never « corrigés » nor 142 − 29 = 113.
        ok(fr.contains("Spring Boot 2.6.3, projection bornée en avis distincts : avec 2.7.18, 29 des 142 avis initiaux seraient absents, "
                + "mais 118 resteraient, dont 5 nouveau(x) apporté(s) par les versions cibles"), "FR Boot projection 2.7.18: " + around(fr, "Spring Boot 2.6.3"));
        ok(en.contains("Spring Boot 2.6.3, bounded projection in distinct advisories: with 2.7.18, 29 of the 142 initial advisories would be absent, "
                + "but 118 would remain, 5 of them new, brought in by the target versions"), "EN Boot projection 2.7.18: " + around(en, "Spring Boot 2.6.3"));
        ok(fr.contains("avec 4.0.11, 138 des 142 avis initiaux seraient absents, mais 4 resteraient, dont 0 nouveau(x) apporté(s) par les versions cibles "
                + "(aucun avis restant estimé sur les dépendances gérées par Spring Boot), migration majeure ; 2 dépendance(s) hors BOM"), "FR Boot projection 4.0.11");
        ok(fr.contains("À vérifier par compilation, tests et nouvelle analyse comparable.") && en.contains("To be checked by build, tests and a comparable new scan."), "projection to be verified");
        for (String bad : List.of("Avis corrigés", "corrige tout ce que gère Spring Boot", "corrige 29 avis", "corrige 138 avis", "113 avis", "113 resteraient"))
            ok(!fr.contains(bad), "FR without \u00ab " + bad + " \u00bb");
        for (String bad : List.of("Advisories addressed", "estimated to address", "113 would remain"))
            ok(!en.contains(bad), "EN without \u00ab " + bad + " \u00bb");
        ok(fr.contains("Avis initiaux estimés absents Restants estimés (dont nouveaux) Restants (gérés par Boot)")
                && en.contains("Initial advisories estimated absent Estimated remaining (new among them)"), "Boot table headers");
        ok(fr.contains("2.7.18 (meilleure option sans changement de version majeure) montée de version mineure 29 / 142 118 (dont 5 nouveau(x)) 117 1"), "Boot row 2.7.18: " + around(fr, "2.7.18 (meilleure"));
        ok(fr.contains("2.6.15 correctif sur la branche actuelle 20 / 142 123 (dont 1 nouveau(x))"), "Boot row 2.6.15: one new advisory from the target versions");

        // 2. Both uses in the HTML (priorities and section) carry the projection; the shared producer stays unchanged.
        String priorities = between(fr, "Priorités opérationnelles", "Ces décisions sont indicatives");
        ok(priorities.contains("projection bornée en avis distincts : avec 2.7.18, 29 des 142 avis initiaux seraient absents, mais 118 resteraient"), "priorities: Boot projection");
        ok(!priorities.contains("corrige"), "priorities: no « corrige »");
        String producer = Json.string(ReportLanguage.render(ReportLanguage.FR, () -> SpringBootPlan.forScan(petclinic)).get("summaryLine"));
        ok(producer.equals("Spring Boot 2.6.3 : passer à 2.7.18 corrige 29 avis sur 142 ; 4.0.11 corrige 138 avis (toutes les dépendances gérées par Spring Boot), "
                + "migration majeure ; 2 dépendance(s) hors BOM à mettre à jour séparément."), "SpringBootPlan.summaryLine (API, interface) unchanged: " + producer);

        // 3. Occurrences, distinct advisories, distinct CVE; minimum on partial or unmeasured coverage; never a nil result.
        ok(fr.contains("149 Occurrences d'avis OSV 142 avis distincts") && en.contains("149 OSV advisory occurrences 142 distinct advisories"), "tiles: occurrences and distinct");
        ok(fr.contains("CISA KEV : 5 occurrence(s) d'avis OSV (3 avis distincts) associée(s) à 3 CVE distincte(s) du catalogue publié le 2026-12-18T19:46:51.5617Z. ")
                && en.contains("CISA KEV: 5 OSV advisory occurrence(s) (3 distinct advisories) linked to 3 distinct CVE(s)"), "KEV: occurrences, advisories, CVE: " + around(fr, "CISA KEV : 5"));
        ok(fr.contains("EPSS ≥ 10 % : 14 avis distincts hors KEV (14 occurrences)"), "EPSS: distinct and occurrences");
        // One advisory carrying two KEV CVE (its aliases): both are counted as distinct CVE.
        Scan twoAliases = ExecutiveSummaryTests.variant(PETCLINIC, d -> {
            @SuppressWarnings("unchecked") var kev = (Map<String,Object>) d.get("kevEvidence");
            var matched = new java.util.LinkedHashMap<String,Object>(ExecutiveSummaryTests.map(kev.get("matchedCves")));
            matched.put("CVE-2099-0001", "2026-12-01");
            kev.put("matchedCves", matched);
            @SuppressWarnings("unchecked") var vulns = (List<Map<String,Object>>) d.get("vulnerabilities");
            for (var v : vulns) if ("GHSA-83qj-6fr2-vhqg".equals(v.get("id"))) {
                var aliases = new ArrayList<Object>(Json.arrayOrEmpty(v.get("aliases")));
                aliases.add("CVE-2099-0001");
                v.put("aliases", aliases);
            }
        });
        String two = text(HtmlReport.render(twoAliases, ReportLanguage.FR));
        ok(two.contains("CISA KEV : 5 occurrence(s) d'avis OSV (3 avis distincts) associée(s) à 4 CVE distincte(s)"), "one advisory, two KEV CVE: 4 distinct CVE: " + around(two, "CISA KEV : 5"));
        ok(HtmlReport.kevCves(twoAliases.vulnerabilities().stream().filter(v -> v.id().equals("GHSA-83qj-6fr2-vhqg")).findFirst().orElseThrow(), twoAliases)
                .equals(new java.util.TreeSet<>(List.of("CVE-2025-24813", "CVE-2099-0001"))), "kevCves: both aliases of one advisory");
        Scan duplicate = ExecutiveSummaryTests.variant(PETCLINIC, d -> {
            @SuppressWarnings("unchecked") var vulns = (List<Map<String,Object>>) d.get("vulnerabilities");
            var copy = new java.util.LinkedHashMap<>(vulns.get(0));
            copy.put("component", "org.example:copy-of-first");
            vulns.add(copy);
        });
        String dup = text(HtmlReport.render(duplicate, ReportLanguage.FR));
        ok(dup.contains("150 Occurrences d'avis OSV 142 avis distincts"), "duplicate advisory: one more occurrence, same distinct count: " + around(dup, "Occurrences d'avis"));

        Scan partial = ExecutiveSummaryTests.variant(PARTIAL, d -> {});
        String p = text(HtmlReport.render(partial, ReportLanguage.FR)), pEn = text(HtmlReport.render(partial, ReportLanguage.EN));
        ok(p.contains("124 Occurrences d'avis OSV 120 avis distincts · au moins : couverture partielle") && pEn.contains("· at least: partial coverage"), "partial: tiles at least: " + around(p, "Occurrences d'avis"));
        ok(p.contains("Spring Boot 2.6.3, projection sur les données disponibles, en avis distincts : avec 2.7.18, 26 des 120 avis initiaux seraient absents et 117 avis seraient relevés "
                + "sur les versions cibles, dont 23 hors des avis initiaux (nouveaux, ou présents sur des composants non interrogés)")
                && !p.contains("23 nouveau") && p.contains("117 (dont 23 hors avis initiaux)")
                && pEn.contains("Spring Boot 2.6.3, projection on the available data, in distinct advisories: with 2.7.18, 26 of the 120 initial advisories would be absent and 117 advisories would be found on the target versions, 23 of them outside the initial advisories (new, or present on components not queried)"),
                "partial: advisories outside the initial ones never called new: " + around(p, "Spring Boot 2.6.3, projection"));
        // Under partial coverage a projection is neither complete nor a minimum: never « au moins » / « minimum » on a projection,
        // never « ne sont pas comptés » (the targets of components not queried were probed and counted).
        String bootPart = between(p, "Monter Spring Boot", "Correctifs prêts à copier");
        ok(!bootPart.contains("au moins") && !bootPart.contains("Les restants sont un minimum")
                && !bootPart.contains("ne sont pas comptés") && !between(p, "Priorités", "Ces décisions").contains("au moins"), "partial: projection not called a minimum: " + around(bootPart, "Couverture OSV partielle"));
        ok(p.contains("Couverture OSV partielle : ces projections reposent sur les données disponibles. Les avis initiaux ne couvrent que les composants interrogés, "
                + "alors que les versions cibles ont pu être interrogées pour des composants absents de ces avis. Les chiffres projetés ne sont donc ni complets ni un minimum garanti.")
                && pEn.contains("The projected figures are therefore neither complete nor a guaranteed minimum."), "partial: limit of the projection stated");
        ok(p.contains("du catalogue publié le 2026-12-18T19:46:51.5617Z, sur les seuls composants interrogés.") && pEn.contains(", on the queried components only."), "partial: KEV scope");

        Scan archive = ExecutiveSummaryTests.variant(PETCLINIC, d -> { d.remove("osvCoverage"); d.remove("osvDiagnostics"); });
        String arc = text(HtmlReport.render(archive, ReportLanguage.FR));
        ok(arc.contains("149 Occurrences d'avis OSV 142 avis distincts · au moins : couverture non mesurée")
                && arc.contains("Couverture OSV non mesurée : ces projections reposent sur les avis enregistrés ; leur complétude n'est pas connue."), "archive: minimum on measured counts, projection reserve");

        for (Path unverified : List.of(OFFLINE, OSV_FAILED)) {
            Scan u = ExecutiveSummaryTests.variant(unverified, d -> {});
            for (ReportLanguage lang : ReportLanguage.values()) {
                String uText = text(HtmlReport.render(u, lang));
                String tag = unverified.getFileName() + " " + lang + ": ";
                ok(lang == ReportLanguage.FR ? uText.contains("— Occurrences d'avis OSV non vérifié : aucun composant comparé aux avis OSV")
                        : uText.contains("— OSV advisory occurrences not verified: no component compared with OSV advisories"), tag + "tiles not verified: " + around(uText, lang == ReportLanguage.FR ? "Occurrences d'avis" : "occurrences"));
                ok(lang == ReportLanguage.FR ? uText.contains("Aucun avis relevé parce qu'aucun composant n'a été comparé aux avis OSV : ce n'est pas un résultat nul.")
                        : uText.contains("No advisory found because no component was compared with OSV advisories: this is not a nil result."), tag + "no nil result");
                ok(!uText.contains("0 Occurrences") && !uText.contains("0 OSV advisory") && !uText.contains("Aucun avis répertorié") && !uText.contains("No advisory listed"), tag + "no zero shown as a result");
            }
        }
        String none = text(HtmlReport.render(ExecutiveSummaryTests.variant(NO_ADVISORY, d -> {}), ReportLanguage.FR));
        ok(none.contains("Aucun avis OSV connu sur les composants interrogés à la date de l'analyse ; cela ne garantit pas l'absence de vulnérabilité."), "complete, no advisory: no guarantee");

        // 4. No new dependency: what the POMs read show, with the completeness reserve when it applies.
        String complete = incoming(true, ReportLanguage.FR), incomplete = incoming(false, ReportLanguage.FR);
        ok(complete.equals("<p>Aucune nouvelle dépendance ni version déplacée n'a été relevée dans les POM consultés.</p>"), "incoming none, complete: " + complete);
        ok(incomplete.equals("<p>Aucune nouvelle dépendance ni version déplacée n'a été relevée dans les POM consultés ; certains POM publiés n'ont pas pu être lus : ce constat peut être incomplet.</p>"),
                "incoming none, incomplete POM: " + incomplete);
        ok(incoming(true, ReportLanguage.EN).equals("<p>No new dependency and no moved version was found in the POMs read.</p>"), "incoming none EN");
        ok(fr.contains("ce constat peut être incomplet") && !fr.contains("Aucune nouvelle dépendance apportée"), "PetClinic: incomplete POM reserve, old sentence gone");

        // 5. EPSS outside KEV only when the KEV catalogue was read; overrides block in distinct advisories.
        Scan kevOff = ExecutiveSummaryTests.variant(PETCLINIC, d -> d.put("kevEvidence", Map.of("available", false)));
        String k = text(HtmlReport.render(kevOff, ReportLanguage.FR)), kEn = text(HtmlReport.render(kevOff, ReportLanguage.EN));
        ok(k.contains("EPSS ≥ 10 % : 17 avis distincts (19 occurrences)") && k.contains("exclusion KEV non évaluée : catalogue indisponible") && !between(k, "Priorités", "Ces décisions").contains("hors KEV"),
                "KEV unavailable: EPSS on all advisories: " + around(k, "EPSS ≥"));
        ok(kEn.contains("KEV exclusion not assessed: catalogue unavailable") && !between(kEn, "Operational priorities", "These decisions").contains("outside KEV"), "KEV unavailable EN");
        ok(fr.contains("projection bornée après application : 69 avis distincts sur 142") && en.contains("bounded projection after applying it: 69 of 142 distinct advisories"), "overrides: projection in distinct advisories");

        // Every stored report: none of the old wordings in either language.
        try (var files = Files.walk(Path.of("tests/fixtures"))) {
            for (Path f : files.filter(x -> x.toString().endsWith(".json") || x.toString().endsWith(".json.gz")).sorted().toList()) {
                Scan s;
                try { s = ExecutiveSummaryTests.variant(f, d -> {}); } catch (RuntimeException notAScan) { continue; }
                if (s == null || s.id() == null || s.id().isBlank()) continue;
                for (ReportLanguage lang : ReportLanguage.values()) {
                    String t = text(HtmlReport.render(s, lang));
                    for (String bad : List.of("Avis corrigés", "corrige tout", " corrige ", "Advisories addressed", "estimated to address", "Aucune nouvelle dépendance apportée",
                            "No new dependency brought", "Aucun avis répertorié dans le périmètre", "No advisory listed within"))
                        ok(!t.contains(bad), f.getFileName() + " " + lang + ": without \u00ab " + bad + " \u00bb");
                }
            }
        }

        if (!FAILED.isEmpty()) {
            FAILED.forEach(f -> System.out.println("FAIL " + f));
            throw new AssertionError(FAILED.size() + " of " + checks + " checks failed");
        }
        System.out.println("TechnicalReportWordingTests: " + checks + " checks passed");
    }

    private static String incoming(boolean complete, ReportLanguage lang) {
        var block = Map.<String,Object>of("incomingChecked", true, "incoming", List.of(), "shifted", List.of(), "incomingComplete", complete);
        return ReportLanguage.render(lang, () -> { StringBuilder b = new StringBuilder(); HtmlReport.appendIncoming(b, block); return b.toString(); });
    }

    static String text(String html) {
        String t = html.replaceAll("(?s)<style.*?</style>", " ").replaceAll("(?s)<pre.*?</pre>", " ").replaceAll("<[^>]+>", " ");
        t = t.replace("&#39;", "'").replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
        return t.replaceAll("\\s+", " ").trim();
    }

    private static String around(String text, String from) {
        int i = Math.max(0, text.indexOf(from));
        return text.substring(i, Math.min(text.length(), i + 220));
    }

    private static String between(String text, String from, String to) {
        int i = text.indexOf(from), j = i < 0 ? -1 : text.indexOf(to, i);
        return i < 0 || j < 0 ? "" : text.substring(i, j);
    }

    private static void ok(boolean value, String message) {
        checks++;
        if (!value) { if (COLLECT) FAILED.add(message); else throw new AssertionError(message); }
    }
}
