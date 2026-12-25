package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Executive summary document (3.0, PR 2), without a browser: content rules on the 16 cases in French and English, and
 * the route contract (protected export, strict language, UUID, missing scan, consultation, no external request).
 * Print rules (A4, margins, scale, sizes, contrast) are checked in Chrome by tests/executive_summary_print.py.
 */
public final class ExecutiveSummaryHtmlTests {
    private static int checks = 0;
    /** -Dcollect=true lists every failed check instead of stopping at the first (red evidence against an older build). */
    private static final boolean COLLECT = Boolean.getBoolean("collect");
    private static final List<String> FAILED = new ArrayList<>();

    private static void ok(boolean value, String message) {
        checks++;
        if (!value) { if (COLLECT) FAILED.add(message); else throw new AssertionError(message); }
    }

    private static void eq(Object expected, Object actual, String message) {
        ok(Objects.equals(expected, actual), message + ": expected " + expected + ", got " + actual);
    }

    /** Visible text of an HTML fragment: tags removed, entities decoded, spaces collapsed. */
    static String text(String html) {
        String noStyle = html.replaceAll("(?s)<style>.*?</style>", " ").replaceAll("(?s)<title>.*?</title>", " ");
        return noStyle.replaceAll("<[^>]+>", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
                .replace("&#39;", "'").replace("&amp;", "&").replaceAll("\\s+", " ").trim();
    }

    static List<String> all(String html, String regex) {
        List<String> out = new ArrayList<>();
        Matcher m = Pattern.compile(regex, Pattern.DOTALL).matcher(html);
        while (m.find()) out.add(m.group(1));
        return out;
    }

    public static void main(String[] args) throws Exception {
        catalogue();
        var cases = ExecutiveSummaryCases.cases();
        for (var e : cases.entrySet()) content(e.getKey(), e.getValue());
        specificCases(cases);
        escaping();
        api();
        if (!FAILED.isEmpty()) {
            FAILED.forEach(f -> System.out.println("FAIL " + f));
            throw new AssertionError(FAILED.size() + " of " + checks + " checks failed");
        }
        System.out.println("ExecutiveSummaryHtmlTests: " + checks + " checks passed");
    }

    /** S8: every text exists in French and English, with the same placeholders. */
    static void catalogue() {
        Pattern ph = Pattern.compile("\\{([a-zA-Z]+)}");
        for (var e : ExecutiveSummaryHtml.catalogue().entrySet()) {
            String fr = e.getValue()[0], en = e.getValue()[1];
            ok(!fr.isBlank() && !en.isBlank(), e.getKey() + ": both languages");
            List<String> a = new ArrayList<>(), b = new ArrayList<>();
            Matcher m = ph.matcher(fr); while (m.find()) a.add(m.group(1));
            m = ph.matcher(en); while (m.find()) b.add(m.group(1));
            a.sort(null); b.sort(null);
            eq(a, b, e.getKey() + ": same placeholders in French and English");
            eq(fr.split("\\|", -1).length, en.split("\\|", -1).length, e.getKey() + ": same columns");
        }
    }

    @SuppressWarnings("unchecked")
    static void content(String name, ExecutiveSummaryCases.Case c) {
        var summary = c.summary();
        String state = (String) ((Map<String,Object>) summary.get("coverage")).get("state");
        List<String> numbers = new ArrayList<>();
        for (ReportLanguage lang : ReportLanguage.values()) {
            String tag = name + " " + lang.code();
            String html = c.html(lang);
            String text = text(html);
            ok(html.startsWith("<!DOCTYPE html><html lang=\"" + lang.code() + "\">"), tag + ": language");
            ok(html.contains("data-state=\"" + state + "\""), tag + ": state");
            ok(html.contains(c.scan().id()), tag + ": full scan id (footer)");
            // Self-contained: no script, no external resource, no link to load.
            ok(!html.contains("<script") && !html.contains("<link") && !html.contains("<img") && !html.contains("url(")
                    && !html.contains("src=") && !html.contains("href=") && !html.contains("@import"), tag + ": no external resource");
            // Simulated inputs are marked in the document itself, and only them.
            eq(c.noteFr() != null, html.contains("data-demonstration=\"true\""), tag + ": simulation mark");
            // S4: no vulnerability value without a lookup; minimums when coverage is incomplete.
            List<String> tiles = all(html, "<div class=\"tile[^\"]*\" data-metric=\"[a-z]+\" data-nature=\"[a-z]+\"><span class=\"t\">[^<]*</span><b>([^<]*)</b>");
            eq(4, tiles.size(), tag + ": four risk cards");
            if (state.equals("UNVERIFIED")) {
                ok(tiles.stream().allMatch("—"::equals), tag + ": no value when nothing was verified " + tiles);
                ok(!html.contains("class=\"page2\""), tag + ": one page, nothing to detail");
                ok(!Pattern.compile("\\b0 (avis|advisor|CVE)").matcher(text).find(), tag + ": no misleading zero");
            }
            String atLeast = lang == ReportLanguage.FR ? "au moins " : "at least ";
            if (state.equals("PARTIAL") || state.equals("UNMEASURED")) {
                ok(tiles.stream().allMatch(t -> t.equals("—") || t.equals("0") || t.startsWith(atLeast)), tag + ": minimums " + tiles);
                ok(html.contains("data-paths=\"hidden\"") && !html.contains("data-path=\""), tag + ": no global path on incomplete coverage");
            }
            // Missing data is never a zero.
            var kev = (Map<String,Object>) summary.get("kev");
            if ("NOT_EVALUATED".equals(kev.get("status")))
                ok(html.contains("data-metric=\"kev\" data-nature=\"unknown\"><span class=\"t\">") && tiles.get(0).equals("—"), tag + ": KEV not assessed, not 0");
            var epss = (Map<String,Object>) summary.get("epss");
            if ("NOT_EVALUATED".equals(epss.get("status"))) ok(tiles.get(3).equals("—"), tag + ": EPSS not assessed, not 0");
            // S2: every projection is named as one; the paths carry their caveat about future vulnerabilities.
            for (String p : all(html, "<(?:p|td)[^>]*data-nature=\"projection\"[^>]*>([^<]*)<"))
                ok(p.toLowerCase().contains("projection"), tag + ": projection named: " + p);
            if (html.contains("data-path=\""))
                ok(text.contains(lang == ReportLanguage.FR ? "ne signifie pas « 0 vulnérabilité future »" : "does not mean \u201c0 future vulnerability\u201d"), tag + ": KEV caveat");
            // S5: vocabulary and percentages in context.
            String lower = text.toLowerCase();
            for (String w : lang == ReportLanguage.FR
                    ? List.of("sécurisé", "conforme", "sans risque", "aucune vulnérabilité", " corrige ", "corrigés", "traités", "vérifiée :")
                    : List.of("secure ", "compliant", "risk-free", "no vulnerabilit", " fixes ", " fixed", "resolved"))
                if (!(w.equals("no vulnerabilit") && lower.contains("does not mean no vulnerabilities")))
                    ok(!lower.contains(w), tag + ": no reassuring word \u201c" + w.trim() + "\u201d");
            for (String pct : all(text, "(.{0,12}\\d+ ?%)"))
                ok(pct.contains("EPSS"), tag + ": percentage only for the EPSS threshold: " + pct);
            // Proof is never asserted, and its three findings are written even when nothing was verified.
            ok(html.contains("<table class=\"proof\"") || html.contains("class=\"proof\""), tag + ": proof findings present");
            if (true)
                ok(lang == ReportLanguage.FR ? text.contains("Nouvelle analyse comparable : non documentée")
                        : text.replace(" :", ":").contains("Comparable new scan: not documented"), tag + ": proof not documented");
            // No reference to a page the document does not have; no empty parent or dangling arrow in a sentence.
            if (!html.contains("class=\"page2\""))
                ok(!text.contains("page 2"), tag + ": no reference to a missing page 2");
            for (String bad : List.of("→ et ", "→ and ", "Spring Boot )", "Spring Boot )", "non identifiée →", "not identified →", "Spring Boot  "))
                ok(!text.contains(bad), tag + ": no empty parent \u201c" + bad + "\u201d");
            // EPSS outside KEV only when KEV was evaluated.
            if ("MEASURED".equals(epss.get("status")) && "NOT_EVALUATED".equals(kev.get("status"))) {
                ok(!text.contains("hors KEV") && !text.contains("outside KEV"), tag + ": no \u201coutside KEV\u201d without KEV");
                ok(text.contains(lang == ReportLanguage.FR ? "EPSS ≥ 10 % tous avis" : "EPSS ≥ 10% all advisories"), tag + ": EPSS on all advisories, named");
            }
            // Every decision of the model is written, in the model's order.
            List<String> decisions = all(html, "data-decision=\"([A-Z_]+)\"");
            eq(summary.get("decisions"), decisions, tag + ": decisions");
            numbers.add(String.join(" ", all(html, "<b>([^<]*\\d[^<]*)</b>")) + " | "
                    + String.join(" ", all(html, "<td class=\"n[^\"]*\">([^<]*)</td>")));
        }
        // S8: same figures in French and English.
        // Only the figures are compared: words (« au moins », « non évalué ») are translated.
        eq(numbers.get(0).replaceAll("[^0-9()|/ ]", "").replaceAll("\\s+", " "), numbers.get(1).replaceAll("[^0-9()|/ ]", "").replaceAll("\\s+", " "),
                name + ": same figures FR/EN");
    }

    static void specificCases(Map<String, ExecutiveSummaryCases.Case> cases) throws Exception {
        String fr = text(cases.get("01-petclinic").html(ReportLanguage.FR));
        ok(fr.contains("142 avis distincts touchent 28 composants (149 occurrences), dont 22 critiques"), "S1 PetClinic measured figures");
        ok(fr.contains("Projection bornée : 69 avis restants, dont 1 nouveau(x) et 5 critiques ; 0 des 3 CVE KEV identifiées subsisteraient ; KEV des nouveaux avis non évalué"),
                "S1 compatible block decision");
        ok(fr.contains("Projection bornée : 4 avis restants, dont 3 critiques, sur des dépendances hors BOM (mysql-connector-java, thymeleaf-spring5)"), "S1 migration decision");
        ok(fr.indexOf("Vérifier l’exposition des composants KEV") < fr.indexOf("Évaluer et tester le bloc candidat"), "KEV exposure before the candidate block");
        String neg = text(cases.get("09-nouvel-avis-critique").html(ReportLanguage.FR));
        ok(neg.contains("Projection bornée : 70 avis restants, dont 2 nouveau(x) et 6 critiques"), "S13 new critical advisory shown on page 1");
        String inc = text(cases.get("10-compteurs-incoherents").html(ReportLanguage.FR));
        ok(inc.contains("inconnu : compteurs annoncés 87 / 87 pour un inventaire de 86") && inc.contains("COUVERTURE NON MESURÉE"), "inconsistent counters");
        ok(!Pattern.compile("(^|[^0-9-])-1\\b").matcher(inc.replaceAll("\\d{4}-\\d{2}-\\d{2}", "")).find(), "never -1");
        String wh = cases.get("11-trajectoire-retenue").html(ReportLanguage.FR);
        ok(wh.contains("data-path=\"compatible\" data-nature=\"withheld\"") && text(wh).contains("retenue : incohérente avec son plan, aucun chiffre publié"), "withheld path");
        String row = wh.substring(wh.indexOf("data-path=\"compatible\""), wh.indexOf("</tr>", wh.indexOf("data-path=\"compatible\"")));
        ok(!text("<x " + row + ">").matches(".*\\d.*") || text("<x " + row + ">").replaceAll("Spring Boot [0-9.]+", "").chars().noneMatch(Character::isDigit), "no figure in the withheld row: " + text("<x " + row));
        ok(text(wh).contains("Faire examiner l’incohérence"), "investigate decision");
        ok(!text(wh).contains("Évaluer et tester le bloc candidat"), "no quantified candidate decision");
        String off = text(cases.get("06-payment-hors-ligne").html(ReportLanguage.EN));
        ok(off.contains("VULNERABILITIES NOT VERIFIED") && off.contains("No advisories does not mean no vulnerabilities"), "offline");
        String noKev = cases.get("05-lacunes-nom-long").html(ReportLanguage.FR);
        ok(text(noKev).contains("Le catalogue CISA KEV était indisponible"), "KEV unavailable sentence");
        ok(text(noKev).contains("plateforme-facturation-recouvrement-multi-entites-service-historique-java"), "long project name, whole");
        String unk = cases.get("05-lacunes-nom-long").html(ReportLanguage.EN);
        ok(text(unk).contains("unknown"), "component KEV unknown without catalogue");
        String archive = text(cases.get("04-petclinic-archive").html(ReportLanguage.FR));
        ok(archive.contains("non mesuré (86 composants dans l’inventaire)") && archive.contains("au moins 142 avis distincts"), "archive");
        String none = text(cases.get("12-aucun-avis").html(ReportLanguage.FR));
        ok(none.contains("aucun avis connu à cette date. Cela ne garantit pas l’absence de vulnérabilité"), "no advisory: no guarantee written");
        ok(none.contains("Aucune trajectoire à projeter") && !none.contains("0 avis distincts touchent"), "no advisory: no path, no zero count sentence");
        ok(none.contains("Aucune décision de correction issue de cette analyse") && none.contains("Aucun composant concerné"), "no advisory: no empty table");
        ok(!cases.get("12-aucun-avis").html(ReportLanguage.FR).contains("<tbody></tbody>"), "no empty table body");
        String noneEn = text(cases.get("12-aucun-avis").html(ReportLanguage.EN));
        ok(noneEn.contains("does not guarantee the absence of vulnerabilities") && noneEn.contains("No path to project"), "no advisory EN");
        String kevOff = text(cases.get("13-kev-seul-indisponible").html(ReportLanguage.FR));
        ok(kevOff.contains("EPSS ≥ 10 % tous avis 17 avis distincts · exclusion KEV non évaluée"), "KEV alone unavailable: EPSS on all advisories (17), named: " + snippet(kevOff, "EPSS ≥"));
        String kevOffEn = text(cases.get("13-kev-seul-indisponible").html(ReportLanguage.EN));
        ok(kevOffEn.contains("EPSS ≥ 10% all advisories 17 distinct advisories · KEV exclusion not assessed"), "KEV alone unavailable EN: " + snippet(kevOffEn, "EPSS ≥"));
        String ref = text(cases.get("01-petclinic").html(ReportLanguage.FR));
        ok(ref.contains("EPSS ≥ 10 % hors KEV 14 avis distincts"), "reference EPSS outside KEV: 14");
        String noParent = text(cases.get("14-sans-parent-boot").html(ReportLanguage.FR));
        ok(noParent.contains("Évaluer et tester le bloc candidat sur une branche dédiée : 28 surcharges de versions, sans parent Spring Boot identifié ni changement de parent, sans version majeure."),
                "no Boot parent: block of overrides only: " + snippet(noParent, "Évaluer"));
        ok(noParent.contains("Bloc candidat compatible (surcharges seules)") && !noParent.contains("Spring Boot  seul"), "no Boot parent: path label");
        String noParentEn = text(cases.get("14-sans-parent-boot").html(ReportLanguage.EN));
        ok(noParentEn.contains("28 version overrides, no Spring Boot parent identified and no parent change, no major version.")
                && noParentEn.contains("Compatible candidate block (overrides only)"), "no Boot parent EN: " + snippet(noParentEn, "Assess"));
        String keep = text(cases.get("15-boot-connu-sans-parent").html(ReportLanguage.FR));
        ok(keep.contains("28 surcharges de versions, parent Spring Boot 2.6.3 inchangé, sans version majeure."), "Boot known, no parent candidate: " + snippet(keep, "Évaluer"));
        String keepEn = text(cases.get("15-boot-connu-sans-parent").html(ReportLanguage.EN));
        ok(keepEn.contains("28 version overrides, Spring Boot parent 2.6.3 unchanged, no major version."), "Boot known, no parent candidate EN: " + snippet(keepEn, "Assess"));
        var multi = cases.get("16-hors-ligne-causes-multiples");
        var mcov = (Map<String,Object>) multi.summary().get("coverage");
        ok("UNVERIFIED".equals(mcov.get("state")) && "MULTIPLE".equals(mcov.get("cause")), "multiple causes: model unchanged (UNVERIFIED/MULTIPLE)");
        String m = text(multi.html(ReportLanguage.FR));
        ok(m.contains("plusieurs causes : 3 × version absente, 2 × requête OSV en échec") && !m.contains("page 2"), "multiple causes on page 1: " + snippet(m, "plusieurs"));
        ok(m.contains("Nouvelle analyse comparable : non documentée") && m.contains("Compilation : non vérifiée") && m.contains("Tests applicatifs : non vérifiés"), "proof on a one-page document");
        String mEn = text(multi.html(ReportLanguage.EN)).replace(" :", ":");
        ok(mEn.contains("several causes: 3 × missing version, 2 × OSV request failed") && !mEn.contains("page 2") && mEn.contains("Comparable new scan: not documented"), "multiple causes EN");
        // Every stored report of the earlier versions renders, in both languages (an API 500 otherwise).
        try (var files = java.nio.file.Files.walk(java.nio.file.Path.of("tests/fixtures/reports-1b"))) {
            for (var f : files.filter(x -> x.toString().contains("/scans/") && x.toString().endsWith(".json")).toList()) {
                Scan old = ExecutiveSummaryTests.variant(f, d -> {});
                for (ReportLanguage l : ReportLanguage.values()) {
                    String html = ExecutiveSummaryHtml.render(old, l);
                    ok(html.contains(old.id()) && html.endsWith("</html>"), "stored report renders: " + f.getFileName() + " " + l);
                }
            }
        }
    }

    static String snippet(String text, String from) { int i = Math.max(0, text.indexOf(from)); return text.substring(i, Math.min(text.length(), i + 200)); }

    static void escaping() throws Exception {
        Scan scan = ExecutiveSummaryTests.variant(ExecutiveSummaryCases.PETCLINIC, d -> d.put("project", "<script>alert(1)</script> & \"x\""));
        String html = ExecutiveSummaryHtml.render(scan, ReportLanguage.FR);
        ok(!html.contains("<script>alert"), "project name escaped");
        ok(html.contains("&lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;x&quot;"), "escaped as text");
        eq(html, ExecutiveSummaryHtml.render(scan, ReportLanguage.FR), "deterministic");
    }

    // ---------------------------------------------------------------------------------------------------------
    // S10: the route

    static void api() throws Exception {
        eq(Capabilities.Operation.REPORT_EXPORT, ApiServer.operation("GET", "/api/v1/scans/" + java.util.UUID.randomUUID() + "/summary", URI.create("/")),
                "GET summary is the protected export operation, not the generic read fallback");
        eq(null, ApiServer.operation("POST", "/api/v1/scans/" + java.util.UUID.randomUUID() + "/summary", URI.create("/")), "no other method");
        Scan scan = ExecutiveSummaryTests.scan(ExecutiveSummaryCases.PETCLINIC);
        var osv = com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var count = new CapabilitiesTests.Counters();
        osv.createContext("/", e -> { count.osv.incrementAndGet(); byte[] b = "{\"results\":[]}".getBytes(); e.sendResponseHeaders(200, b.length); e.getResponseBody().write(b); e.close(); });
        osv.start();
        String base = "/api/v1/scans/" + scan.id() + "/summary";
        try {
            for (var profile : List.of(Capabilities.Profile.STANDARD, Capabilities.Profile.CONSULTATION)) {
                Path data = Files.createTempDirectory("lg-summary-").resolve("scans");
                new ScanStore(data).save(scan);
                try (var s = CapabilitiesTests.server(data, CapabilitiesTests.of(profile, null), new CapabilitiesTests.Counters(), osv)) {
                    String p = profile.name();
                    // Snapshot once the server is up (it prepares its own folders at start), compared after every request.
                    List<String> before = CapabilitiesTests.tree(data.getParent());
                    var fr = CapabilitiesTests.send(s, LocalAccess.Role.VIEWER, "GET", base, null, null);
                    eq(200, fr.status(), p + ": Lecteur reads the summary");
                    eq(ExecutiveSummaryHtml.render(scan, ReportLanguage.FR), fr.body(), p + ": the rendered document");
                    var en = CapabilitiesTests.send(s, LocalAccess.Role.VIEWER, "GET", base + "?lang=en", null, null);
                    eq(200, en.status(), p + ": English");
                    ok(en.body().startsWith("<!DOCTYPE html><html lang=\"en\">"), p + ": English document");
                    for (String bad : List.of("?lang=xx", "?lang=", "?lang", "?lang=fr&lang=en", "?lang=EN"))
                        eq(400, CapabilitiesTests.send(s, LocalAccess.Role.VIEWER, "GET", base + bad, null, null).status(), p + ": " + bad + " refused");
                    eq(400, CapabilitiesTests.send(s, LocalAccess.Role.VIEWER, "GET", "/api/v1/scans/not-a-uuid/summary", null, null).status(), p + ": invalid UUID");
                    eq(404, CapabilitiesTests.send(s, LocalAccess.Role.VIEWER, "GET", "/api/v1/scans/" + java.util.UUID.randomUUID() + "/summary", null, null).status(), p + ": unknown scan");
                    ok(CapabilitiesTests.send(s, LocalAccess.Role.ADMIN, "POST", base, "application/json", "{}").status() >= 400, p + ": POST refused");
                    // No session: refused before any work.
                    var anonymous = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + s.port() + base)).GET().build(),
                            HttpResponse.BodyHandlers.ofString());
                    eq(401, anonymous.statusCode(), p + ": no session");
                    ok(!anonymous.body().contains("spring-petclinic"), p + ": nothing leaked without a session");
                    var headers = HttpClient.newHttpClient().send(AuthTestClient.builder(s, URI.create("http://127.0.0.1:" + s.port() + base + "?lang=en"), LocalAccess.Role.VIEWER).GET().build(),
                            HttpResponse.BodyHandlers.discarding()).headers();
                    eq("attachment; filename=legacyguard-" + scan.id() + "-en-summary.html", headers.firstValue("Content-Disposition").orElse(""), p + ": file name");
                    eq("text/html; charset=utf-8", headers.firstValue("Content-Type").orElse(""), p + ": content type");
                    eq(before, CapabilitiesTests.tree(data.getParent()), p + ": no file created or changed");
                }
            }
            eq(0, count.osv.get(), "no external request: OSV never called");
        } finally {
            osv.stop(0);
        }
    }
}
