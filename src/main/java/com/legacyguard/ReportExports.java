package com.legacyguard;

import static com.legacyguard.ReportText.t;

import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.Map;

/**
 * Spreadsheet-friendly CSV with formula injection protection.
 * 3.0, lot 1C-1: in the report language ({@link ReportLanguage}). French by default, byte for byte as before. In another
 * language only the header row and the cells written for people change; data and coded values (NON_EVALUE,
 * EXPLOITATION_OBSERVEE_CISA, NOT_TESTED, reason codes…) never do, so automated integrations keep working.
 */
public final class ReportExports {
    private ReportExports() {}

    public static String vulnerabilitiesCsv(Scan scan) {
        StringBuilder csv = new StringBuilder("\uFEFF" + t("csv.vulnerabilities.header", "OSV ID,Composant,Version,Sévérité (déclarée ou CVSS v3 calculée),Source sévérité,Score de base CVSS v3 calculé,Vecteur CVSS,Priorité indicative,CVE / Alias,CISA KEV,CVE figurant dans KEV,EPSS 30 jours (FIRST),Percentile EPSS,Versions fixes citées,Description,Statut enrichissement,URL OSV") + "\r\n");
        for (Vulnerability v : KevPriority.exploitFirst(scan.vulnerabilities(), scan.kevEvidence(), scan.epssEvidence())) {
            String cvssBase = CvssV3.assess(v.cvssVector()).map(s -> String.valueOf(s.base())).orElse("");
            String listedCve = "";
            boolean cveKnown = false;
            var ids = new java.util.ArrayList<String>();
            ids.add(v.id());
            ids.addAll(v.aliases());
            for (String id : ids) {
                String candidate = id.trim().toUpperCase(java.util.Locale.ROOT);
                if (!candidate.matches("CVE-[0-9]{4}-[0-9]{4,19}")) continue;
                cveKnown = true;
                if (scan.kevEvidence().available() && !v.withdrawn()
                        && scan.kevEvidence().matchedCves().containsKey(candidate)) {
                    listedCve = candidate; break;
                }
            }
            String kevLabel = !scan.kevEvidence().available() ? "NON_EVALUE"
                    : !cveKnown ? "ALIAS_CVE_INDISPONIBLE"
                    : listedCve.isEmpty() ? "NON_LISTE_DANS_L_INSTANTANE" : "EXPLOITATION_OBSERVEE_CISA";
            var epssScore = KevPriority.epss(v, scan.epssEvidence());
            String epssCell = !scan.epssEvidence().available() ? "NON_EVALUE"
                    : epssScore.map(e -> String.format(java.util.Locale.ROOT, "%.5f", e.epss())).orElse("SANS_SCORE");
            String epssPercentile = epssScore.map(e -> String.format(java.util.Locale.ROOT, "%.5f", e.percentile())).orElse("");
            String[] fields = {v.id(), v.component(), v.version(), v.severity(), ReportText.fromReport(v.severitySource()).text(),
                    cvssBase, v.cvssVector(), v.triage(), String.join("; ", v.aliases()),
                    kevLabel, listedCve, epssCell, epssPercentile, String.join("; ", v.fixedVersions()), v.summary(),
                    v.enriched() ? t("csv.enriched.yes", "Détaillé") : t("csv.enriched.no", "Identifiant seul"), v.sourceUrl()};
            for (int i = 0; i < fields.length; i++) {
                if (i > 0) csv.append(',');
                csv.append(cell(fields[i]));
            }
            csv.append("\r\n");
        }
        return csv.toString();
    }

    /** Grouped candidate worksheet. Values are hints, never approved fixes. */
    public static String remediationsCsv(Scan scan) {
        var worksheet = RemediationPlanner.forScan(scan);
        StringBuilder csv = new StringBuilder("\uFEFF" + t("csv.remediations.header", "Composant,Version installee,Priorite indicative,Avis OSV,Metadonnees OSV,Candidat indicatif,Borne commune fixed OSV non validee,Type de changement,Statut de la cible,Type de changement cible,Publication Maven Central,Cible commune famille,Rester sur la version majeure,Avis restants si version majeure conservee,Verification,Caveat") + "\r\n");
        for (Object raw : (java.util.List<?>)worksheet.get("plans")) {
            var p = Json.object(raw);
            var first = Json.arrayOrEmpty(p.get("candidates"));
            var hint = first.isEmpty() ? java.util.Map.<String,Object>of() : Json.object(first.get(0));
            String[] fields = {Json.string(p.get("component")), Json.string(p.get("currentVersion")),
                    Json.string(p.get("priority")), String.valueOf(p.get("advisoryCount")),
                    Json.string(p.get("evidenceStatus")), Json.string(p.get("candidateHint")),
                    Json.string(p.get("minimumCommonCandidate")),
                    Json.string(hint.get("changeType")), Json.string(p.get("minimumCommonCandidateStatus")),
                    Json.string(p.get("recommendedChange")), Json.string(p.get("releaseCheck")),
                    Json.string(Json.objectOrEmpty(p.get("family")).get("familyTarget")),
                    Json.string(Json.objectOrEmpty(p.get("bestOnCurrentMajor")).get("version")),
                    String.join("; ", Json.arrayOrEmpty(Json.objectOrEmpty(p.get("bestOnCurrentMajor")).get("remainingAdvisories"))
                            .stream().map(Json::string).toList()),
                    "NOT_TESTED", Json.string(p.get("warning"))};
            for (int i=0; i<fields.length; i++) {
                if (i>0) csv.append(',');
                csv.append(cell(fields[i]));
            }
            csv.append("\r\n");
        }
        return csv.toString();
    }

    /** Declared dependency topology only. BOM provenance and convergence remain unverified. */
    public static String dependenciesCsv(Scan scan) {
        StringBuilder csv = new StringBuilder("\uFEFF" + t("csv.dependencies.header", "Composant,Version,Classement declare,Profondeur,Nombre de parents,Chemin exemple,BOM management") + "\r\n");
        Map<String,Object> graph = DependencyGraph.forScan(scan);
        for (Object raw : Json.arrayOrEmpty(graph.get("components"))) {
            var item = Json.object(raw);
            String path = String.join(" -> ", Json.arrayOrEmpty(item.get("examplePath")).stream().map(Json::string).toList());
            Object d = item.get("depth");
            String[] fields = {Json.string(item.get("component")), Json.string(item.get("version")),
                    Json.string(item.get("classification")), d == null ? "" : String.valueOf(d),
                    String.valueOf(item.get("parentCount")), path, "UNKNOWN"};
            for (int i=0;i<fields.length;i++) {
                if (i>0) csv.append(',');
                csv.append(cell(fields[i]));
            }
            csv.append("\r\n");
        }
        return csv.toString();
    }

    /** Complete diagnostic of unqueried SBOM entries; formula-safe and never claims a historic unknown is zero. */
    public static String osvGapsCsv(Scan scan) {
        StringBuilder csv = new StringBuilder("\uFEFF" + t("csv.gaps.header", "Index SBOM,Composant,Version,Code motif,Motif,Action recommandee") + "\r\n");
        var diagnostics = scan.osvDiagnostics();
        if (!diagnostics.available()) {
            String[] unknown = {"", "", "", "INCONNU", t("csv.gaps.historic", "Diagnostic non disponible pour ce rapport historique"),
                    t("csv.gaps.historicAction", "Relancer une analyse OSV pour obtenir un diagnostic par composant")};
            for (int i = 0; i < unknown.length; i++) {
                if (i > 0) csv.append(',');
                csv.append(cell(unknown[i]));
            }
            csv.append("\r\n");
            return csv.toString();
        }
        for (var gap : diagnostics.gaps()) {
            String[] fields = {String.valueOf(gap.index() + 1), gap.component(), gap.version(),
                    gap.reason(), gap.title(), gap.action()};
            for (int i = 0; i < fields.length; i++) {
                if (i > 0) csv.append(',');
                csv.append(cell(fields[i]));
            }
            csv.append("\r\n");
        }
        return csv.toString();
    }

    /** The four exports in a language (each call scoped to that language only). */
    public static String vulnerabilitiesCsv(Scan scan, ReportLanguage l) { return ReportLanguage.render(l, () -> vulnerabilitiesCsv(scan)); }
    public static String remediationsCsv(Scan scan, ReportLanguage l) { return ReportLanguage.render(l, () -> remediationsCsv(scan)); }
    public static String dependenciesCsv(Scan scan, ReportLanguage l) { return ReportLanguage.render(l, () -> dependenciesCsv(scan)); }
    public static String osvGapsCsv(Scan scan, ReportLanguage l) { return ReportLanguage.render(l, () -> osvGapsCsv(scan)); }

    /** Quotes everything and prevents spreadsheet formula execution even after leading whitespace. */
    static String cell(String text) {
        String value = text == null ? "" : text.replace("\r", " ").replace("\n", " ");
        String trimmed = value.stripLeading();
        if (!trimmed.isEmpty() && "=+-@".indexOf(trimmed.charAt(0)) >= 0) value = "'" + value;
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }
}