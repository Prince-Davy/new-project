package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;

/** Spreadsheet-friendly CSV with formula injection protection. */
public final class ReportExports {
    private ReportExports() {}

    public static String vulnerabilitiesCsv(Scan scan) {
        StringBuilder csv = new StringBuilder("\uFEFFOSV ID,Composant,Version,Sévérité déclarée,Source sévérité,Priorité indicative,CVE / Alias,Versions fixes citées,Description,Statut enrichissement,URL OSV\r\n");
        for (Vulnerability v : scan.vulnerabilities()) {
            String[] fields = {v.id(), v.component(), v.version(), v.severity(), v.severitySource(),
                    v.triage(), String.join("; ", v.aliases()), String.join("; ", v.fixedVersions()),
                    v.summary(), v.enriched() ? "Détaillé" : "Identifiant seul", v.sourceUrl()};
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
        StringBuilder csv = new StringBuilder("\uFEFFComposant,Version installee,Priorite indicative,Avis OSV,Metadonnees OSV,Candidat indicatif,Type de changement,Verification,Caveat\r\n");
        for (Object raw : (java.util.List<?>)worksheet.get("plans")) {
            var p = Json.object(raw);
            var first = Json.arrayOrEmpty(p.get("candidates"));
            var hint = first.isEmpty() ? java.util.Map.<String,Object>of() : Json.object(first.get(0));
            String[] fields = {Json.string(p.get("component")), Json.string(p.get("currentVersion")),
                    Json.string(p.get("priority")), String.valueOf(p.get("advisoryCount")),
                    Json.string(p.get("evidenceStatus")), Json.string(p.get("candidateHint")),
                    Json.string(hint.get("changeType")), "NOT_TESTED", Json.string(p.get("warning"))};
            for (int i=0; i<fields.length; i++) {
                if (i>0) csv.append(',');
                csv.append(cell(fields[i]));
            }
            csv.append("\r\n");
        }
        return csv.toString();
    }

    /** Quotes everything and prevents spreadsheet formula execution even after leading whitespace. */
    static String cell(String text) {
        String value = text == null ? "" : text.replace("\r", " ").replace("\n", " ");
        String trimmed = value.stripLeading();
        if (!trimmed.isEmpty() && "=+-@".indexOf(trimmed.charAt(0)) >= 0) value = "'" + value;
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }
}