package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Conservative, deterministic remediation worksheet built from a saved scan.
 * OSV 'fixed' events are reference points, NOT a proof that any one candidate
 * resolves all current vulnerabilities or is compatible with the application.
 */
public final class RemediationPlanner {
    private RemediationPlanner() {}
    private static final Pattern NUMERIC = Pattern.compile("[0-9]{1,6}(\\.[0-9]{1,6}){1,4}");
    private static final int MAX_CANDIDATES = 15;

    public static Map<String,Object> forScan(Scan scan) {
        List<Map<String,Object>> plans = new ArrayList<>();
        Map<String,List<Vulnerability>> groups = new LinkedHashMap<>();
        if (!"NOT_CHECKED".equals(scan.status())) {
            for (Vulnerability v : scan.vulnerabilities()) {
                // Group by exact installed version: a single name can occur in multiple versions.
                groups.computeIfAbsent(v.component() + "\u0000" + v.version(), key -> new ArrayList<>()).add(v);
            }
        }
        Map<String,Object> graph = DependencyGraph.forScan(scan);
        for (List<Vulnerability> vulns : groups.values()) {
            Map<String,Object> p = plan(vulns);
            p.put("dependencyImpact", DependencyGraph.impactFromAnalysis(graph,
                    Json.string(p.get("component")), Json.string(p.get("currentVersion"))));
            plans.add(p);
        }
        plans.sort(Comparator.comparingInt((Map<String,Object> p) -> priorityRank((String)p.get("priority")))
                .thenComparing(p -> (String)p.get("component")));
        long withCandidates = plans.stream().filter(p -> !((List<?>)p.get("candidates")).isEmpty()).count();
        long missing = plans.stream().filter(p -> !"COMPLETE_METADATA".equals(p.get("evidenceStatus"))).count();
        Map<String,Object> summary = new LinkedHashMap<>();
        summary.put("affectedDependencies", plans.size());
        summary.put("dependenciesWithCandidateHints", withCandidates);
        summary.put("dependenciesWithMissingEvidence", missing);
        summary.put("validatedRemediations", 0); // Never claimed without an independent rescan + tests.
        Map<String,Object> response = new LinkedHashMap<>();
        response.put("scanId", scan.id());
        response.put("project", scan.project());
        response.put("status", scan.status());
        response.put("method", "OSV_FIXED_EVENTS_UNVERIFIED");
        response.put("summary", summary);
        response.put("plans", plans);
        response.put("notice", "Versions candidates issues des evenements fixed OSV. Aucun correctif n'est valide, "
                + "aucune compatibilite n'est garantie, aucune modification du code n'est effectuee. "
                + "Verifier le graphe Maven, les avis concernant la version cible, compiler et tester, puis rescanner.");
        return response;
    }

    private static Map<String,Object> plan(List<Vulnerability> vulns) {
        Vulnerability first = vulns.get(0);
        int highest = vulns.stream().filter(v -> !v.withdrawn())
                .mapToInt(v -> priorityRank(v.triage())).min().orElse(4);
        String priority = switch (highest) {case 0 -> "P0"; case 1 -> "P1"; case 2 -> "P2";
            case 3 -> "P3"; default -> "REVIEW";};
        int insufficient = 0;
        Map<String,Set<String>> candidateEvidence = new LinkedHashMap<>();
        for (Vulnerability v : vulns) {
            if (v.withdrawn()) continue; // Withdrawn sources require human review, never a fix claim.
            if (!v.enriched() || v.fixedVersions().isEmpty()) insufficient++;
            for (String fixed : v.fixedVersions()) {
                if (!NUMERIC.matcher(fixed).matches()) continue;
                if (compareVersions(fixed, first.version()) <= 0) continue;
                candidateEvidence.computeIfAbsent(fixed, k -> new LinkedHashSet<>()).add(v.id());
            }
        }
        // Earliest numeric 'fixed' threshold jointly documented by all active
        // advisory records. This is only a candidate for live OSV validation:
        // range reintroduction and Maven/BOM compatibility remain unknown.
        var active = vulns.stream().filter(v -> !v.withdrawn()).toList();
        String minimumCommon = "";
        boolean enoughEvidence = !active.isEmpty() && active.stream().allMatch(v ->
                v.enriched() && !v.fixedVersions().isEmpty()
                        && v.fixedVersions().stream().allMatch(value -> NUMERIC.matcher(value).matches()));
        if (enoughEvidence) {
            var ascending = new ArrayList<>(candidateEvidence.keySet());
            ascending.sort(RemediationPlanner::compareVersions);
            for (String candidate : ascending) {
                if (active.stream().allMatch(v -> v.fixedVersions().stream().anyMatch(fixed ->
                        compareVersions(fixed, candidate) <= 0))) {
                    minimumCommon = candidate;
                    break;
                }
            }
        }
        List<Map<String,Object>> candidates = new ArrayList<>();
        List<String> sorted = new ArrayList<>(candidateEvidence.keySet());
        sorted.sort((a,b) -> {
            int compatibility = Integer.compare(changeRank(changeKind(first.version(), a)), changeRank(changeKind(first.version(), b)));
            return compatibility != 0 ? compatibility : compareVersions(b,a); // recent source fix events first
        });
        for (String version : sorted.stream().limit(MAX_CANDIDATES).toList()) {
            Map<String,Object> c = new LinkedHashMap<>();
            c.put("version", version);
            c.put("changeType", changeKind(first.version(), version));
            c.put("citedByCount", candidateEvidence.get(version).size());
            c.put("citedByAdvisories", List.copyOf(candidateEvidence.get(version)));
            c.put("verification", "NOT_TESTED");
            candidates.add(c);
        }
        Map<String,Object> data = new LinkedHashMap<>();
        data.put("component", first.component());
        data.put("currentVersion", first.version());
        data.put("priority", priority);
        data.put("advisoryCount", vulns.size());
        data.put("advisoryIds", vulns.stream().map(Vulnerability::id).distinct().toList());
        data.put("evidenceStatus", insufficient == 0 ? "COMPLETE_METADATA" : "INCOMPLETE_METADATA");
        data.put("candidateHint", candidates.isEmpty() ? "" : candidates.get(0).get("version"));
        data.put("minimumCommonCandidate", minimumCommon);
        data.put("minimumCommonCandidateStatus", minimumCommon.isEmpty()
                ? "INSUFFICIENT_OR_AMBIGUOUS_EVIDENCE" : "FIX_EVENTS_ONLY_NOT_VERIFIED");
        data.put("candidates", List.copyOf(candidates));
        data.put("verification", "NOT_TESTED");
        data.put("checklist", List.of(
                "Qualifier exploitabilite et exposition reelles (configuration, reachability, usages).",
                "Identifier la dependance directe, transitive ou geree par un BOM avec mvn dependency:tree.",
                "Consulter les advisories OSV pour toute version cible et la compatibilite framework/BOM.",
                "Creer un changement sur une branche distincte, sans modifier automatiquement le projet.",
                "Executer build, tests unitaires, integration, securite et verification runtime.",
                "Regenerer un SBOM, rescanner OSV, comparer les resultats et valider manuellement."
        ));
        data.put("warning", "La premiere borne commune calculee depuis les evenements fixed OSV "
                + "n'est PAS une version minimale corrigee prouvee : branches, reintroductions et nouveaux avis "
                + "restent possibles. Utiliser le controle OSV en direct, verifier le graphe Maven/BOM et les tests.");
        return data;
    }

    /** Strict numeric dot-segment ordering, not a generic Maven version comparison. */
    private static int compareVersions(String a, String b) {
        if (!NUMERIC.matcher(a).matches() || !NUMERIC.matcher(b).matches()) return -1;
        String[] x = a.split("\\."), y = b.split("\\.");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            int ax = i < x.length ? Integer.parseInt(x[i]) : 0;
            int by = i < y.length ? Integer.parseInt(y[i]) : 0;
            if (ax != by) return Integer.compare(ax, by);
        }
        return 0;
    }
    private static String changeKind(String current, String candidate) {
        if (!NUMERIC.matcher(current).matches() || !NUMERIC.matcher(candidate).matches()) return "UNKNOWN";
        String[] a=current.split("\\."), b=candidate.split("\\.");
        if (!a[0].equals(b[0])) return "MAJOR";
        if (a.length < 2 || b.length < 2) return "UNKNOWN";
        if (!a[1].equals(b[1])) return "MINOR";
        return "PATCH";
    }
    private static int changeRank(String change) {
        return switch (change) {case "PATCH" -> 0; case "MINOR" -> 1; case "MAJOR" -> 2; default -> 3;};
    }
    private static int priorityRank(String priority) {
        return switch (priority) {case "P0" -> 0; case "P1" -> 1; case "P2" -> 2; case "P3" -> 3; default -> 4;};
    }
}