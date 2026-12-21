package com.legacyguard;

import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Read-only, opt-in OSV re-query of exactly one candidate from a saved remediation worksheet.
 * This does NOT verify Maven resolution, application compatibility, reachability or effective fixes.
 */
public final class CandidateVerifier implements Modules.CandidateCheck {
    private final OsvClient osv;
    public CandidateVerifier() { this(new OsvClient()); }
    public CandidateVerifier(OsvClient osv) { this.osv = osv; }

    @Override public Map<String,Object> verify(Scan scan, String coordinate, String installed, String candidate) {
        if (coordinate == null || installed == null || candidate == null
                || coordinate.length() > 200 || installed.length() > 100 || candidate.length() > 100)
            throw new IllegalArgumentException("Invalid candidate request");
        Map<String,Object> plan = null;
        for (Object value : Json.arrayOrEmpty(RemediationPlanner.forScan(scan).get("plans"))) {
            Map<String,Object> p = Json.object(value);
            if (coordinate.equals(p.get("component")) && installed.equals(p.get("currentVersion"))) {
                plan = p; break;
            }
        }
        if (plan == null) throw new IllegalArgumentException("Dependency is not in this scan's remediation worksheet");
        // Any version the worksheet itself shows with a check button: listed candidates, the computed target,
        // the best version on the current major and the family's version on the current major.
        Set<String> proposed = new HashSet<>();
        Json.arrayOrEmpty(plan.get("candidates")).stream().map(Json::object).forEach(p -> proposed.add(Json.string(p.get("version"))));
        proposed.add(Json.string(plan.get("minimumCommonCandidate")));
        proposed.add(Json.string(Json.objectOrEmpty(plan.get("bestOnCurrentMajor")).get("version")));
        proposed.add(Json.string(Json.objectOrEmpty(Json.objectOrEmpty(plan.get("family")).get("familyStayOnMajor")).get("version")));
        proposed.remove("");
        boolean approved = proposed.contains(candidate);
        if (!approved) throw new IllegalArgumentException("Candidate was not proposed for this dependency and scan");

        List<String> originalIds = scan.vulnerabilities().stream()
                .filter(v -> coordinate.equals(v.component()) && installed.equals(v.version()))
                .map(Vulnerability::id).distinct().sorted().toList();
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("scanId", scan.id());
        result.put("component", coordinate);
        result.put("installedVersion", installed);
        result.put("candidateVersion", candidate);
        result.put("checkedAt", Instant.now().toString());
        result.put("method", "OSV_MAVEN_COORDINATE_VERSION_QUERY_ONLY");
        result.put("originalAdvisoryIds", originalIds);
        result.put("matchingAdvisoryIds", List.of());
        result.put("originalMatchesStillPresent", List.of());
        result.put("otherMatchingAdvisories", List.of());
        result.put("compatibility", "NOT_TESTED");
        result.put("automatedChanges", false);
        result.put("notice", "Cette interrogation porte uniquement sur une coordonnee Maven et une version. "
                + "Aucune garantie de correction globale, de compatibilite, de provenance du binaire ou de securite runtime. "
                + "Verifier le BOM, les dependances transitives, les tests et un nouveau SBOM avant toute livraison.");

        if (!"CHECKED".equals(scan.status())) {
            result.put("verdict", "INCONCLUSIVE");
            result.put("reason", "Original scan has incomplete or absent OSV coverage");
            return result;
        }
        Component source = scan.components().stream()
                .filter(c -> coordinate.equals(c.coordinate()) && installed.equals(c.version()))
                .findFirst().orElse(null);
        if (source == null || source.group().isBlank() || source.name().isBlank()
                || !(source.purl().startsWith("pkg:maven/") || source.purl().isBlank())) {
            result.put("verdict", "INCONCLUSIVE");
            result.put("reason", "Exact Maven coordinates are unavailable in the saved component inventory");
            return result;
        }
        // Never send source code, a SBOM or arbitrary user-supplied packages to OSV.
        Component target = new Component(source.name(), source.group(), candidate,
                "pkg:maven/" + source.group() + "/" + source.name() + "@" + candidate, source.type());
        OsvClient.Result matched = osv.checkIds(List.of(target));
        if (matched.queried() != 1 || !matched.warning().isBlank()) {
            result.put("verdict", "INCONCLUSIVE");
            result.put("reason", matched.warning().isBlank() ? "OSV check did not cover the candidate" : matched.warning());
            return result;
        }
        Set<String> allIds = new LinkedHashSet<>();
        for (Vulnerability v : matched.vulnerabilities()) allIds.add(v.id());
        List<String> matches = allIds.stream().sorted().toList();
        Set<String> original = new LinkedHashSet<>(originalIds);
        List<String> stillPresent = matches.stream().filter(original::contains).toList();
        List<String> other = matches.stream().filter(id -> !original.contains(id)).toList();
        result.put("matchingAdvisoryIds", matches);
        result.put("originalMatchesStillPresent", stillPresent);
        result.put("otherMatchingAdvisories", other);
        result.put("verdict", matches.isEmpty() ? "NO_OSV_MATCHES" : "OSV_MATCHES_FOUND");
        result.put("reason", matches.isEmpty()
                ? "OSV returned no matching advisories for this coordinate and version at query time"
                : "OSV still matches one or more advisories for the candidate version");
        return result;
    }
}