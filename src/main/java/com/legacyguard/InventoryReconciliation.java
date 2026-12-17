package com.legacyguard;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * V1.5: two-way inventory observations from an uploaded CycloneDX scan and a user-supplied,
 * already-resolved Maven tree. Neither artifact origin nor matching build context is attested.
 * This class does not execute Maven, examine application code or assert application safety.
 */
public final class InventoryReconciliation {
    private InventoryReconciliation() {}
    private static final int MAX_ISSUES = 120;

    static Map<String,Object> analyze(Map<String,Object> scan,
                                      Map<String,Map<String,Object>> selected,
                                      String treeArtifact) {
        Map<String,Set<String>> sbom = new LinkedHashMap<>();
        int nonMavenExcluded = 0, missingCoordinates = 0, missingVersion = 0;
        int assumedMaven = 0, duplicates = 0;
        for (Object raw : Json.arrayOrEmpty(scan.get("components"))) {
            Map<String,Object> c = Json.objectOrEmpty(raw);
            String purl = Json.string(c.get("purl")).trim();
            if (!purl.isEmpty() && !purl.startsWith("pkg:maven/")) {
                nonMavenExcluded++;
                continue;
            }
            String group = Json.string(c.get("group")).trim();
            String artifact = Json.string(c.get("name")).trim();
            String version = Json.string(c.get("version")).trim();
            if (group.isEmpty() || artifact.isEmpty()) {
                missingCoordinates++;
                continue;
            }
            if (version.isEmpty()) {
                missingVersion++;
                continue;
            }
            if (purl.isEmpty()) assumedMaven++;
            String ga = group + ":" + artifact;
            if (!sbom.computeIfAbsent(ga, ignored -> new LinkedHashSet<>()).add(version))
                duplicates++;
        }

        Set<String> treeCoordinates = new LinkedHashSet<>();
        List<Map<String,Object>> issues = new ArrayList<>();
        int exact = 0, treeMissing = 0, drift = 0, sbomOnly = 0, issueCount = 0;
        int testScope = 0, providedScope = 0;
        for (Map<String,Object> row : selected.values()) {
            String component = Json.string(row.get("component"));
            String version = Json.string(row.get("resolvedVersion"));
            String scope = Json.string(row.get("scope"));
            String key = component + "\u0000" + version;
            treeCoordinates.add(key);
            if ("test".equalsIgnoreCase(scope)) testScope++;
            if ("provided".equalsIgnoreCase(scope) || "system".equalsIgnoreCase(scope)) providedScope++;
            String type = "";
            if (!sbom.containsKey(component)) {
                treeMissing++;
                type = "TREE_MISSING_SBOM";
            } else if (!sbom.get(component).contains(version)) {
                drift++;
                type = "VERSION_DRIFT";
            } else {
                exact++;
            }
            if (!type.isEmpty()) {
                issueCount++;
                if (issues.size() < MAX_ISSUES) {
                    var issue = new LinkedHashMap<String,Object>();
                    issue.put("type", type);
                    issue.put("component", component);
                    issue.put("treeVersion", version);
                    var versions = sbom.getOrDefault(component, Set.of());
                    issue.put("sbomVersions", versions.stream().limit(8).toList());
                    issue.put("extraSbomVersions", Math.max(0, versions.size() - 8));
                    issue.put("scope", scope);
                    issues.add(issue);
                }
            }
        }

        int sbomCount = 0;
        for (var entry : sbom.entrySet()) {
            for (String version : entry.getValue()) {
                sbomCount++;
                if (treeCoordinates.contains(entry.getKey() + "\u0000" + version)) continue;
                sbomOnly++;
                issueCount++;
                if (issues.size() < MAX_ISSUES) {
                    var issue = new LinkedHashMap<String,Object>();
                    issue.put("type", "SBOM_ONLY");
                    issue.put("component", entry.getKey());
                    issue.put("treeVersion", "");
                    issue.put("sbomVersions", List.of(version));
                    issue.put("scope", "");
                    issues.add(issue);
                }
            }
        }

        String project = Json.string(scan.get("project")).trim();
        String rootName = treeArtifact == null ? "" : treeArtifact.trim();
        String identity = project.isBlank() || "Imported SBOM".equals(project) || rootName.isBlank()
                ? "UNKNOWN" : project.equalsIgnoreCase(rootName) ? "MATCH" : "REVIEW";
        boolean gaps = treeMissing + drift + sbomOnly > 0;
        String status = gaps ? "GAPS_FOUND"
                : selected.isEmpty() || sbomCount == 0 || !identity.equals("MATCH")
                  || assumedMaven > 0 || missingCoordinates > 0 || missingVersion > 0
                  ? "CONTEXT_REVIEW" : "NO_GAPS_OBSERVED";

        Map<String,Object> summary = new LinkedHashMap<>();
        summary.put("resolvedTreeEntries", selected.size());
        summary.put("sbomMavenEntries", sbomCount);
        summary.put("exactMatches", exact);
        summary.put("treeMissingFromSbom", treeMissing);
        summary.put("versionDrifts", drift);
        summary.put("sbomOnlyEntries", sbomOnly);
        summary.put("nonMavenExcluded", nonMavenExcluded);
        summary.put("missingCoordinates", missingCoordinates);
        summary.put("missingVersions", missingVersion);
        summary.put("assumedMavenWithoutPurl", assumedMaven);
        summary.put("duplicateSbomEntries", duplicates);
        summary.put("testScopeTreeEntries", testScope);
        summary.put("providedOrSystemTreeEntries", providedScope);
        summary.put("issueCount", issueCount);

        var context = new LinkedHashMap<String,Object>();
        context.put("sbomProject", project);
        context.put("treeArtifact", rootName);
        context.put("projectNameConsistency", identity);
        context.put("sameRevisionVerified", false);
        context.put("sameModuleProfilesScopesVerified", false);
        context.put("buildProvenanceAttested", false);

        var warnings = new ArrayList<String>();
        warnings.add("Comparaison indicative de fichiers fournis par l'utilisateur : même révision, module, profils et scopes non attestés.");
        warnings.add("Une concordance n'est ni une preuve d'exhaustivité du SBOM ni une certification de sécurité.");
        if ("REVIEW".equals(identity))
            warnings.add("Le nom du projet SBOM diffère de l'artifactId racine Maven ; vérifier le module et l'origine des fichiers.");
        if (assumedMaven > 0)
            warnings.add("Certaines coordonnées sans PURL Maven ont été rapprochées par groupId et artifactId uniquement.");
        if (nonMavenExcluded > 0)
            warnings.add("Les composants explicitement non-Maven ont été exclus de cette comparaison Maven.");
        if (missingCoordinates + missingVersion > 0)
            warnings.add("Des entrées SBOM aux coordonnées ou versions incomplètes ne peuvent pas être rapprochées.");
        if (testScope + providedScope > 0)
            warnings.add("Des scopes test, provided ou system figurent dans l'arbre ; les scopes couverts par le SBOM doivent être comparés.");
        if (issues.size() < issueCount)
            warnings.add("L'aperçu des écarts est limité ; le total tient compte de toutes les entrées comparées.");

        Map<String,Object> result = new LinkedHashMap<>();
        result.put("status", status);
        result.put("source", "USER_SUPPLIED_MAVEN_TREE_AND_SBOM");
        result.put("verified", false);
        result.put("summary", summary);
        result.put("context", context);
        result.put("issues", List.copyOf(issues));
        result.put("issuesTruncated", issueCount > issues.size());
        result.put("warnings", List.copyOf(warnings));
        return result;
    }
}
