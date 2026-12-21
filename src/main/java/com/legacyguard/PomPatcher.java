package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Applies a copy-ready block to a single pom.xml: the one-file case of {@link ProjectPatcher}, which changes each
 * version where it is written (Spring Boot parent or BOM, property, declared version, dependencyManagement).
 */
public final class PomPatcher {
    private PomPatcher() {}

    /** Mode "compatible" or "extended" (see {@link OverrideSnippets}). */
    public static Map<String,Object> patch(String pomText, Scan scan, String mode) {
        var project = ProjectPatcher.patch(List.of(new ProjectPatcher.PomFile("pom.xml", pomText)), scan, mode);
        var file = Json.object(Json.array(project.get("files")).get(0));
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("mode", project.get("mode"));
        out.put("patchedPom", Boolean.TRUE.equals(file.get("changed")) ? file.get("patchedPom") : pomText);
        out.put("diff", Boolean.TRUE.equals(file.get("changed")) ? file.get("diff") : "");
        out.put("changes", project.get("changes"));
        out.put("notes", project.get("notes"));
        out.put("javaVersion", project.get("javaVersion"));
        out.put("predictedAdvisoriesAfter", project.get("predictedAdvisoriesAfter"));
        out.put("beyondThisBlock", project.get("beyondThisBlock"));
        // The patch state and compatibility points of the project result, unchanged: generated only when this pom changed.
        for (String key : List.of("incoming", "shifted", "incomingChecked", "incomingComplete", "predictedAdvisoryIds", "distinctAdvisories",
                "analysisComplete", "projectMatch", "estimateAdjusted", "compatibility", "verification", "resourceCoverage",
                "mysqlRelocated", "mysqlExplicit", "mysqlReview"))
            if (project.containsKey(key)) out.put(key, project.get(key));
        if (out.containsKey("verification"))
            out.put("verification", ProjectPatcher.verification(Boolean.TRUE.equals(file.get("changed"))));
        return out;
    }
}
