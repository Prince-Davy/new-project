package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Differences between two CHECKED OSV assessments. Absence of an OSV match is not proof of remediation. */
public final class ScanComparison {
    private ScanComparison() {}
    public static Map<String,Object> compare(Scan before, Scan after) {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("previousScanId", before.id());
        out.put("currentScanId", after.id());
        out.put("previousDate", before.createdAt());
        out.put("currentDate", after.createdAt());
        if (!"CHECKED".equals(before.status()) || !"CHECKED".equals(after.status())) {
            out.put("comparable", false);
            out.put("message", "Both scans must have complete OSV checks before calculating a delta.");
            return out;
        }
        Set<String> oldSet = keys(before.vulnerabilities());
        Set<String> newSet = keys(after.vulnerabilities());
        List<String> introduced = new ArrayList<>();
        List<String> absent = new ArrayList<>();
        for (String key : newSet) if (!oldSet.contains(key)) introduced.add(key);
        for (String key : oldSet) if (!newSet.contains(key)) absent.add(key);
        out.put("comparable", true);
        out.put("newMatches", introduced);
        out.put("noLongerMatched", absent);
        out.put("unchanged", newSet.size() - introduced.size());
        out.put("message", "A missing advisory in the new SBOM does not prove that exploitation is impossible or the defect is remediated.");
        return out;
    }
    private static Set<String> keys(List<Vulnerability> list) {
        Set<String> keys = new LinkedHashSet<>();
        for (Vulnerability v : list) keys.add(v.id() + " | " + v.component());
        return keys;
    }
}