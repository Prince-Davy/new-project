package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/** Coordinates an offline SBOM import and optional live OSV checks. */
public final class ScanEngine {
    private final SbomParser parser;
    private final OsvClient osv;
    public ScanEngine() { this(new SbomParser(), new OsvClient()); }
    public ScanEngine(SbomParser parser, OsvClient osv) { this.parser = parser; this.osv = osv; }

    public Scan scan(String sbom, boolean online) {
        var inventory = parser.read(sbom);
        List<Vulnerability> vulnerabilities = List.of();
        List<String> warnings = new ArrayList<>();
        String status = "NOT_CHECKED";
        Integer score = null;
        if (online) {
            var result = osv.check(inventory.components());
            vulnerabilities = result.vulnerabilities();
            if (result.queried() > 0) {
                status = result.warning().isBlank() ? "CHECKED" : "PARTIAL";
                if (status.equals("CHECKED")) score = Math.min(100, vulnerabilities.size() * 15);
            } else status = "PARTIAL";
            if (!result.warning().isBlank()) warnings.add(result.warning());
            long skipped = inventory.components().size() - result.queried();
            if (skipped > 0) warnings.add(skipped + " components were not checked against OSV (unsupported or incomplete coordinates)");
        } else warnings.add("Offline mode: vulnerabilities were NOT checked. Zero findings is not a security clearance.");
        warnings.add("A dependency inventory cannot detect application logic, configuration, or runtime vulnerabilities.");
        if (online) warnings.add("OSV severity is source-declared; P0/P1/P2/P3 are triage suggestions, not confirmed exploitability. Candidate fixes are not certified safe.");
        List<String> recommendations = new ArrayList<>();
        String boot = inventory.springBootVersion();
        if (!boot.isBlank() && boot.startsWith("2."))
            recommendations.add("Plan the Spring Boot 2 to 3 migration (Jakarta namespace and security configuration); validate before considering Boot 4.");
        else if (!boot.isBlank() && boot.startsWith("3."))
            recommendations.add("Review Spring Boot 4 compatibility, migration notes and supporting libraries before updating.");
        else if (boot.isBlank())
            recommendations.add("No Spring Boot core dependency was identified; verify the framework and build configuration manually.");
        if (!vulnerabilities.isEmpty()) {
            long high = vulnerabilities.stream().filter(v -> v.severity().equals("CRITICAL") || v.severity().equals("HIGH")).count();
            long fixes = vulnerabilities.stream().filter(v -> !v.fixedVersions().isEmpty()).count();
            recommendations.add("Review " + high + " OSV advisories with declared HIGH/CRITICAL severity first, then validate actual reachability and business exposure.");
            recommendations.add(fixes + " advisories include OSV fixed-version candidates. Validate each candidate against all findings, dependency compatibility and tests; no version is automatically approved.");
            recommendations.add("Investigate unknown severity and non-enriched advisories before considering the report complete.");
        }
        else if ("CHECKED".equals(status)) recommendations.add("No matching known OSV advisories were returned for checked Maven coordinates; continue monitoring.");
        if (inventory.components().stream().anyMatch(c -> c.version().contains("SNAPSHOT")))
            recommendations.add("Review SNAPSHOT dependencies and reproducibility of release builds.");
        recommendations.add("Run build, unit and integration tests after each dependency or framework migration.");
        return new Scan(UUID.randomUUID().toString(), inventory.project(), Instant.now().toString(),
                status, score, boot, inventory.javaVersion(), inventory.components(),
                List.copyOf(vulnerabilities), List.copyOf(recommendations), List.copyOf(warnings), inventory.graph());
    }
}