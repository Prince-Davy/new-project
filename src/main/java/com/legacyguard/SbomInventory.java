package com.legacyguard;

import com.legacyguard.ScanModel.BootEvidence;
import com.legacyguard.ScanModel.EpssEvidence;
import com.legacyguard.ScanModel.KevEvidence;
import com.legacyguard.ScanModel.OsvCoverage;
import com.legacyguard.ScanModel.OsvDiagnostics;
import com.legacyguard.ScanModel.OsvGap;
import com.legacyguard.ScanModel.ReleaseEvidence;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Core (3.0, lot 1B): the local inventory of a CycloneDX SBOM, without network and without any optional module. It is
 * the whole offline analysis: the online engine ({@code ScanEngine}, module java-analysis) uses this same code for its
 * offline path and for the parts of a report common to both (warnings, recommendations, the report itself), so that an
 * inventory made by a consultation JAR is the inventory the standard JAR makes.
 */
public final class SbomInventory implements Modules.Analyzer {
    private final SbomParser parser;

    public SbomInventory() { this(new SbomParser()); }
    SbomInventory(SbomParser parser) { this.parser = parser; }

    /** Offline only: an online analysis needs the java-analysis module, refused before the SBOM is read. */
    @Override public Scan scan(String sbom, boolean online) {
        if (online) throw new Capabilities.Refused("Fonction module non installé dans cette distribution : "
                + Capabilities.Capability.ANALYSIS_ONLINE.label() + ".");
        return offline(parser.read(sbom));
    }

    /** The report of an inventory that was not checked online: every component listed, none of them queried. */
    static Scan offline(SbomParser.Inventory inventory) {
        List<String> warnings = new ArrayList<>();
        List<OsvGap> gaps = new ArrayList<>();
        warnings.add(ReportText.stored("stored.offline"));
        for (int i = 0; i < inventory.components().size(); i++) {
            var component = inventory.components().get(i);
            gaps.add(new OsvGap(i, component.coordinate(), component.version(), "NOT_REQUESTED"));
        }
        closeWarnings(inventory, warnings, gaps, 0, false);
        return finish(inventory, "NOT_CHECKED", null, List.of(), warnings, 0, gaps, KevEvidence.unavailable(),
                EpssEvidence.unavailable(), ReleaseEvidence.unavailable(), BootEvidence.unavailable(), false);
    }

    /**
     * Fails closed on inconsistencies (never invented per-component statuses), then adds the warnings every report
     * carries; online, the note on severities too.
     */
    static void closeWarnings(SbomParser.Inventory inventory, List<String> warnings, List<OsvGap> gaps, int confirmedQueries, boolean online) {
        if (gaps.size() != inventory.components().size() - confirmedQueries)
            throw new IllegalStateException("OSV coverage and detailed gaps are inconsistent");
        warnings.add(ReportText.stored("stored.inventoryLimit"));
        if (online) warnings.add(ReportText.stored("stored.severity"));
    }

    /** Recommendations and the report, from what the analysis found (nothing online for an inventory). */
    static Scan finish(SbomParser.Inventory inventory, String status, Integer score, List<Vulnerability> vulnerabilities, List<String> warnings,
                       int confirmedQueries, List<OsvGap> gaps, KevEvidence kevEvidence, EpssEvidence epssEvidence,
                       ReleaseEvidence releaseEvidence, BootEvidence bootEvidence, boolean online) {
        List<String> recommendations = new ArrayList<>();
        String boot = inventory.springBootVersion();
        if (!boot.isBlank() && boot.startsWith("2."))
            recommendations.add(ReportText.stored("stored.rec.boot2"));
        else if (!boot.isBlank() && boot.startsWith("3."))
            recommendations.add(ReportText.stored("stored.rec.boot3"));
        else if (boot.isBlank())
            recommendations.add(ReportText.stored("stored.rec.noBoot"));
        if (!vulnerabilities.isEmpty()) {
            long high = vulnerabilities.stream().filter(v -> !v.withdrawn() &&
                    (v.severity().equals("CRITICAL") || v.severity().equals("HIGH"))).count();
            long unqualified = vulnerabilities.stream().filter(v -> v.withdrawn() ||
                    !v.enriched() || v.severity().equals("UNKNOWN") || v.severity().equals("NONE")).count();
            long fixes = vulnerabilities.stream().filter(v -> !v.withdrawn()
                    && !v.fixedVersions().isEmpty()).count();
            if (high > 0) recommendations.add(ReportText.stored("stored.rec.high", high));
            if (unqualified > 0) recommendations.add(ReportText.stored("stored.rec.unqualified", unqualified));
            if (fixes > 0) recommendations.add(ReportText.stored("stored.rec.fixes", fixes));
            else recommendations.add(ReportText.stored("stored.rec.noFix"));
        }
        else if ("CHECKED".equals(status)) recommendations.add(ReportText.stored("stored.rec.noAdvisory"));
        if (online && !gaps.isEmpty())
            recommendations.add(ReportText.stored("stored.rec.gaps"));
        if (inventory.components().stream().anyMatch(c -> c.version().contains("SNAPSHOT")))
            recommendations.add(ReportText.stored("stored.rec.snapshot"));
        recommendations.add(ReportText.stored("stored.rec.build"));
        return new Scan(UUID.randomUUID().toString(), inventory.project(), Instant.now().toString(),
                status, score, boot, inventory.javaVersion(), inventory.components(),
                List.copyOf(vulnerabilities), List.copyOf(recommendations), List.copyOf(warnings), inventory.graph(),
                new OsvCoverage(true, inventory.components().size(), confirmedQueries),
                new OsvDiagnostics(true, List.copyOf(gaps)), kevEvidence, epssEvidence, releaseEvidence, bootEvidence);
    }
}
