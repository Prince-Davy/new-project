package com.legacyguard;

import com.legacyguard.ScanModel.EpssEvidence;
import com.legacyguard.ScanModel.ReleaseEvidence;
import com.legacyguard.ScanModel.BootEvidence;
import com.legacyguard.ScanModel.KevEvidence;
import com.legacyguard.ScanModel.OsvGap;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.List;

/** Module java-analysis (3.0, lot 1B): the online analysis of an SBOM (OSV, CISA KEV, FIRST EPSS, Maven Central, targets). */
public final class ScanEngine implements Modules.Analyzer {
    private final SbomParser parser;
    private final OsvClient osv;
    private final KevClient kev;
    private final EpssClient epss;
    private final MavenCentralClient central;
    private final SpringBootBomClient bootBoms;
    /** Network requests sent again (OSV, Maven Central) since this engine was created: slow external sources. */
    @Override public int networkRetries() { return osv.retries() + central.retries(); }

    static final String BOOT_PLAN_UNAVAILABLE = "Plan Spring Boot indisponible : Maven Central n'a pas fourni les BOM Spring Boot "
            + "pendant cette analyse (réseau ou limitation de débit). Relancez l'analyse pour obtenir les options de montée.";
    private boolean verifyTargets = true;
    /** Tests with a scripted OSV server can disable target probing to keep their request counts exact. */
    ScanEngine withoutTargetVerification() { this.verifyTargets = false; return this; }
    public ScanEngine() {
        this(new SbomParser(), new OsvClient(), new KevClient(), new EpssClient(), new MavenCentralClient());
    }
    /** Existing mock-OSV tests remain deterministic and do not contact CISA. */
    public ScanEngine(SbomParser parser, OsvClient osv) { this(parser, osv, KevClient.disabled()); }
    /** KEV-only callers (existing tests) never contact FIRST EPSS. */
    public ScanEngine(SbomParser parser, OsvClient osv, KevClient kev) {
        this(parser, osv, kev, EpssClient.disabled());
    }
    /** Callers without Maven Central (tests) keep fixed-event-derived targets. */
    public ScanEngine(SbomParser parser, OsvClient osv, KevClient kev, EpssClient epss) {
        this(parser, osv, kev, epss, MavenCentralClient.disabled());
    }
    public ScanEngine(SbomParser parser, OsvClient osv, KevClient kev, EpssClient epss, MavenCentralClient central) {
        this.parser = parser; this.osv = osv; this.kev = kev; this.epss = epss; this.central = central;
        this.bootBoms = new SpringBootBomClient(central);
    }

    /**
     * Offline: the core inventory ({@link SbomInventory}), exactly. Online: OSV, then CISA KEV, FIRST EPSS, Maven Central
     * and the Spring Boot BOMs for what OSV found, then the proposed versions checked in turn (targets, incoming
     * dependencies). The common parts of the report come from the core.
     */
    @Override public Scan scan(String sbom, boolean online) {
        var inventory = parser.read(sbom);
        if (!online) return SbomInventory.offline(inventory);
        List<String> warnings = new ArrayList<>();
        KevEvidence kevEvidence = KevEvidence.unavailable();
        EpssEvidence epssEvidence = EpssEvidence.unavailable();
        ReleaseEvidence releaseEvidence = ReleaseEvidence.unavailable();
        List<OsvGap> gaps = new ArrayList<>();
        var result = osv.check(inventory.components());
        int confirmedQueries = result.queried();
        List<Vulnerability> vulnerabilities = result.vulnerabilities();
        if (!vulnerabilities.isEmpty()) {
            kevEvidence = kev.check(vulnerabilities);
            epssEvidence = epss.check(vulnerabilities);
            // Vulnerable artifacts plus their family siblings (same groupId and version), which move with them.
            java.util.Set<String> vulnerableFamilies = new java.util.HashSet<>();
            java.util.LinkedHashSet<String> coordinates = new java.util.LinkedHashSet<>();
            for (Vulnerability v : vulnerabilities) {
                coordinates.add(v.component());
                int colon = v.component().indexOf(':');
                if (colon > 0) vulnerableFamilies.add(v.component().substring(0, colon) + "\u0000" + v.version());
            }
            for (var c : inventory.components())
                if (vulnerableFamilies.contains(c.group() + "\u0000" + c.version())) coordinates.add(c.group() + ":" + c.name());
            int staleBefore = central.staleReads();
            releaseEvidence = central.check(List.copyOf(coordinates));
            int stale = central.staleReads() - staleBefore;
            if (stale > 0)
                warnings.add("Maven Central injoignable pendant l'analyse : " + stale + " liste(s) de versions publiées reprise(s) du cache local"
                        + " (30 jours au plus) ; les publications les plus récentes peuvent manquer. Relancez l'analyse plus tard.");
            if (!releaseEvidence.unreadable().isEmpty()) {
                var list = releaseEvidence.unreadable();
                warnings.add("Maven Central : " + list.size() + " artefact(s) illisible(s) après "
                        + MavenCentralClient.ATTEMPTS + " tentatives (" + String.join(", ", list.subList(0, Math.min(3, list.size())))
                        + (list.size() > 3 ? "…" : "") + ") ; leurs versions cibles ne sont pas confirmées comme publiées. Relancez l'analyse.");
            }
        }
        for (var gap : result.gaps()) {
            var component = inventory.components().get(gap.index());
            gaps.add(new OsvGap(gap.index(), component.coordinate(), component.version(), gap.reason()));
        }
        // A successful OSV response for only a subset is not a fully checked inventory.
        // Keep the volumetric score unavailable until every inventory entry was queried.
        long skipped = Math.max(0, inventory.components().size() - result.queried());
        boolean fullyChecked = result.queried() > 0 && skipped == 0 && result.warning().isBlank();
        String status = fullyChecked ? "CHECKED" : "PARTIAL";
        Integer score = fullyChecked ? Math.min(100, vulnerabilities.size() * 15) : null;
        if (!result.warning().isBlank()) warnings.add(result.warning());
        if (skipped > 0) warnings.add(skipped + " composants non contrôlés par OSV (coordonnées incomplètes ou non prises en charge)");
        SbomInventory.closeWarnings(inventory, warnings, gaps, confirmedQueries, true);
        String boot = inventory.springBootVersion();
        BootEvidence bootEvidence = !vulnerabilities.isEmpty() && !boot.isBlank()
                ? bootBoms.check(boot, inventory.components().stream().map(c -> c.group() + ":" + c.name()).toList())
                : BootEvidence.unavailable();
        if (central.enabled() && !vulnerabilities.isEmpty() && !boot.isBlank() && MavenVersion.isUsable(boot) && !bootEvidence.available())
            warnings.add(BOOT_PLAN_UNAVAILABLE);
        Scan scan = SbomInventory.finish(inventory, status, score, vulnerabilities, warnings, confirmedQueries, gaps,
                kevEvidence, epssEvidence, releaseEvidence, bootEvidence, true);
        // Proposed versions are themselves checked on OSV, then targets are recomputed.
        // Then the dependencies those versions bring in are read from their published POMs and checked too.
        return verifyTargets ? IncomingDependencies.check(TargetVerifier.verify(scan, osv), central, osv) : scan;
    }
}