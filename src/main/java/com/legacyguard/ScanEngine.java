package com.legacyguard;

import com.legacyguard.ScanModel.EpssEvidence;
import com.legacyguard.ScanModel.ReleaseEvidence;
import com.legacyguard.ScanModel.BootEvidence;
import com.legacyguard.ScanModel.KevEvidence;
import com.legacyguard.ScanModel.OsvCoverage;
import com.legacyguard.ScanModel.OsvDiagnostics;
import com.legacyguard.ScanModel.OsvGap;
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
    private final KevClient kev;
    private final EpssClient epss;
    private final MavenCentralClient central;
    private final SpringBootBomClient bootBoms;
    /** Network requests sent again (OSV, Maven Central) since this engine was created: slow external sources. */
    public int networkRetries() { return osv.retries() + central.retries(); }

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

    public Scan scan(String sbom, boolean online) {
        var inventory = parser.read(sbom);
        List<Vulnerability> vulnerabilities = List.of();
        List<String> warnings = new ArrayList<>();
        String status = "NOT_CHECKED";
        Integer score = null;
        KevEvidence kevEvidence = KevEvidence.unavailable();
        EpssEvidence epssEvidence = EpssEvidence.unavailable();
        ReleaseEvidence releaseEvidence = ReleaseEvidence.unavailable();
        int confirmedQueries = 0;
        List<OsvGap> gaps = new ArrayList<>();
        if (online) {
            var result = osv.check(inventory.components());
            confirmedQueries = result.queried();
            vulnerabilities = result.vulnerabilities();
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
            status = fullyChecked ? "CHECKED" : "PARTIAL";
            if (fullyChecked) score = Math.min(100, vulnerabilities.size() * 15);
            if (!result.warning().isBlank()) warnings.add(result.warning());
            if (skipped > 0) warnings.add(skipped + " composants non contrôlés par OSV (coordonnées incomplètes ou non prises en charge)");
        } else {
            warnings.add("Mode hors ligne : les vulnérabilités n’ont PAS été vérifiées. Zéro résultat ne garantit pas la sécurité.");
            for (int i = 0; i < inventory.components().size(); i++) {
                var component = inventory.components().get(i);
                gaps.add(new OsvGap(i, component.coordinate(), component.version(), "NOT_REQUESTED"));
            }
        }
        // Fail closed on inconsistencies: never publish invented per-component statuses.
        if (gaps.size() != inventory.components().size() - confirmedQueries)
            throw new IllegalStateException("OSV coverage and detailed gaps are inconsistent");
        warnings.add("Un inventaire de dépendances ne détecte pas les failles de logique applicative, de configuration ou d’exécution.");
        if (online) warnings.add("La gravité d'un avis OSV est déclarée par la source ou calculée depuis un vecteur CVSS v3 de base complet. P0/P1/P2/P3 restent indicatifs, sans preuve d'exploitabilité ou de compatibilité des correctifs.");
        List<String> recommendations = new ArrayList<>();
        String boot = inventory.springBootVersion();
        BootEvidence bootEvidence = online && !vulnerabilities.isEmpty() && !boot.isBlank()
                ? bootBoms.check(boot, inventory.components().stream().map(c -> c.group() + ":" + c.name()).toList())
                : BootEvidence.unavailable();
        if (online && central.enabled() && !vulnerabilities.isEmpty() && !boot.isBlank() && MavenVersion.isUsable(boot) && !bootEvidence.available())
            warnings.add(BOOT_PLAN_UNAVAILABLE);
        if (!boot.isBlank() && boot.startsWith("2."))
            recommendations.add("Préparer la migration Spring Boot 2 vers 3 (Jakarta et configuration de sécurité), puis valider avant d’envisager Spring Boot 4.");
        else if (!boot.isBlank() && boot.startsWith("3."))
            recommendations.add("Étudier la compatibilité avec Spring Boot 4, les notes de migration et les bibliothèques associées avant toute mise à jour.");
        else if (boot.isBlank())
            recommendations.add("Aucune dépendance principale Spring Boot identifiée ; vérifier manuellement le framework et la configuration de build.");
        if (!vulnerabilities.isEmpty()) {
            long high = vulnerabilities.stream().filter(v -> !v.withdrawn() &&
                    (v.severity().equals("CRITICAL") || v.severity().equals("HIGH"))).count();
            long unqualified = vulnerabilities.stream().filter(v -> v.withdrawn() ||
                    !v.enriched() || v.severity().equals("UNKNOWN") || v.severity().equals("NONE")).count();
            long fixes = vulnerabilities.stream().filter(v -> !v.withdrawn()
                    && !v.fixedVersions().isEmpty()).count();
            if (high > 0) recommendations.add("Qualifier en priorité les " + high
                    + " avis de gravité élevée ou critique (déclarée ou calculée depuis CVSS v3) : vérifier le contexte d'exécution, l'atteignabilité et l'exposition métier.");
            if (unqualified > 0) recommendations.add("Qualifier " + unqualified
                    + " avis sans gravité exploitable, à détails incomplets ou retirés. Un compteur HIGH/CRITICAL à zéro n'exclut pas des vulnérabilités graves.");
            if (fixes > 0) recommendations.add(fixes + " avis citent des versions corrigées dans OSV : contrôler chaque candidat sur tous les avis, la compatibilité et les tests, sans approbation automatique.");
            else recommendations.add("Aucune version candidate non retirée n'est documentée dans cet instantané OSV ; consulter les avis sources et les guides de migration.");
        }
        else if ("CHECKED".equals(status)) recommendations.add("Aucun avis OSV connu correspondant aux dépendances Maven contrôlées ; poursuivre la surveillance.");
        if (online && !gaps.isEmpty())
            recommendations.add("Examiner les dépendances non interrogées dans le diagnostic de couverture OSV, corriger la cause indiquée et relancer l’analyse.");
        if (inventory.components().stream().anyMatch(c -> c.version().contains("SNAPSHOT")))
            recommendations.add("Examiner les dépendances SNAPSHOT et la reproductibilité des builds de livraison.");
        recommendations.add("Exécuter la compilation, les tests unitaires et d’intégration après chaque migration de dépendance ou de framework.");
        Scan scan = new Scan(UUID.randomUUID().toString(), inventory.project(), Instant.now().toString(),
                status, score, boot, inventory.javaVersion(), inventory.components(),
                List.copyOf(vulnerabilities), List.copyOf(recommendations), List.copyOf(warnings), inventory.graph(),
                new OsvCoverage(true, inventory.components().size(), confirmedQueries),
                new OsvDiagnostics(true, List.copyOf(gaps)), kevEvidence, epssEvidence, releaseEvidence, bootEvidence);
        // Proposed versions are themselves checked on OSV, then targets are recomputed.
        // Then the dependencies those versions bring in are read from their published POMs and checked too.
        return verifyTargets ? IncomingDependencies.check(TargetVerifier.verify(scan, osv), central, osv) : scan;
    }
}