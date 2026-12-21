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
        warnings.add("Mode hors ligne : les vulnérabilités n’ont PAS été vérifiées. Zéro résultat ne garantit pas la sécurité.");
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
        warnings.add("Un inventaire de dépendances ne détecte pas les failles de logique applicative, de configuration ou d’exécution.");
        if (online) warnings.add("La gravité d'un avis OSV est déclarée par la source ou calculée depuis un vecteur CVSS v3 de base complet. P0/P1/P2/P3 restent indicatifs, sans preuve d'exploitabilité ou de compatibilité des correctifs.");
    }

    /** Recommendations and the report, from what the analysis found (nothing online for an inventory). */
    static Scan finish(SbomParser.Inventory inventory, String status, Integer score, List<Vulnerability> vulnerabilities, List<String> warnings,
                       int confirmedQueries, List<OsvGap> gaps, KevEvidence kevEvidence, EpssEvidence epssEvidence,
                       ReleaseEvidence releaseEvidence, BootEvidence bootEvidence, boolean online) {
        List<String> recommendations = new ArrayList<>();
        String boot = inventory.springBootVersion();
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
        return new Scan(UUID.randomUUID().toString(), inventory.project(), Instant.now().toString(),
                status, score, boot, inventory.javaVersion(), inventory.components(),
                List.copyOf(vulnerabilities), List.copyOf(recommendations), List.copyOf(warnings), inventory.graph(),
                new OsvCoverage(true, inventory.components().size(), confirmedQueries),
                new OsvDiagnostics(true, List.copyOf(gaps)), kevEvidence, epssEvidence, releaseEvidence, bootEvidence);
    }
}
