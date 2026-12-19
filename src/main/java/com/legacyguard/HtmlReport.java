package com.legacyguard;

import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.Comparator;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Audit-ready local printable report; no external resources, scripts or private source code. */
public final class HtmlReport {
    private HtmlReport() {}
    public static String escape(String text) {
        if (text == null) return "";
        return text.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }
    private static String kevCve(Vulnerability advisory, Scan scan) {
        if (advisory.withdrawn() || !scan.kevEvidence().available()) return "";
        String primary = advisory.id().toUpperCase(java.util.Locale.ROOT);
        if (scan.kevEvidence().matchedCves().containsKey(primary)) return primary;
        for (String alias : advisory.aliases()) {
            String id = alias.toUpperCase(java.util.Locale.ROOT);
            if (scan.kevEvidence().matchedCves().containsKey(id)) return id;
        }
        return "";
    }

    @SuppressWarnings("unchecked")
    private static void appendSpringBoot(StringBuilder b, Map<String,Object> boot) {
        if (!Boolean.TRUE.equals(boot.get("available"))) return;
        b.append("<h2>Monter Spring Boot plutôt que chaque dépendance</h2><p>").append(escape(Json.string(boot.get("summaryLine"))))
                .append("</p><table><thead><tr><th>Spring Boot</th><th>Changement</th><th>Avis corrigés</th>"
                        + "<th>Restants (gérés par Boot)</th><th>Dépendances hors BOM</th><th>Migration</th></tr></thead><tbody>");
        for (Object raw : (List<Object>) boot.get("options")) {
            var o = Json.object(raw);
            String version = Json.string(o.get("version"));
            String tag = version.equals(boot.get("bestSameMajor")) ? " (meilleure option sans changement de version majeure)"
                    : version.equals(boot.get("fullFixOnBomManaged")) ? " (corrige tout ce que gère Spring Boot)" : "";
            b.append("<tr><td>").append(escape(version)).append("<small>").append(escape(tag)).append("</small></td><td>")
                    .append(escape(changeLabel(Json.string(o.get("change"))))).append("</td><td>")
                    .append(o.get("clearedAdvisories")).append(" / ").append(boot.get("totalAdvisories")).append("</td><td>")
                    .append(o.get("remainingOnBomManaged")).append("</td><td>")
                    .append(((List<?>) o.get("outsideBom")).size()).append("</td><td>")
                    .append(escape(Json.string(o.get("migrationNote")))).append("</td></tr>");
        }
        b.append("</tbody></table><div class='notice'>").append(escape(Json.string(boot.get("notice")))).append("</div>");
    }

    /** New dependencies a block brings in and versions it moves as a side effect. */
    static void appendIncoming(StringBuilder b, Map<String,Object> block) {
        if (!Boolean.TRUE.equals(block.get("incomingChecked"))) return;
        var incoming = Json.arrayOrEmpty(block.get("incoming"));
        var shifted = Json.arrayOrEmpty(block.get("shifted"));
        if (incoming.isEmpty() && shifted.isEmpty()) b.append("<p>Aucune nouvelle dépendance apportée par ces versions.</p>");
        if (!incoming.isEmpty()) {
            b.append("<p><strong>Nouvelles dépendances apportées :</strong></p><ul>");
            for (Object raw : incoming) {
                var i = Json.object(raw);
                var ids = Json.arrayOrEmpty(i.get("advisoryIds"));
                b.append("<li>").append(escape(Json.string(i.get("coordinate")))).append(' ').append(escape(Json.string(i.get("version"))))
                 .append(", apportée par ").append(escape(Json.string(i.get("via")).replace('@', ' ')))
                 .append(ids.isEmpty() ? " — aucun avis connu" : " — " + ids.size() + " avis : " + escape(String.join(", ", ids.stream().map(Json::string).toList())))
                 .append("</li>");
            }
            b.append("</ul>");
        }
        if (!shifted.isEmpty()) {
            b.append("<p><strong>Versions déplacées par effet de bord :</strong></p><ul>");
            for (Object raw : shifted) {
                var x = Json.object(raw);
                b.append("<li>").append(escape(Json.string(x.get("coordinate")))).append(' ').append(escape(Json.string(x.get("from"))))
                 .append(" → ").append(escape(Json.string(x.get("to")))).append("</li>");
            }
            b.append("</ul>");
        }
        if (!Boolean.TRUE.equals(block.get("incomingComplete")))
            b.append("<p>Liste possiblement incomplète : certains POM publiés n'ont pas pu être lus pendant l'analyse.</p>");
    }

    private static void appendOverrides(StringBuilder b, Map<String,Object> overrides) {
        if (!Boolean.TRUE.equals(overrides.get("available"))) return;
        b.append("<h2>Correctifs prêts à copier</h2><p>Estimation fondée sur les avis OSV des versions installées, des versions "
                + "cibles, des nouvelles dépendances qu'elles apportent et des versions qu'elles déplacent par effet de bord "
                + "(POM publiés lus et contrôlés pendant l'analyse). Compiler, tester et relancer l'analyse.</p>");
        for (String mode : List.of("compatible", "extended")) {
            var block = Json.objectOrEmpty(overrides.get(mode));
            if (block.isEmpty()) continue;
            b.append("<h3>").append("compatible".equals(mode) ? "Bloc compatible avec la pile actuelle (recommandé)" : "Bloc étendu, à tester")
             .append(" — estimation après application : ").append(block.get("predictedAdvisoriesAfter")).append(" avis sur ")
             .append(overrides.get("distinctAdvisories")).append("</h3><p>").append(escape(Json.string(block.get("notice")))).append("</p>");
            for (String key : List.of("maven", "mavenProperties", "gradle", "gradleProperties")) {
                String text = Json.string(block.get(key));
                if (!text.isBlank()) b.append("<pre>").append(escape(text)).append("</pre>");
            }
            appendIncoming(b, block);
            var beyond = Json.arrayOrEmpty(block.get("beyondThisBlock"));
            if (!beyond.isEmpty()) {
                b.append("<p><strong>Non inclus dans ce bloc :</strong></p><ul>");
                for (Object raw : beyond) {
                    var x = Json.object(raw);
                    b.append("<li>").append(escape(Json.string(x.get("family"))))
                     .append(Json.string(x.get("fullTarget")).isEmpty() ? "" : " → " + escape(Json.string(x.get("fullTarget"))))
                     .append(" : ").append(escape(Json.string(x.get("note")))).append("</li>");
                }
                b.append("</ul>");
            }
        }
    }

    private static String changeLabel(String change) {
        return switch (change) {
            case "PATCH" -> "correctif sur la branche actuelle";
            case "MINOR" -> "montée de version mineure";
            case "MAJOR" -> "montée de version MAJEURE";
            default -> "changement à qualifier";
        };
    }

    /** French percentage with one decimal, e.g. 0.97123 -> "97,1 %". */
    static String percent(double value) {
        return String.format(java.util.Locale.FRANCE, "%.1f %%", value * 100);
    }

    private static List<String> executiveActions(Scan scan) {
        List<String> actions = new ArrayList<>();
        actions.addAll(KevPriority.summaryLines(scan.vulnerabilities(), scan.kevEvidence()));
        KevPriority.epssSummaryLine(scan.vulnerabilities(), scan.kevEvidence(), scan.epssEvidence())
                .ifPresent(actions::add);
        var boot = SpringBootPlan.forScan(scan);
        if (Boolean.TRUE.equals(boot.get("available"))) actions.add(Json.string(boot.get("summaryLine")));
        long severe = scan.vulnerabilities().stream().filter(v -> !v.withdrawn()
                && ("P0".equals(v.triage()) || "P1".equals(v.triage()))).count();
        long unknown = scan.vulnerabilities().stream().filter(v -> !v.enriched() || v.withdrawn()
                || "UNKNOWN".equals(v.severity()) || "NONE".equals(v.severity())).count();
        long hints = scan.vulnerabilities().stream().filter(v -> !v.withdrawn()
                && !v.fixedVersions().isEmpty()).count();
        if ("PARTIAL".equals(scan.status()))
            actions.add("Compléter le contrôle OSV : le résultat est partiel et certaines fiches peuvent manquer.");
        if ("NOT_CHECKED".equals(scan.status()))
            actions.add("Effectuer un contrôle OSV autorisé pour connaître les avis référencés.");
        if (severe > 0) actions.add("Qualifier en priorité " + severe
                + " avis graves avec le contexte d'exposition et les usages métiers.");
        if (unknown > 0) actions.add("Qualifier " + unknown
                + " avis incomplets, non enrichis ou retirés avant toute conclusion.");
        if (hints > 0) actions.add("Vérifier sur OSV les versions candidates pour tous les avis : aucun correctif n'est certifié.");
        if (scan.springBootVersion().startsWith("2."))
            actions.add("Planifier l'étude de migration Spring Boot 2 vers 3 et les tests de non-régression.");
        actions.add("Prévoir compilation, tests d'intégration, nouveau SBOM et contrôle OSV après modification.");
        return actions.stream().limit(5).toList();
    }

    public static String render(Scan scan) {
        StringBuilder b = new StringBuilder();
        b.append("<!doctype html><html lang='fr'><head><meta charset='utf-8'>")
                .append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
                .append("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'\">")
                .append("<title>LegacyGuard — ").append(escape(scan.project())).append("</title>")
                .append("<style>body{font-family:system-ui,-apple-system,Arial,sans-serif;max-width:1080px;margin:36px auto;padding:0 24px;color:#1b2638;line-height:1.55}")
                .append("h1{font-size:36px;letter-spacing:-.03em;margin:8px 0}h2{border-bottom:1px solid #dfe5ec;padding-bottom:8px;margin-top:30px}")
                .append("table{width:100%;border-collapse:collapse;font-size:12px;table-layout:fixed}td,th{padding:9px;border-bottom:1px solid #e6e9ef;text-align:left;overflow-wrap:anywhere;vertical-align:top}")
                .append(".muted{color:#697a92;font-size:12px}.pill{display:inline-block;background:#e8f1f8;padding:5px 12px;border-radius:20px}")
                .append(".notice{padding:12px 16px;background:#fff8e4;border-left:4px solid #e6a23c;margin:12px 0;font-size:12px}")
                .append(".metric{display:inline-block;padding:13px;border:1px solid #dae1e8;border-radius:10px;margin:5px 9px 5px 0;min-width:125px}")
                .append(".metric strong{display:block;font-size:28px}.decision{border:2px solid #e4d8ff;padding:14px 20px;border-radius:12px;background:#faf8ff}.decision li{margin:8px 0}.kev{color:#8e2d15;font-weight:bold}.priority{font-weight:bold}a{color:#285ec5}small{display:block;color:#697a92}")
                .append("@media print{body{margin:0}.metric{break-inside:avoid}tr{break-inside:avoid}a{color:#192338}}</style></head><body>")
                .append("<p class='muted'>LEGACYGUARD / RAPPORT DE DÉPENDANCES ET DE REMÉDIATION</p><h1>")
                .append(escape(scan.project())).append("</h1><p class='muted'>Référence ").append(escape(scan.id()))
                .append(" · Analyse du ").append(escape(scan.createdAt())).append("</p>")
                .append("<p><span class='pill'>Contrôle OSV : ").append(escape(scan.status())).append("</span></p>")
                .append("<div class='metric'><strong>").append(scan.components().size()).append("</strong>Composants</div>")
                .append("<div class='metric'><strong>").append(scan.vulnerabilities().size()).append("</strong>Avis OSV</div>")
                .append("<div class='metric'><strong>").append(scan.vulnerabilities().stream().filter(v -> !v.withdrawn() && (v.severity().equals("CRITICAL") || v.severity().equals("HIGH"))).count()).append("</strong>Avis HIGH/CRITICAL déclarés ou calculés depuis CVSS v3</div>")
                .append("<div class='metric'><strong>").append(scan.vulnerabilities().stream().filter(v -> !v.withdrawn() && !v.fixedVersions().isEmpty()).count()).append("</strong>Avis avec piste de correction</div>")
                .append("<div class='metric'><strong>").append(scan.vulnerabilities().stream().filter(v ->
                        !v.enriched() || v.withdrawn() || v.severity().equals("UNKNOWN") || v.severity().equals("NONE")).count())
                .append("</strong>Avis non qualifiés / retirés à examiner</div>")
                .append("<h2>Synthèse dirigeant</h2><p>Un inventaire CycloneDX a été importé. Le résultat de recherche couvre uniquement les composants Maven interrogeables et les données disponibles à la date du scan. ")
                .append("Les correspondances OSV nécessitent une qualification humaine de leur exploitabilité et du plan de remédiation. Aucune mise à jour automatique n'a été exécutée.</p>")
                .append("<p>Java : <strong>").append(escape(nonBlank(scan.javaVersion()))).append("</strong> · Spring Boot : <strong>")
                .append(escape(nonBlank(scan.springBootVersion()))).append("</strong></p>");
        b.append("<section class='decision'><h2>Priorités opérationnelles</h2><ol>");
        for (String action : executiveActions(scan))
            b.append("<li>").append(escape(action)).append("</li>");
        b.append("</ol><p class='muted'>Ces décisions sont indicatives : aucune correction ni compatibilité n'a été validée automatiquement.</p></section>");
        if (scan.kevEvidence().available()) {
            long kevFindings = scan.vulnerabilities().stream().filter(v -> !kevCve(v, scan).isBlank()).count();
            b.append("<p><strong>CISA KEV :</strong> ").append(kevFindings)
                    .append(" avis OSV associés à une CVE du catalogue publié le ")
                    .append(escape(scan.kevEvidence().catalogDate())).append(". ");
        } else b.append("<p><strong>CISA KEV : non évalué.</strong> ");
        b.append("Une inscription KEV indique une exploitation observée dans la nature, pas nécessairement "
                + "une exploitation actuelle de cette application. Une absence de correspondance ne garantit pas l'absence d'exploitation.</p>");
        if (scan.epssEvidence().available()) {
            b.append("<p><strong>EPSS (FIRST) :</strong> scores du ").append(escape(scan.epssEvidence().scoreDate()))
                    .append(" pour ").append(scan.epssEvidence().scores().size()).append(" CVE. ");
        } else b.append("<p><strong>EPSS : non évalué.</strong> ");
        b.append("EPSS estime la probabilité d'une activité d'exploitation d'une CVE sur Internet dans les 30 prochains jours ; "
                + "ce n'est pas un score de risque propre à cette application. Une CVE sans score n'est pas « à faible risque ».</p>");
        b.append("<h2>Couverture de la recherche OSV</h2>");
        var coverage = scan.osvCoverage();
        if (coverage.available()) {
            b.append("<p><strong>").append(coverage.queried()).append(" / ")
                    .append(coverage.total()).append("</strong> composants interrogés avec une réponse de recherche OSV complète ; ")
                    .append(coverage.total() - coverage.queried()).append(" composant(s) non interrogé(s).</p>");
            if ("NOT_CHECKED".equals(scan.status())) {
                b.append("<p>Recherche OSV non demandée.</p>");
            } else if ("PARTIAL".equals(scan.status())) {
                b.append("<div class='notice'>Couverture partielle ou métadonnées incomplètes ; examiner les avertissements avant toute conclusion.</div>");
            }
        } else {
            b.append("<div class='notice'>Couverture OSV non mesurée dans cet ancien rapport. Le statut historique ne prouve pas une vérification complète.</div>");
        }
        b.append("<p class='muted'>Ces compteurs portent seulement sur l'inventaire SBOM et les recherches OSV. ")
                .append("Ils ne garantissent pas l'exhaustivité du SBOM, l'absence de failles ni l'exploitabilité ou la correction des avis.</p>");
        b.append("<h2>Dépendances non interrogées par OSV</h2>");
        var diagnostics = scan.osvDiagnostics();
        if (!diagnostics.available()) {
            b.append("<div class='notice'>Motifs indisponibles pour ce rapport historique. Les raisons ne peuvent pas être reconstituées à partir des seuls compteurs.</div>");
        } else if (diagnostics.gaps().isEmpty()) {
            b.append("<p>Aucune entrée non interrogée enregistrée dans ce diagnostic. Cela ne garantit ni l'exhaustivité du SBOM ni la complétude des métadonnées des avis.</p>");
        } else {
            var gaps = diagnostics.gaps();
            b.append("<p>").append(gaps.size()).append(" entrée(s) non interrogée(s). ")
                    .append("Motifs déduits des vérifications effectuées au moment du scan, sans inférence sur leur sécurité.</p>")
                    .append("<table><thead><tr><th>Entrée SBOM</th><th>Composant et version</th><th>Motif</th><th>Action recommandée</th></tr></thead><tbody>");
            int display = Math.min(100, gaps.size());
            for (int i = 0; i < display; i++) {
                var gap = gaps.get(i);
                b.append("<tr><td>").append(gap.index() + 1).append("</td><td>")
                        .append(escape(gap.component())).append(" @ ").append(escape(gap.version()))
                        .append("</td><td>").append(escape(gap.title()))
                        .append("</td><td>").append(escape(gap.action())).append("</td></tr>");
            }
            b.append("</tbody></table>");
            if (gaps.size() > display)
                b.append("<p class='notice'>Aperçu de ").append(display).append(" / ").append(gaps.size())
                        .append(" entrées : exporter le CSV des dépendances non interrogées pour la liste complète.</p>");
        }
        b.append("<h2>Plan d'action proposé</h2><ol>");
        for (String rec : scan.recommendations()) b.append("<li>").append(escape(rec)).append("</li>");
        b.append("</ol><h2>Plan de migration séquencé</h2><table><thead><tr><th>Étape</th><th>Action</th><th>Justification</th><th>Critère de vérification</th></tr></thead><tbody>");
        for (var item : MigrationPlanner.forScan(scan)) {
            b.append("<tr><td>").append(item.get("order")).append(" · ").append(escape((String)item.get("phase")))
                    .append("</td><td>").append(escape((String)item.get("title")))
                    .append("</td><td>").append(escape((String)item.get("rationale")))
                    .append("</td><td>").append(escape((String)item.get("verification"))).append("</td></tr>");
        }
        b.append("</tbody></table>");
        appendSpringBoot(b, SpringBootPlan.forScan(scan));
        appendOverrides(b, OverrideSnippets.forScan(scan));
        b.append("<h2>Remediation Engine — hypothèses de correction par composant</h2>")
                .append("<div class='notice'>Les versions citées ci-dessous sont des INDICES issus des événements fixed OSV, ")
                .append("pas des versions validées : vérifier TOUTES les vulnérabilités, compatibilité et tests.</div>")
                .append("<table><thead><tr><th>Composant et version</th><th>Avis OSV</th><th>Priorité</th><th>Candidat à évaluer</th><th>État</th></tr></thead><tbody>");
        var worksheet = RemediationPlanner.forScan(scan);
        var remediationPlans = (java.util.List<?>) worksheet.get("plans");
        for (Object raw : remediationPlans) {
            var item = Json.object(raw);
            String hint = Json.string(item.get("candidateHint"));
            String common = Json.string(item.get("minimumCommonCandidate"));
            String description;
            if ("RANGES_CLEAR_FOR_KNOWN_ADVISORIES".equals(Json.string(item.get("minimumCommonCandidateStatus")))) {
                description = "Cible : " + common + " (" + changeLabel(Json.string(item.get("recommendedChange"))) + ", "
                        + ("MAVEN_CENTRAL".equals(Json.string(item.get("releaseCheck"))) ? "publiée sur Maven Central"
                           : "existence non vérifiée")
                        + (Boolean.TRUE.equals(item.get("targetCheckedOnOsv")) ? ", contrôlée sur OSV" : "") + "). "
                        + Json.string(item.get("targetNote"));
                var best = Json.objectOrEmpty(item.get("bestOnCurrentMajor"));
                if (!best.isEmpty()) description += " Pour rester sur la version majeure : " + Json.string(best.get("version"))
                        + " (" + Json.arrayOrEmpty(best.get("remainingAdvisories")).size() + " avis resteraient ouverts).";
                var family = Json.objectOrEmpty(item.get("family"));
                if (!family.isEmpty()) description += " " + Json.string(family.get("note"));
            } else {
                description = hint.isEmpty() ? "Pas de candidat disponible dans les fiches OSV" : hint;
                if (!common.isBlank()) description += " ; premier seuil commun OSV à contrôler : " + common + " (non validé)";
                else if (!Json.string(item.get("targetNote")).isBlank()) description += " ; " + Json.string(item.get("targetNote"));
            }
            b.append("<tr><td>").append(escape(Json.string(item.get("component"))))
                    .append("<small>@ ").append(escape(Json.string(item.get("currentVersion")))).append("</small></td>")
                    .append("<td>").append(item.get("advisoryCount")).append("</td>")
                    .append("<td>").append(escape(Json.string(item.get("priority")))).append("</td>")
                    .append("<td>").append(escape(description)).append("</td>")
                    .append("<td>NON TESTÉ / ").append(escape(Json.string(item.get("evidenceStatus")))).append("</td></tr>");
        }
        if (remediationPlans.isEmpty()) b.append("<tr><td colspan='5'>Aucun plan calculable à partir de ce scan (contrôler le statut OSV).</td></tr>");
        b.append("</tbody></table><p>Protocole avant déploiement : dependency:tree → validation de la cible contre OSV ")
                .append("→ branche de changement → compilation et tests → nouveau SBOM → rescan → revue humaine.</p>");
        b.append("<h2>Limites et hypothèses</h2>");
        for (String warning : scan.warnings()) b.append("<div class='notice'>").append(escape(warning)).append("</div>");
        b.append("<div class='notice'>Les étiquettes P0–P3 découlent d'une sévérité déclarée ou d'un score de BASE CVSS v3 calculé depuis un vecteur OSV complet. Elles ne mesurent pas l'exploitabilité ni le risque propre à votre application. Les avis UNKNOWN / NONE, fiches retirées et métadonnées manquantes doivent être examinés. Une version 'fixed' citée par OSV reste un candidat à tester ; ce document n'est ni un pentest ni une attestation réglementaire.</div>")
                .append("<h2>Avis de sécurité — pistes de correction</h2><table><thead><tr><th>OSV / CVE</th><th>Dépendance</th><th>Source / priorité</th><th>Versions 'fixed' citées</th><th>Résumé source</th></tr></thead><tbody>");
        scan.vulnerabilities().stream().sorted(KevPriority.exploitOrder(scan.kevEvidence(), scan.epssEvidence(), Comparator.comparingInt((Vulnerability v) -> order(v.triage())).thenComparing(Vulnerability::component))).forEach(v -> {
            b.append("<tr><td>").append(escape(v.id()));
            if (!kevCve(v, scan).isBlank())
                b.append("<small class='kev'>CISA KEV · Exploitation observée : ")
                        .append(escape(kevCve(v, scan))).append("</small>");
            if (!v.aliases().isEmpty()) b.append("<small>").append(escape(String.join(", ", v.aliases()))).append("</small>");
            b.append("</td><td>").append(escape(v.component())).append("<small>@ ").append(escape(v.version())).append("</small></td>")
                    .append("<td class='priority'>").append(escape(v.severity())).append(" / ").append(escape(v.triage()))
                    .append("<small>").append(escape(v.severitySource())).append("</small>");
            KevPriority.epss(v, scan.epssEvidence()).ifPresent(score ->
                    b.append("<small>EPSS : ").append(percent(score.epss())).append(" · percentile ")
                            .append(percent(score.percentile())).append("</small>"));
            CvssV3.assess(v.cvssVector()).ifPresent(cvss ->
                    b.append("<small>Base CVSS v").append(escape(cvss.version())).append(" : ")
                            .append(cvss.base()).append("/10 (calculée depuis le vecteur OSV, pas un score de risque)</small>"));
            b.append("</td>")
                    .append("<td>").append(v.fixedVersions().isEmpty() ? "À déterminer" : escape(String.join(", ", v.fixedVersions()))).append("</td>")
                    .append("<td>").append(escape(v.summary().isBlank() ? "Fiche source à consulter" : v.summary())).append("</td></tr>");
        });
        if (scan.vulnerabilities().isEmpty()) b.append("<tr><td colspan='5'>Aucun avis répertorié dans le périmètre interrogé (vérifier le statut ci-dessus).</td></tr>");
        b.append("</tbody></table><h2>Graphe de dependances Maven (declarations CycloneDX)</h2>");
        var graph = DependencyGraph.forScan(scan);
        var counts = Json.object(graph.get("summary"));
        b.append("<div class='notice'>Statut : ").append(escape(Json.string(graph.get("status"))))
                .append(" — directes : ").append(counts.get("directDependencies"))
                .append(" ; transitives : ").append(counts.get("transitiveDependencies"))
                .append(" ; non classees : ").append(counts.get("unclassifiedComponents"))
                .append(" ; references inconnues : ").append(counts.get("unresolvedRefs"))
                .append(". Le classement provient uniquement des relations declarees dans le SBOM, "
                        + "pas d'une resolution Maven ou d'une analyse d'execution.</div>");
        for (Object warning : Json.arrayOrEmpty(graph.get("warnings")))
            b.append("<div class='notice'>").append(escape(Json.string(warning))).append("</div>");
        var variants = Json.arrayOrEmpty(graph.get("versionVariants"));
        if (!variants.isEmpty()) b.append("<h3>Versions multiples dans l'inventaire (conflit Maven non demontre)</h3><ul>");
        for (Object raw : variants) {
            var v = Json.object(raw);
            b.append("<li>").append(escape(Json.string(v.get("component"))))
                    .append(" : ").append(escape(String.join(", ", Json.arrayOrEmpty(v.get("versions")).stream().map(Json::string).toList())))
                    .append("</li>");
        }
        if (!variants.isEmpty()) b.append("</ul>");
        var graphComponents = Json.arrayOrEmpty(graph.get("components"));
        b.append("<table><thead><tr><th>Composant</th><th>Version</th><th>Classement</th><th>Depend de / chemin exemple</th></tr></thead><tbody>");
        for (Object raw : graphComponents.stream().limit(150).toList()) {
            var item = Json.object(raw);
            b.append("<tr><td>").append(escape(Json.string(item.get("component"))))
                    .append("</td><td>").append(escape(Json.string(item.get("version"))))
                    .append("</td><td>").append(escape(Json.string(item.get("classification"))))
                    .append("</td><td>")
                    .append(escape(String.join(" → ", Json.arrayOrEmpty(item.get("examplePath")).stream().map(Json::string).toList())))
                    .append("</td></tr>");
        }
        if (graphComponents.isEmpty()) b.append("<tr><td colspan='4'>Graphe non disponible dans ce rapport.</td></tr>");
        b.append("</tbody></table>");
        if (graphComponents.size() > 150) b.append("<p class='notice'>Affichage limite a 150 composants. Utiliser l'export CSV complet depuis l'application.</p>");
        b.append("</tbody></table><h2>Inventaire des composants</h2><table><thead><tr><th>Groupe</th><th>Artefact</th><th>Version</th></tr></thead><tbody>");
        for (Component c : scan.components()) b.append("<tr><td>").append(escape(c.group())).append("</td><td>")
                .append(escape(c.name())).append("</td><td>").append(escape(c.version())).append("</td></tr>");
        b.append("</tbody></table><p class='muted'>LegacyGuard · Rapport HTML autonome imprimable en PDF · Les informations OSV peuvent évoluer après le scan.</p></body></html>");
        return b.toString();
    }
    private static int order(String triage) { return switch (triage) { case "P0" -> 0; case "P1" -> 1; case "P2" -> 2; case "P3" -> 3; default -> 4; }; }
    private static String nonBlank(String value) { return value.isBlank() ? "Non identifié dans le SBOM" : value; }
}