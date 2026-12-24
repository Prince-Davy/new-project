package com.legacyguard;

import static com.legacyguard.ReportText.t;

import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.Comparator;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Audit-ready local printable report; no external resources, scripts or private source code.
 * 3.0, lot 1C-1: in the report language ({@link ReportLanguage}); French is the source and the default, byte for byte
 * what earlier versions produced. Identifiers, versions, scores, statuses, source summaries and code blocks are never
 * translated; stored text the catalogue does not know is shown as recorded and marked.
 */
public final class HtmlReport {
    /**
     * Print only: long code lines wrap inside the page instead of widening the document, which made Chromium shrink every
     * printed page. On screen, code blocks keep their exact lines. The copied text is the same: only its display wraps.
     */
    static final String PRINT_CODE_WRAP = "pre{white-space:pre-wrap;overflow-wrap:anywhere}";
    /**
     * Screen: a long code block scrolls horizontally inside its own box; the page itself never becomes wider than the
     * window. Lines stay exactly as generated (no wrapping on screen), ready to copy. Print overrides it with
     * PRINT_CODE_WRAP, so nothing is clipped on paper.
     */
    static final String SCREEN_CODE_SCROLL = "pre{overflow-x:auto;max-width:100%}";
    /**
     * A Maven coordinate in a list (priorities, plans) is one unbreakable word that, on a phone, widened the whole page.
     * It may now break inside the word when, and only when, it does not fit; its text is unchanged.
     */
    static final String LIST_TOKEN_WRAP = "li{overflow-wrap:anywhere}";

    private HtmlReport() {}
    public static String escape(String text) {
        if (text == null) return "";
        return text.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    /** The report in a language: everything below runs with that language as {@link ReportLanguage#current()}. */
    public static String render(Scan scan, ReportLanguage language) {
        return ReportLanguage.render(language, () -> render(scan));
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

    /** Stored text (warnings, recommendations) in the report language, or as recorded and marked when unknown. */
    private static String stored(String text, boolean[] marked) {
        var r = ReportText.fromReport(text);
        if (!r.original()) return escape(r.text());
        marked[0] = true;
        return "<span class='original' lang='" + r.lang() + "' title='" + escape(t("report.original.title", "Texte d'origine, non traduit"))
                + "' style='border-bottom:1px dotted #8a6d3b'>" + escape(r.text()) + "</span>";
    }

    @SuppressWarnings("unchecked")
    private static void appendSpringBoot(StringBuilder b, Map<String,Object> boot) {
        if (!Boolean.TRUE.equals(boot.get("available"))) return;
        b.append(t("report.boot.title", "<h2>Monter Spring Boot plutôt que chaque dépendance</h2><p>")).append(escape(Json.string(boot.get("summaryLine"))))
                .append(t("report.boot.header", "</p><table><thead><tr><th>Spring Boot</th><th>Changement</th><th>Avis corrigés</th>"
                        + "<th>Restants (gérés par Boot)</th><th>Dépendances hors BOM</th><th>Migration</th></tr></thead><tbody>"));
        for (Object raw : (List<Object>) boot.get("options")) {
            var o = Json.object(raw);
            String version = Json.string(o.get("version"));
            String tag = version.equals(boot.get("bestSameMajor")) ? t("report.boot.bestSameMajor", " (meilleure option sans changement de version majeure)")
                    : version.equals(boot.get("fullFixOnBomManaged")) ? t("report.boot.fullFix", " (corrige tout ce que gère Spring Boot)") : "";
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
        if (incoming.isEmpty() && shifted.isEmpty()) b.append(t("report.incoming.none", "<p>Aucune nouvelle dépendance apportée par ces versions.</p>"));
        if (!incoming.isEmpty()) {
            b.append(t("report.incoming.title", "<p><strong>Nouvelles dépendances apportées :</strong></p><ul>"));
            for (Object raw : incoming) {
                var i = Json.object(raw);
                var ids = Json.arrayOrEmpty(i.get("advisoryIds"));
                b.append("<li>").append(escape(Json.string(i.get("coordinate")))).append(' ').append(escape(Json.string(i.get("version"))))
                 .append(t("report.incoming.via", ", apportée par ")).append(escape(Json.string(i.get("via")).replace('@', ' ')))
                 .append(ids.isEmpty() ? t("report.incoming.noAdvisory", " — aucun avis connu")
                         : t("report.incoming.advisories", " — {0} avis : {1}", ids.size(), escape(String.join(", ", ids.stream().map(Json::string).toList()))))
                 .append("</li>");
            }
            b.append("</ul>");
        }
        if (!shifted.isEmpty()) {
            b.append(t("report.incoming.shifted", "<p><strong>Versions déplacées par effet de bord :</strong></p><ul>"));
            for (Object raw : shifted) {
                var x = Json.object(raw);
                b.append("<li>").append(escape(Json.string(x.get("coordinate")))).append(' ').append(escape(Json.string(x.get("from"))))
                 .append(" → ").append(escape(Json.string(x.get("to")))).append("</li>");
            }
            b.append("</ul>");
        }
        if (!Boolean.TRUE.equals(block.get("incomingComplete")))
            b.append(t("report.incoming.incomplete", "<p>Liste possiblement incomplète : certains POM publiés n'ont pas pu être lus pendant l'analyse.</p>"));
    }

    private static void appendOverrides(StringBuilder b, Map<String,Object> overrides) {
        if (!Boolean.TRUE.equals(overrides.get("available"))) return;
        b.append(t("report.overrides.intro", "<h2>Correctifs prêts à copier</h2><p>Estimation fondée sur les avis OSV des versions installées, des versions "
                + "cibles, des nouvelles dépendances qu'elles apportent et des versions qu'elles déplacent par effet de bord "
                + "(POM publiés lus et contrôlés pendant l'analyse). Compiler, tester et relancer l'analyse.</p>"));
        for (String mode : List.of("compatible", "extended")) {
            var block = Json.objectOrEmpty(overrides.get(mode));
            if (block.isEmpty()) continue;
            b.append("<h3>").append("compatible".equals(mode) ? t("report.overrides.compatible", "Bloc compatible avec la pile actuelle (recommandé)")
                            : t("report.overrides.extended", "Bloc étendu, à tester"))
             .append(t("report.overrides.estimate", " — estimation après application : {0} avis sur {1}</h3><p>",
                     block.get("predictedAdvisoriesAfter"), overrides.get("distinctAdvisories")))
             .append(escape(Json.string(block.get("notice")))).append("</p>");
            for (String key : List.of("maven", "mavenProperties", "gradle", "gradleProperties")) {
                String text = Json.string(block.get(key));
                if (!text.isBlank()) b.append("<pre>").append(escape(text)).append("</pre>");
            }
            appendIncoming(b, block);
            var beyond = Json.arrayOrEmpty(block.get("beyondThisBlock"));
            if (!beyond.isEmpty()) {
                b.append(t("report.overrides.beyond", "<p><strong>Non inclus dans ce bloc :</strong></p><ul>"));
                for (Object raw : beyond) {
                    var x = Json.object(raw);
                    b.append("<li>").append(escape(Json.string(x.get("family"))))
                     .append(Json.string(x.get("fullTarget")).isEmpty() ? "" : " → " + escape(Json.string(x.get("fullTarget"))))
                     .append(t("report.colon", " : ")).append(escape(Json.string(x.get("note")))).append("</li>");
                }
                b.append("</ul>");
            }
        }
    }

    private static String changeLabel(String change) {
        return switch (change) {
            case "PATCH" -> t("report.change.patch", "correctif sur la branche actuelle");
            case "MINOR" -> t("report.change.minor", "montée de version mineure");
            case "MAJOR" -> t("report.change.major", "montée de version MAJEURE");
            default -> t("report.change.other", "changement à qualifier");
        };
    }

    /** Percentage with one decimal in the report language: French "97,1 %", English "97.1%". */
    static String percent(double value) {
        return ReportLanguage.current() == ReportLanguage.FR
                ? String.format(java.util.Locale.FRANCE, "%.1f %%", value * 100)
                : String.format(java.util.Locale.UK, "%.1f%%", value * 100);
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
            actions.add(t("report.action.partial", "Compléter le contrôle OSV : le résultat est partiel et certaines fiches peuvent manquer."));
        if ("NOT_CHECKED".equals(scan.status()))
            actions.add(t("report.action.notChecked", "Effectuer un contrôle OSV autorisé pour connaître les avis référencés."));
        if (severe > 0) actions.add(t("report.action.severe", "Qualifier en priorité {0} avis graves avec le contexte d'exposition et les usages métiers.", severe));
        if (unknown > 0) actions.add(t("report.action.unknown", "Qualifier {0} avis incomplets, non enrichis ou retirés avant toute conclusion.", unknown));
        if (hints > 0) actions.add(t("report.action.hints", "Vérifier sur OSV les versions candidates pour tous les avis : aucun correctif n'est certifié."));
        if (scan.springBootVersion().startsWith("2."))
            actions.add(t("report.action.boot2", "Planifier l'étude de migration Spring Boot 2 vers 3 et les tests de non-régression."));
        actions.add(t("report.action.rebuild", "Prévoir compilation, tests d'intégration, nouveau SBOM et contrôle OSV après modification."));
        return actions.stream().limit(5).toList();
    }

    public static String render(Scan scan) {
        boolean[] marked = {false};
        StringBuilder b = new StringBuilder();
        b.append("<!doctype html><html lang='").append(ReportLanguage.current().code()).append("'><head><meta charset='utf-8'>")
                .append("<meta name='viewport' content='width=device-width,initial-scale=1'>")
                .append("<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'\">")
                .append("<title>LegacyGuard — ").append(escape(scan.project())).append("</title>")
                .append("<style>body{font-family:system-ui,-apple-system,Arial,sans-serif;max-width:1080px;margin:36px auto;padding:0 24px;color:#1b2638;line-height:1.55}")
                .append("h1{font-size:36px;letter-spacing:-.03em;margin:8px 0}h2{border-bottom:1px solid #dfe5ec;padding-bottom:8px;margin-top:30px}")
                .append("table{width:100%;border-collapse:collapse;font-size:12px;table-layout:fixed}td,th{padding:9px;border-bottom:1px solid #e6e9ef;text-align:left;overflow-wrap:anywhere;vertical-align:top}")
                .append(SCREEN_CODE_SCROLL)
                .append(LIST_TOKEN_WRAP)
                .append(".muted{color:#697a92;font-size:12px}.pill{display:inline-block;background:#e8f1f8;padding:5px 12px;border-radius:20px}")
                .append(".notice{padding:12px 16px;background:#fff8e4;border-left:4px solid #e6a23c;margin:12px 0;font-size:12px}")
                .append(".metric{display:inline-block;padding:13px;border:1px solid #dae1e8;border-radius:10px;margin:5px 9px 5px 0;min-width:125px}")
                .append(".metric strong{display:block;font-size:28px}.decision{border:2px solid #e4d8ff;padding:14px 20px;border-radius:12px;background:#faf8ff}.decision li{margin:8px 0}.kev{color:#8e2d15;font-weight:bold}.priority{font-weight:bold}a{color:#285ec5}small{display:block;color:#697a92}")
                .append("@media print{body{margin:0}.metric{break-inside:avoid}tr{break-inside:avoid}a{color:#192338}" + PRINT_CODE_WRAP + "}</style></head><body>")
                .append(t("report.kicker", "<p class='muted'>LEGACYGUARD / RAPPORT DE DÉPENDANCES ET DE REMÉDIATION</p><h1>"))
                .append(escape(scan.project())).append(t("report.reference", "</h1><p class='muted'>Référence ")).append(escape(scan.id()))
                .append(t("report.date", " · Analyse du ")).append(escape(scan.createdAt())).append("</p>")
                .append(t("report.osvStatus", "<p><span class='pill'>Contrôle OSV : ")).append(escape(scan.status())).append("</span></p>")
                .append("<div class='metric'><strong>").append(scan.components().size()).append("</strong>").append(t("report.metric.components", "Composants")).append("</div>")
                .append("<div class='metric'><strong>").append(scan.vulnerabilities().size()).append("</strong>").append(t("report.metric.advisories", "Avis OSV")).append("</div>")
                .append("<div class='metric'><strong>").append(scan.vulnerabilities().stream().filter(v -> !v.withdrawn() && (v.severity().equals("CRITICAL") || v.severity().equals("HIGH"))).count()).append("</strong>")
                .append(t("report.metric.high", "Avis HIGH/CRITICAL déclarés ou calculés depuis CVSS v3")).append("</div>")
                .append("<div class='metric'><strong>").append(scan.vulnerabilities().stream().filter(v -> !v.withdrawn() && !v.fixedVersions().isEmpty()).count()).append("</strong>")
                .append(t("report.metric.fixes", "Avis avec piste de correction")).append("</div>")
                .append("<div class='metric'><strong>").append(scan.vulnerabilities().stream().filter(v ->
                        !v.enriched() || v.withdrawn() || v.severity().equals("UNKNOWN") || v.severity().equals("NONE")).count())
                .append("</strong>").append(t("report.metric.unqualified", "Avis non qualifiés / retirés à examiner")).append("</div>")
                .append(t("report.summary", "<h2>Synthèse dirigeant</h2><p>Un inventaire CycloneDX a été importé. Le résultat de recherche couvre uniquement les composants Maven interrogeables et les données disponibles à la date du scan. "
                        + "Les correspondances OSV nécessitent une qualification humaine de leur exploitabilité et du plan de remédiation. Aucune mise à jour automatique n'a été exécutée.</p>"))
                .append(t("report.java", "<p>Java : <strong>")).append(escape(nonBlank(scan.javaVersion()))).append(t("report.bootLabel", "</strong> · Spring Boot : <strong>"))
                .append(escape(nonBlank(scan.springBootVersion()))).append("</strong></p>");
        b.append(t("report.priorities", "<section class='decision'><h2>Priorités opérationnelles</h2><ol>"));
        for (String action : executiveActions(scan))
            b.append("<li>").append(escape(action)).append("</li>");
        b.append(t("report.priorities.caveat", "</ol><p class='muted'>Ces décisions sont indicatives : aucune correction ni compatibilité n'a été validée automatiquement.</p></section>"));
        if (scan.kevEvidence().available()) {
            long kevFindings = scan.vulnerabilities().stream().filter(v -> !kevCve(v, scan).isBlank()).count();
            b.append(t("report.kev.found", "<p><strong>CISA KEV :</strong> {0} avis OSV associés à une CVE du catalogue publié le {1}. ",
                    kevFindings, escape(scan.kevEvidence().catalogDate())));
        } else b.append(t("report.kev.notEvaluated", "<p><strong>CISA KEV : non évalué.</strong> "));
        b.append(t("report.kev.caveat", "Une inscription KEV indique une exploitation observée dans la nature, pas nécessairement "
                + "une exploitation actuelle de cette application. Une absence de correspondance ne garantit pas l'absence d'exploitation.</p>"));
        if (scan.epssEvidence().available()) {
            b.append(t("report.epss.found", "<p><strong>EPSS (FIRST) :</strong> scores du {0} pour {1} CVE. ",
                    escape(scan.epssEvidence().scoreDate()), scan.epssEvidence().scores().size()));
        } else b.append(t("report.epss.notEvaluated", "<p><strong>EPSS : non évalué.</strong> "));
        b.append(t("report.epss.caveat", "EPSS estime la probabilité d'une activité d'exploitation d'une CVE sur Internet dans les 30 prochains jours ; "
                + "ce n'est pas un score de risque propre à cette application. Une CVE sans score n'est pas « à faible risque ».</p>"));
        b.append(t("report.coverage.title", "<h2>Couverture de la recherche OSV</h2>"));
        var coverage = scan.osvCoverage();
        if (coverage.available()) {
            b.append(t("report.coverage.counts", "<p><strong>{0} / {1}</strong> composants interrogés avec une réponse de recherche OSV complète ; {2} composant(s) non interrogé(s).</p>",
                    coverage.queried(), coverage.total(), coverage.total() - coverage.queried()));
            if ("NOT_CHECKED".equals(scan.status())) {
                b.append(t("report.coverage.notRequested", "<p>Recherche OSV non demandée.</p>"));
            } else if ("PARTIAL".equals(scan.status())) {
                b.append(t("report.coverage.partial", "<div class='notice'>Couverture partielle ou métadonnées incomplètes ; examiner les avertissements avant toute conclusion.</div>"));
            }
        } else {
            b.append(t("report.coverage.historic", "<div class='notice'>Couverture OSV non mesurée dans cet ancien rapport. Le statut historique ne prouve pas une vérification complète.</div>"));
        }
        b.append(t("report.coverage.caveat", "<p class='muted'>Ces compteurs portent seulement sur l'inventaire SBOM et les recherches OSV. "
                + "Ils ne garantissent pas l'exhaustivité du SBOM, l'absence de failles ni l'exploitabilité ou la correction des avis.</p>"));
        b.append(t("report.gaps.title", "<h2>Dépendances non interrogées par OSV</h2>"));
        var diagnostics = scan.osvDiagnostics();
        if (!diagnostics.available()) {
            b.append(t("report.gaps.historic", "<div class='notice'>Motifs indisponibles pour ce rapport historique. Les raisons ne peuvent pas être reconstituées à partir des seuls compteurs.</div>"));
        } else if (diagnostics.gaps().isEmpty()) {
            b.append(t("report.gaps.none", "<p>Aucune entrée non interrogée enregistrée dans ce diagnostic. Cela ne garantit ni l'exhaustivité du SBOM ni la complétude des métadonnées des avis.</p>"));
        } else {
            var gaps = diagnostics.gaps();
            b.append(t("report.gaps.count", "<p>{0} entrée(s) non interrogée(s). Motifs déduits des vérifications effectuées au moment du scan, sans inférence sur leur sécurité.</p>", gaps.size()))
                    .append(t("report.gaps.header", "<table><thead><tr><th>Entrée SBOM</th><th>Composant et version</th><th>Motif</th><th>Action recommandée</th></tr></thead><tbody>"));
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
                b.append(t("report.gaps.preview", "<p class='notice'>Aperçu de {0} / {1} entrées : exporter le CSV des dépendances non interrogées pour la liste complète.</p>",
                        display, gaps.size()));
        }
        b.append(t("report.plan.title", "<h2>Plan d'action proposé</h2><ol>"));
        for (String rec : scan.recommendations()) b.append("<li>").append(stored(rec, marked)).append("</li>");
        b.append(t("report.migration.header", "</ol><h2>Plan de migration séquencé</h2><table><thead><tr><th>Étape</th><th>Action</th><th>Justification</th><th>Critère de vérification</th></tr></thead><tbody>"));
        for (var item : MigrationPlanner.forScan(scan)) {
            b.append("<tr><td>").append(item.get("order")).append(" · ").append(escape((String)item.get("phase")))
                    .append("</td><td>").append(escape((String)item.get("title")))
                    .append("</td><td>").append(escape((String)item.get("rationale")))
                    .append("</td><td>").append(escape((String)item.get("verification"))).append("</td></tr>");
        }
        b.append("</tbody></table>");
        appendSpringBoot(b, SpringBootPlan.forScan(scan));
        appendOverrides(b, OverrideSnippets.forScan(scan));
        b.append(t("report.remediation.title", "<h2>Remediation Engine — hypothèses de correction par composant</h2>"))
                .append(t("report.remediation.notice", "<div class='notice'>Les versions citées ci-dessous sont des INDICES issus des événements fixed OSV, "
                        + "pas des versions validées : vérifier TOUTES les vulnérabilités, compatibilité et tests.</div>"))
                .append(t("report.remediation.header", "<table><thead><tr><th>Composant et version</th><th>Avis OSV</th><th>Priorité</th><th>Candidat à évaluer</th><th>État</th></tr></thead><tbody>"));
        var worksheet = RemediationPlanner.forScan(scan);
        var remediationPlans = (java.util.List<?>) worksheet.get("plans");
        for (Object raw : remediationPlans) {
            var item = Json.object(raw);
            String hint = Json.string(item.get("candidateHint"));
            String common = Json.string(item.get("minimumCommonCandidate"));
            String description;
            if ("RANGES_CLEAR_FOR_KNOWN_ADVISORIES".equals(Json.string(item.get("minimumCommonCandidateStatus")))) {
                description = t("report.remediation.target", "Cible : {0} ({1}, {2}{3}). ", common,
                        changeLabel(Json.string(item.get("recommendedChange"))),
                        "MAVEN_CENTRAL".equals(Json.string(item.get("releaseCheck"))) ? t("report.remediation.published", "publiée sur Maven Central")
                           : t("report.remediation.unpublished", "existence non vérifiée"),
                        Boolean.TRUE.equals(item.get("targetCheckedOnOsv")) ? t("report.remediation.checkedOsv", ", contrôlée sur OSV") : "")
                        + Json.string(item.get("targetNote"));
                var best = Json.objectOrEmpty(item.get("bestOnCurrentMajor"));
                if (!best.isEmpty()) description += t("report.remediation.stay", " Pour rester sur la version majeure : {0} ({1} avis resteraient ouverts).",
                        Json.string(best.get("version")), Json.arrayOrEmpty(best.get("remainingAdvisories")).size());
                var family = Json.objectOrEmpty(item.get("family"));
                if (!family.isEmpty()) description += " " + Json.string(family.get("note"));
            } else {
                description = hint.isEmpty() ? t("report.remediation.noCandidate", "Pas de candidat disponible dans les fiches OSV") : hint;
                if (!common.isBlank()) description += t("report.remediation.common", " ; premier seuil commun OSV à contrôler : {0} (non validé)", common);
                else if (!Json.string(item.get("targetNote")).isBlank()) description += t("report.semicolon", " ; ") + Json.string(item.get("targetNote"));
            }
            b.append("<tr><td>").append(escape(Json.string(item.get("component"))))
                    .append("<small>@ ").append(escape(Json.string(item.get("currentVersion")))).append("</small></td>")
                    .append("<td>").append(item.get("advisoryCount")).append("</td>")
                    .append("<td>").append(escape(Json.string(item.get("priority")))).append("</td>")
                    .append("<td>").append(escape(description)).append("</td>")
                    .append(t("report.remediation.untested", "<td>NON TESTÉ / ")).append(escape(Json.string(item.get("evidenceStatus")))).append("</td></tr>");
        }
        if (remediationPlans.isEmpty()) b.append(t("report.remediation.none", "<tr><td colspan='5'>Aucun plan calculable à partir de ce scan (contrôler le statut OSV).</td></tr>"));
        b.append(t("report.remediation.protocol", "</tbody></table><p>Protocole avant déploiement : dependency:tree → validation de la cible contre OSV ")
                + t("report.remediation.protocol2", "→ branche de changement → compilation et tests → nouveau SBOM → rescan → revue humaine.</p>"));
        b.append(t("report.limits.title", "<h2>Limites et hypothèses</h2>"));
        for (String warning : scan.warnings()) b.append("<div class='notice'>").append(stored(warning, marked)).append("</div>");
        if (marked[0]) b.append("<div class='notice'>").append(t("report.original.note",
                "Les passages soulignés en pointillé sont repris tels qu'ils ont été enregistrés par l'analyse (texte d'origine, non traduit).")).append("</div>");
        b.append(t("report.limits.triage", "<div class='notice'>Les étiquettes P0–P3 découlent d'une sévérité déclarée ou d'un score de BASE CVSS v3 calculé depuis un vecteur OSV complet. Elles ne mesurent pas l'exploitabilité ni le risque propre à votre application. Les avis UNKNOWN / NONE, fiches retirées et métadonnées manquantes doivent être examinés. Une version 'fixed' citée par OSV reste un candidat à tester ; ce document n'est ni un pentest ni une attestation réglementaire.</div>"))
                .append(t("report.advisories.header", "<h2>Avis de sécurité — pistes de correction</h2><table><thead><tr><th>OSV / CVE</th><th>Dépendance</th><th>Source / priorité</th><th>Versions 'fixed' citées</th><th>Résumé source</th></tr></thead><tbody>"));
        scan.vulnerabilities().stream().sorted(KevPriority.exploitOrder(scan.kevEvidence(), scan.epssEvidence(), Comparator.comparingInt((Vulnerability v) -> order(v.triage())).thenComparing(Vulnerability::component))).forEach(v -> {
            b.append("<tr><td>").append(escape(v.id()));
            if (!kevCve(v, scan).isBlank())
                b.append(t("report.advisory.kev", "<small class='kev'>CISA KEV · Exploitation observée : "))
                        .append(escape(kevCve(v, scan))).append("</small>");
            if (!v.aliases().isEmpty()) b.append("<small>").append(escape(String.join(", ", v.aliases()))).append("</small>");
            b.append("</td><td>").append(escape(v.component())).append("<small>@ ").append(escape(v.version())).append("</small></td>")
                    .append("<td class='priority'>").append(escape(v.severity())).append(" / ").append(escape(v.triage()))
                    .append("<small>").append(stored(v.severitySource(), marked)).append("</small>");
            KevPriority.epss(v, scan.epssEvidence()).ifPresent(score ->
                    b.append(t("report.advisory.epss", "<small>EPSS : {0} · percentile {1}</small>", percent(score.epss()), percent(score.percentile()))));
            CvssV3.assess(v.cvssVector()).ifPresent(cvss ->
                    b.append(t("report.advisory.cvss", "<small>Base CVSS v{0} : {1}/10 (calculée depuis le vecteur OSV, pas un score de risque)</small>",
                            escape(cvss.version()), cvss.base())));
            b.append("</td>")
                    .append("<td>").append(v.fixedVersions().isEmpty() ? t("report.advisory.noFix", "À déterminer") : escape(String.join(", ", v.fixedVersions()))).append("</td>")
                    .append("<td>").append(escape(v.summary().isBlank() ? t("report.advisory.noSummary", "Fiche source à consulter") : v.summary())).append("</td></tr>");
        });
        if (scan.vulnerabilities().isEmpty()) b.append(t("report.advisories.none", "<tr><td colspan='5'>Aucun avis répertorié dans le périmètre interrogé (vérifier le statut ci-dessus).</td></tr>"));
        b.append(t("report.graph.title", "</tbody></table><h2>Graphe de dependances Maven (declarations CycloneDX)</h2>"));
        var graph = DependencyGraph.forScan(scan);
        var counts = Json.object(graph.get("summary"));
        b.append(t("report.graph.summary", "<div class='notice'>Statut : {0} — directes : {1} ; transitives : {2} ; non classees : {3} ; references inconnues : {4}. "
                        + "Le classement provient uniquement des relations declarees dans le SBOM, pas d'une resolution Maven ou d'une analyse d'execution.</div>",
                escape(Json.string(graph.get("status"))), counts.get("directDependencies"), counts.get("transitiveDependencies"),
                counts.get("unclassifiedComponents"), counts.get("unresolvedRefs")));
        for (Object warning : Json.arrayOrEmpty(graph.get("warnings")))
            b.append("<div class='notice'>").append(escape(Json.string(warning))).append("</div>");
        var variants = Json.arrayOrEmpty(graph.get("versionVariants"));
        if (!variants.isEmpty()) b.append(t("report.graph.variants", "<h3>Versions multiples dans l'inventaire (conflit Maven non demontre)</h3><ul>"));
        for (Object raw : variants) {
            var v = Json.object(raw);
            b.append("<li>").append(escape(Json.string(v.get("component"))))
                    .append(t("report.colon", " : ")).append(escape(String.join(", ", Json.arrayOrEmpty(v.get("versions")).stream().map(Json::string).toList())))
                    .append("</li>");
        }
        if (!variants.isEmpty()) b.append("</ul>");
        var graphComponents = Json.arrayOrEmpty(graph.get("components"));
        b.append(t("report.graph.header", "<table><thead><tr><th>Composant</th><th>Version</th><th>Classement</th><th>Depend de / chemin exemple</th></tr></thead><tbody>"));
        for (Object raw : graphComponents.stream().limit(150).toList()) {
            var item = Json.object(raw);
            b.append("<tr><td>").append(escape(Json.string(item.get("component"))))
                    .append("</td><td>").append(escape(Json.string(item.get("version"))))
                    .append("</td><td>").append(escape(Json.string(item.get("classification"))))
                    .append("</td><td>")
                    .append(escape(String.join(" → ", Json.arrayOrEmpty(item.get("examplePath")).stream().map(Json::string).toList())))
                    .append("</td></tr>");
        }
        if (graphComponents.isEmpty()) b.append(t("report.graph.none", "<tr><td colspan='4'>Graphe non disponible dans ce rapport.</td></tr>"));
        b.append("</tbody></table>");
        if (graphComponents.size() > 150) b.append(t("report.graph.limit", "<p class='notice'>Affichage limite a 150 composants. Utiliser l'export CSV complet depuis l'application.</p>"));
        b.append(t("report.inventory.header", "</tbody></table><h2>Inventaire des composants</h2><table><thead><tr><th>Groupe</th><th>Artefact</th><th>Version</th></tr></thead><tbody>"));
        for (Component c : scan.components()) b.append("<tr><td>").append(escape(c.group())).append("</td><td>")
                .append(escape(c.name())).append("</td><td>").append(escape(c.version())).append("</td></tr>");
        b.append(t("report.footer", "</tbody></table><p class='muted'>LegacyGuard · Rapport HTML autonome imprimable en PDF · Les informations OSV peuvent évoluer après le scan.</p></body></html>"));
        return b.toString();
    }
    private static int order(String triage) { return switch (triage) { case "P0" -> 0; case "P1" -> 1; case "P2" -> 2; case "P3" -> 3; default -> 4; }; }
    private static String nonBlank(String value) { return value.isBlank() ? t("report.notIdentified", "Non identifié dans le SBOM") : value; }
}
