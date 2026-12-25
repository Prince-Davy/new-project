package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Executive summary document (3.0, PR 2): a standalone A4 HTML page in French or English, printable to PDF from the
 * browser, rendered from {@link ExecutiveSummary#forScan}. Self-contained: inline styles, no script, no font, image
 * or link to load. Page 1 is for the decision; page 2 for the technical team. Every unknown, bounded projection,
 * inconsistency and missing proof is written out; a missing value is never shown as zero.
 */
public final class ExecutiveSummaryHtml {
    private ExecutiveSummaryHtml() {}

    // ---------------------------------------------------------------------------------------------------------
    // Texts: one French and one English entry per key. Placeholders are {name}.

    private static final Map<String, String[]> T = new LinkedHashMap<>();
    private static void label(String key, String fr, String en) { T.put(key, new String[] {fr, en}); }
    static {
        label("title", "Synthèse dirigeant", "Executive summary");
        label("ref", "Analyse du {date} · identifiant {id}", "Scan of {date} · identifier {id}");
        label("state.COMPLETE", "COUVERTURE OSV COMPLÈTE", "COMPLETE OSV COVERAGE");
        label("state.PARTIAL", "COUVERTURE OSV PARTIELLE", "PARTIAL OSV COVERAGE");
        label("state.UNVERIFIED", "VULNÉRABILITÉS NON VÉRIFIÉES", "VULNERABILITIES NOT VERIFIED");
        label("state.UNMEASURED", "COUVERTURE NON MESURÉE", "COVERAGE NOT MEASURED");
        label("line.counted", "{q} / {inv} composants interrogés", "{q} / {inv} components queried");
        label("line.complete", "{q} / {inv} composants interrogés, sans erreur OSV.", "{q} / {inv} components queried, no OSV error.");
        label("line.cause", "{counters} · {cause}.", "{counters} · {cause}.");
        label("line.noLookup", "Recherche OSV non effectuée · {cause}.", "No OSV lookup · {cause}.");
        label("line.only", "{cause}.", "{cause}.");
        label("cause.MEASUREMENT_ABSENT", "analyse antérieure à la mesure de couverture", "scan predates coverage measurement");
        label("cause.OFFLINE", "analyse hors ligne", "offline scan");
        label("cause.OSV_UNREACHABLE", "OSV inaccessible ou réponse invalide", "OSV unreachable or invalid response");
        label("cause.INVENTORY_NOT_QUERYABLE", "inventaire non interrogeable (coordonnées, version ou écosystème)", "inventory not queryable (coordinates, version or ecosystem)");
        label("cause.QUERY_LIMIT", "limite de requêtes atteinte", "query limit reached");
        label("cause.OSV_RESPONSE_INCOMPLETE", "réponse OSV incomplète ou erreur d’enrichissement", "incomplete OSV response or enrichment error");
        label("cause.INVENTORY_MISMATCH", "compteurs de couverture incohérents avec l’inventaire", "coverage counters inconsistent with the inventory");
        label("cause.MULTIPLE", "plusieurs causes", "several causes");
        label("cause.MULTIPLE.list", "plusieurs causes : {list}", "several causes: {list}");
        label("cause.UNAVAILABLE", "motif indisponible", "reason unavailable");
        label("cause.NONE", "aucune", "none");
        label("demo", "DÉMONSTRATION SIMULÉE — {note}", "SIMULATED DEMONSTRATION — {note}");

        label("brief", "En bref", "In brief");
        label("b.completeNone", "OSV a répondu pour les {q} composants de l’inventaire : aucun avis connu à cette date. Cela ne garantit pas l’absence de vulnérabilité, ni aujourd’hui hors base OSV, ni demain.",
                "OSV answered for all {q} inventory components: no known advisory at this date. This does not guarantee the absence of vulnerabilities, neither today outside the OSV database nor tomorrow.");
        label("b.complete", "OSV a répondu pour les {q} composants de l’inventaire : {distinct} avis distincts touchent {comp} composants ({occ} occurrences), dont {crit} critiques.",
                "OSV answered for all {q} inventory components: {distinct} distinct advisories affect {comp} components ({occ} occurrences), {crit} of them critical.");
        label("b.partial", "OSV n’a vérifié que {q} composants sur {inv} ({cause}). Sur ce périmètre, au moins {distinct} avis distincts touchent {comp} composants ({occ} occurrences).",
                "OSV verified only {q} of {inv} components ({cause}). Within that scope, at least {distinct} distinct advisories affect {comp} components ({occ} occurrences).");
        label("b.partialAll", "OSV a été interrogé pour les {inv} composants, mais sa réponse est incomplète ({cause}). Au moins {distinct} avis distincts touchent {comp} composants ({occ} occurrences).",
                "OSV was queried for all {inv} components, but its response is incomplete ({cause}). At least {distinct} distinct advisories affect {comp} components ({occ} occurrences).");
        label("b.unmeasured", "La couverture OSV de cette analyse n’est pas mesurable ({cause}). Elle enregistre au moins {distinct} avis distincts sur {comp} composants ; la part réellement vérifiée de l’inventaire est inconnue.",
                "The OSV coverage of this scan cannot be measured ({cause}). It records at least {distinct} distinct advisories on {comp} components; the share of the inventory actually verified is unknown.");
        label("b.unverified1", "L’inventaire contient {inv} composants{stack}. Aucun n’a été comparé aux bases de vulnérabilités : {cause}.",
                "The inventory contains {inv} components{stack}. None was compared with vulnerability databases: {cause}.");
        label("b.unverified2", "L’absence d’avis ne signifie pas l’absence de failles : aucun niveau de risque ne peut être donné.",
                "No advisories does not mean no vulnerabilities: no risk level can be given.");
        label("b.kev", "{n} CVE du catalogue CISA KEV, donc exploitées dans la nature, touchent {comps} : c’est la priorité.",
                "{n} CVEs from the CISA KEV catalogue, hence exploited in the wild, affect {comps}: this is the priority.");
        label("b.kevMin", "Au moins {n} CVE du catalogue CISA KEV touchent {comps}.", "At least {n} CVEs from the CISA KEV catalogue affect {comps}.");
        label("b.kevNone", "Aucune des CVE relevées ne figure au catalogue CISA KEV du {date}.", "None of the CVEs found is in the CISA KEV catalogue of {date}.");
        label("b.kevNa", "Le catalogue CISA KEV était indisponible : l’exploitation connue n’a pas été évaluée.",
                "The CISA KEV catalogue was unavailable: known exploitation was not assessed.");
        label("b.candidate", "Selon une projection bornée, un bloc candidat sans version majeure laisserait {b} avis distincts, dont {new} nouveau(x) apporté(s) par les versions cibles. Il reste à tester sur une branche dédiée.",
                "A bounded projection suggests that a candidate block without a major version would leave {b} distinct advisories, {new} of them new ones brought by target versions. It still has to be tested on a dedicated branch.");
        label("b.withheld", "La projection du bloc candidat est incohérente avec son plan de correction : aucun chiffre n’est donné.",
                "The candidate block projection is inconsistent with its remediation plan: no figure is given.");
        label("b.rerun", "Aucune trajectoire globale n’est calculée tant que la couverture n’est pas complète : relancer l’analyse est la première décision.",
                "No overall path is computed while coverage is incomplete: re-running the scan is the first decision.");

        label("risks", "Risques prioritaires", "Priority risks");
        label("measuredOn", "mesuré le {date}", "measured on {date}");
        label("notMeasured", "non mesuré", "not measured");
        label("atLeast", "au moins ", "at least ");
        label("tile.kev", "CISA KEV (exploitées)", "CISA KEV (exploited)");
        label("tile.kevSub", "CVE distinctes · {n} composants · {o} occ.", "distinct CVEs · {n} components · {o} occ.");
        label("tile.kevZero", "aucune correspondance dans le catalogue du {date}", "no match in the {date} catalogue");
        label("tile.kevZeroMin", "aucune sur le périmètre vérifié", "none within the verified scope");
        label("tile.critical", "Critiques", "Critical");
        label("tile.high", "Élevées", "High");
        label("tile.distOcc", "avis distincts · {o} occ.", "distinct advisories · {o} occ.");
        label("tile.epss", "EPSS ≥ 10 % hors KEV", "EPSS ≥ 10% outside KEV");
        label("tile.epssSub", "avis distincts", "distinct advisories");
        label("tile.epssAll", "EPSS ≥ 10 % tous avis", "EPSS ≥ 10% all advisories");
        label("tile.epssAllSub", "avis distincts · exclusion KEV non évaluée", "distinct advisories · KEV exclusion not assessed");
        label("tile.epssUnscored", " · {u} sans score EPSS", " · {u} without EPSS score");
        label("tile.notVerified", "non vérifié", "not verified");
        label("tile.kevNa", "non évalué : catalogue indisponible", "not assessed: catalogue unavailable");
        label("tile.epssNa", "non évalué : scores indisponibles", "not assessed: scores unavailable");

        label("coverage", "Couverture de l’analyse", "Scan coverage");
        label("cov.queried", "Composants interrogés", "Components queried");
        label("cov.queriedValue", "{q} / {inv} composants de l’inventaire", "{q} / {inv} inventory components");
        label("cov.inconsistent", "inconnu : compteurs annoncés {aq} / {at} pour un inventaire de {inv}", "unknown: announced counters {aq} / {at} for an inventory of {inv}");
        label("cov.unmeasured", "non mesuré ({inv} composants dans l’inventaire)", "not measured ({inv} components in the inventory)");
        label("cov.cause", "Cause", "Cause");
        label("cov.inventory", "Inventaire", "Inventory");
        label("cov.inventoryValue", "SBOM importé · Spring Boot : {boot} · Java : {java}", "imported SBOM · Spring Boot: {boot} · Java: {java}");
        label("cov.catalogues", "Catalogues", "Catalogues");
        label("cov.cataloguesValue", "CISA KEV : {kev} · EPSS : {epss}", "CISA KEV: {kev} · EPSS: {epss}");
        label("unavailable", "indisponible", "unavailable");
        label("unknownValue", "non identifiée", "not identified");

        label("decisions", "Décisions recommandées", "Recommended decisions");
        label("d.none", "Aucune décision de correction issue de cette analyse. Relancer l’analyse à chaque évolution des dépendances ou des catalogues.",
                "No remediation decision arises from this analysis. Run the analysis again whenever the dependencies or the catalogues change.");
        label("comps.none", "Aucun composant concerné par un avis connu à la date de l’analyse.", "No component affected by a known advisory at the date of the analysis.");
        label("d.head", "Décision|Effet attendu|Validation", "Decision|Expected effect|Validation");
        label("d.RERUN_AFTER_CAUSE", "Relancer l’analyse après avoir traité la cause : {cause}.|Immédiat|Couverture complète, chiffres exploitables|Couverture {inv} / {inv}, sans erreur OSV",
                "Re-run the scan after addressing the cause: {cause}.|Now|Full coverage, usable figures|Coverage {inv} / {inv}, no OSV error");
        label("d.CHECK_KEV_EXPOSURE", "Vérifier l’exposition des composants KEV ({comps}) ; si elle est confirmée, la réduire sans attendre la mise à jour.|Immédiat|Exposition établie ; effet non chiffré|Équipe sécurité et exploitation",
                "Check the exposure of the KEV components ({comps}); if confirmed, reduce it without waiting for the update.|Now|Exposure established; effect not quantified|Security and operations team");
        label("d.INVESTIGATE_PLAN_INCONSISTENCY", "Faire examiner l’incohérence entre cette synthèse et le plan de correction avant toute décision chiffrée.|Avant décision|Aucun chiffre publié pour la trajectoire concernée|Équipe technique",
                "Have the inconsistency between this summary and the remediation plan reviewed before any quantified decision.|Before deciding|No figure published for the path concerned|Technical team");
        label("d.TEST_CANDIDATE_BLOCK_ON_BRANCH", "Évaluer et tester le bloc candidat sur une branche dédiée : Spring Boot {cur} → {par} et {n} surcharges, sans version majeure.|Immédiat|Projection bornée : {b} avis restants, dont {new} nouveau(x) et {c} critiques ; {kev}|Compilation, tests, nouvelle analyse comparable",
                "Assess and test the candidate block on a dedicated branch: Spring Boot {cur} → {par} and {n} overrides, no major version.|Now|Bounded projection: {b} advisories left, {new} new and {c} critical; {kev}|Build, tests, comparable new scan");
        label("d.TEST_OVERRIDES_ONLY", "Évaluer et tester le bloc candidat sur une branche dédiée : {n} surcharges de versions, {parent}, sans version majeure.|Immédiat|Projection bornée : {b} avis restants, dont {new} nouveau(x) et {c} critiques ; {kev}|Compilation, tests, nouvelle analyse comparable",
                "Assess and test the candidate block on a dedicated branch: {n} version overrides, {parent}, no major version.|Now|Bounded projection: {b} advisories left, {new} new and {c} critical; {kev}|Build, tests, comparable new scan");
        label("parent.keep", "parent Spring Boot {cur} inchangé", "Spring Boot parent {cur} unchanged");
        label("parent.none", "sans parent Spring Boot identifié ni changement de parent", "no Spring Boot parent identified and no parent change");
        label("d.PLAN_MAJOR_MIGRATION", "Planifier la migration vers Spring Boot {v} (version majeure).|À planifier|Projection bornée : {r} avis restants, dont {c} critiques{outside} ; dépendances entrantes non évaluées|Projet de migration dédié",
                "Plan the migration to Spring Boot {v} (major version).|To plan|Bounded projection: {r} advisories left, {c} critical{outside}; incoming dependencies not assessed|Dedicated migration project");
        label("d.outside", ", sur des dépendances hors BOM ({names})", ", on dependencies outside the BOM ({names})");
        label("kev.left", "{kl} des {k} CVE KEV identifiées subsisteraient", "{kl} of the {k} identified KEV CVEs would remain");
        label("kev.inconclusive", " ; KEV des nouveaux avis non évalué", "; KEV status of new advisories not assessed");
        label("kev.na", "KEV non évalué", "KEV not assessed");
        label("others", " et {n} autres, listés en page 2", " and {n} more, listed on page 2");

        label("proof", "Preuve de correction", "Proof of remediation");
        label("proof.rescan", "Nouvelle analyse comparable", "Comparable new scan");
        label("proof.build", "Compilation", "Build");
        label("proof.tests", "Tests applicatifs", "Application tests");
        label("proof.COMPARABLE_RESCAN_NOT_DOCUMENTED", "non documentée", "not documented");
        label("proof.NOT_VERIFIED.build", "non vérifiée", "not verified");
        label("proof.NOT_VERIFIED.tests", "non vérifiés", "not verified");
        label("proof.note", "Trois constats indépendants : un avis absent d’une nouvelle analyse ne prouve pas seul une correction.",
                "Three independent findings: an advisory missing from a new scan does not alone prove a fix.");

        label("limits", "Limites", "Limits");
        label("l.projection", "Les effets attendus sont des projections bornées par les avis OSV déjà relevés sur les versions cibles ; compatibilité non testée.",
                "Expected effects are projections bounded by the OSV advisories already recorded on target versions; compatibility not tested.");
        label("l.scope", "Non couvert : code applicatif, configuration, environnement d’exécution. L’exhaustivité de l’inventaire SBOM n’est pas garantie.",
                "Not covered: application code, configuration, runtime environment. SBOM inventory completeness is not guaranteed.");

        label("p2", "Détail pour l’équipe technique", "Details for the technical team");
        label("paths", "Trajectoires de correction", "Remediation paths");
        label("paths.head", "Option|Montée|Restants|dont nouveaux|Critiques|Gravité inconnue|KEV identifiées restantes|Limites de la projection",
                "Option|Change|Left|of which new|Critical|Unknown severity|Identified KEV left|Projection limits");
        label("path.boot", "Spring Boot {v} seul", "Spring Boot {v} alone");
        label("path.compatible", "Bloc candidat compatible (Spring Boot {par})", "Compatible candidate block (Spring Boot {par})");
        label("path.compatibleOverrides", "Bloc candidat compatible (surcharges seules)", "Compatible candidate block (overrides only)");
        label("path.extended", "Bloc étendu, à tester", "Extended block, to test");
        label("change.PATCH", "correctifs", "patches");
        label("change.MINOR", "mineure", "minor");
        label("change.MAJOR", "majeure", "major");
        label("change.NONE", "—", "—");
        label("path.withheld", "retenue : incohérente avec son plan, aucun chiffre publié", "withheld: inconsistent with its plan, no figure published");
        label("lim.unprobed", "{n} cibles sur {m} non interrogées", "{n} of {m} targets not queried");
        label("lim.INCOMPLETE", "dépendances entrantes incomplètes", "incoming dependencies incomplete");
        label("lim.NOT_ASSESSED", "dépendances entrantes non évaluées", "incoming dependencies not assessed");
        label("lim.unqualified", "{n} avis de gravité inconnue", "{n} advisories of unknown severity");
        label("lim.kev", "KEV non concluant", "KEV inconclusive");
        label("paths.note", "Projections bornées, pas des résultats : « 0 CVE KEV identifiée restante » ne signifie pas « 0 vulnérabilité future ». Les CVE des nouveaux avis n’ont pas été comparées au catalogue KEV.",
                "Bounded projections, not results: \u201c0 identified KEV CVE left\u201d does not mean \u201c0 future vulnerability\u201d. The CVEs of new advisories were not compared with the KEV catalogue.");
        label("paths.hidden.COVERAGE_PARTIAL", "Non calculées : la couverture est partielle. Une projection sur un périmètre partiel sous-estimerait les avis restants et les failles KEV.",
                "Not computed: coverage is partial. A projection on a partial scope would understate the remaining advisories and KEV entries.");
        label("paths.hidden.NO_ADVISORY", "Aucune trajectoire à projeter : aucun avis connu sur les composants interrogés à la date de l’analyse.",
                "No path to project: no known advisory on the queried components at the date of the analysis.");
        label("paths.hidden.NO_PLAN", "Aucune trajectoire calculée : le plan ne propose pas de montée de version comparable pour ces composants.",
                "No path computed: the plan offers no comparable upgrade for these components.");
        label("paths.hidden.COVERAGE_UNMEASURED", "Non calculées : la couverture n’est pas mesurable. Les avis restants et les failles KEV ne peuvent pas être bornés.",
                "Not computed: coverage cannot be measured. Remaining advisories and KEV entries cannot be bounded.");
        label("kevNa", "non évalué", "not assessed");

        label("comps", "Composants prioritaires", "Priority components");
        label("comps.head", "Coordonnées|Version|Avis distincts (occ.)|Gravité max|KEV|Cible compatible|Restants (ce composant)",
                "Coordinates|Version|Distinct advisories (occ.)|Max severity|KEV|Compatible target|Left (this component)");
        label("sev.CRITICAL", "critique", "critical");
        label("sev.HIGH", "élevée", "high");
        label("sev.MEDIUM", "moyenne", "medium");
        label("sev.LOW", "faible", "low");
        label("sev.UNKNOWN", "inconnue", "unknown");
        label("yes", "oui", "yes");
        label("no", "non", "no");
        label("unknown", "inconnu", "unknown");
        label("none", "aucune", "none");
        label("targetUnverified", "cible non interrogée", "target not queried");

        label("gaps", "Composants non vérifiés", "Unverified components");
        label("gaps.line", "{n} entrées d’inventaire : {reasons}.", "{n} inventory entries: {reasons}.");
        label("gaps.names", "Exemples : {names}{more}.", "Examples: {names}{more}.");
        label("gaps.more", " et {n} autres (export …-osv-gaps.csv)", " and {n} more (…-osv-gaps.csv export)");
        label("reason.OSV_REQUEST_FAILED", "requête OSV en échec", "OSV request failed");
        label("reason.OSV_INVALID_RESPONSE", "réponse OSV invalide", "invalid OSV response");
        label("reason.NOT_ATTEMPTED_AFTER_FAILURE", "non tenté après échec", "not attempted after failure");
        label("reason.OSV_PAGINATION_LIMIT", "pagination OSV limitée", "OSV pagination limited");
        label("reason.MISSING_COORDINATES", "coordonnées incomplètes", "incomplete coordinates");
        label("reason.MISSING_VERSION", "version absente", "missing version");
        label("reason.UNSUPPORTED_ECOSYSTEM", "écosystème non pris en charge", "unsupported ecosystem");
        label("reason.QUERY_LIMIT", "limite de requêtes", "query limit");
        label("reason.NOT_REQUESTED", "non demandé (hors ligne)", "not requested (offline)");

        label("vocab", "Vocabulaire", "Vocabulary");
        label("v.1", "Avis distinct|un identifiant OSV, compté une fois même s’il touche plusieurs composants.", "Distinct advisory|one OSV identifier, counted once even when it affects several components.");
        label("v.2", "Occurrence|un identifiant OSV sur une coordonnée et une version ; les doublons sont fusionnés.", "Occurrence|one OSV identifier on one coordinate and version; duplicates are merged.");
        label("v.3", "Mesuré / projection|mesuré : résultat OSV sur les versions installées ; projection bornée : calcul sur des versions cibles non installées, limité aux avis déjà relevés.",
                "Measured / projection|measured: OSV result on installed versions; bounded projection: computed on target versions that are not installed, limited to advisories already recorded.");
        label("v.4", "Cible compatible|version de la ligne actuelle identifiée par LegacyGuard ; non installée.", "Compatible target|version of the current line identified by LegacyGuard; not installed.");
        label("v.5", "Gravité|déclarée par la source ou calculée depuis un vecteur CVSS v3 de base ; ne mesure pas l’exploitabilité dans votre contexte.",
                "Severity|declared by the source or computed from a base CVSS v3 vector; does not measure exploitability in your context.");
        label("v.6", "Preuve de correction|trois constats séparés : nouvelle analyse comparable, compilation, tests applicatifs.",
                "Proof of remediation|three separate findings: comparable new scan, build, application tests.");
        label("annex", "Pour aller plus loin", "Further reading");
        label("annex.1", "Rapport technique complet (HTML/PDF) : priorités, plan de migration, correctifs prêts à copier, avis détaillés.",
                "Full technical report (HTML/PDF): priorities, migration plan, ready-to-copy fixes, detailed advisories.");
        label("annex.2", "4 exports CSV : …-vulnerabilities.csv · …-remediations.csv · …-dependencies.csv · …-osv-gaps.csv",
                "4 CSV exports: …-vulnerabilities.csv · …-remediations.csv · …-dependencies.csv · …-osv-gaps.csv");
        label("footer", "LegacyGuard · synthèse dirigeant · analyse {id}", "LegacyGuard · executive summary · scan {id}");
        label("page", "page ", "page ");
        label("and", " et ", " and ");
    }

    /** Every key exists in French and English. */
    static Map<String, String[]> catalogue() { return T; }

    private static String tr(ReportLanguage lang, String key, Object... args) {
        String[] pair = T.get(key);
        if (pair == null) throw new IllegalStateException("missing text " + key);
        String out = pair[lang == ReportLanguage.EN ? 1 : 0];
        // Every placeholder of the template must be given (checked on the template, never on the values).
        var m = java.util.regex.Pattern.compile("\\{([a-zA-Z]+)}").matcher(out);
        java.util.Set<String> given = new java.util.HashSet<>();
        for (int i = 0; i + 1 < args.length; i += 2) given.add(String.valueOf(args[i]));
        while (m.find()) if (!given.contains(m.group(1))) throw new IllegalStateException("unfilled placeholder {" + m.group(1) + "} in " + key);
        StringBuilder b = new StringBuilder();
        m.reset();
        int last = 0;
        while (m.find()) {
            b.append(out, last, m.start());
            for (int i = 0; i + 1 < args.length; i += 2) if (m.group(1).equals(args[i])) { b.append(args[i + 1]); break; }
            last = m.end();
        }
        return b.append(out.substring(last)).toString();
    }

    private static String e(Object text) { return HtmlReport.escape(String.valueOf(text)); }

    // ---------------------------------------------------------------------------------------------------------

    static final String CSS = ""
            + "@page{size:A4;margin:15mm 12mm 16mm;"
            + "@bottom-left{content:\"%FOOT%\";font:7.5pt 'DejaVu Sans',sans-serif;color:#4a5a73}"
            + "@bottom-right{content:\"%PAGE%\" counter(page) \" / \" counter(pages);font:7.5pt 'DejaVu Sans',sans-serif;color:#4a5a73}}"
            + "*{box-sizing:border-box}body{font-family:'DejaVu Sans','Noto Sans',Arial,sans-serif;color:#192338;margin:0;font-size:10pt;line-height:1.35}"
            + "@media screen{body{max-width:186mm;margin:8mm auto;padding:0 4mm}}"
            + "h1{font-size:15pt;margin:0;overflow-wrap:anywhere}h2{font-size:11pt;margin:3mm 0 1.2mm;padding-bottom:1mm;border-bottom:1px solid #c9d2e0}"
            + ".head{display:flex;justify-content:space-between;align-items:flex-start;gap:6mm}.head>div:first-child{min-width:0}"
            + ".ref{color:#4a5a73;font-size:9pt;margin-top:1mm}"
            + ".badge{border:2px solid;border-radius:2mm;padding:1.2mm 2.5mm;font-weight:700;font-size:9.5pt;text-align:center;width:60mm;flex:none}"
            + ".badge small{display:block;font-weight:400;font-size:8.5pt}"
            + ".COMPLETE{border-color:#192338;color:#192338}.PARTIAL,.UNMEASURED{border-color:#8a4b00;color:#6e3900;background:#fff4e5}"
            + ".UNVERIFIED{border-color:#9b1c1c;color:#8f1a1a;background:#fdecec}"
            + ".demo{margin:1mm 0 0;padding:.6mm 2mm;border:1.5px dashed #5b2a86;color:#4b2370;font-weight:700;font-size:8.5pt;display:inline-block}"
            + ".brief p{margin:0 0 1.1mm;font-size:9.8pt}"
            + ".tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:2.5mm}"
            + ".tile{border:1px solid #c9d2e0;border-radius:1.5mm;padding:1.5mm 2mm}"
            + ".tile b{display:block;font-size:13pt;line-height:1.15}.tile span{display:block;font-size:8.5pt;color:#4a5a73}"
            + ".tile.kev{border-left:4px solid #9b1c1c}.tile .t{font-size:9pt;font-weight:700;color:#192338}"
            + ".muted{color:#4a5a73;font-size:8.6pt}"
            + "table{border-collapse:collapse;width:100%;font-size:9pt}th,td{border-bottom:1px solid #dde3ec;padding:1mm 1.5mm;text-align:left;vertical-align:top}"
            + "th{background:#eef2f7;font-weight:700}td.n{text-align:right;white-space:nowrap}th.n{text-align:right}"
            + ".cov td{padding:.6mm 1.5mm}.cov td:first-child{width:42mm;color:#4a5a73}"
            + ".dec{font-size:8.8pt}.dec td:first-child{width:4mm;font-weight:700}.dec td:nth-child(2){width:46%}.dec td:nth-child(3){width:36%}"
            + ".proof td{text-align:center}"
            + "ul.lim{margin:0;padding-left:4.5mm;font-size:8.8pt;color:#33425a}ul.lim li{margin-bottom:.6mm}"
            + ".page2{break-before:page}.page2 h2{margin:3mm 0 1.2mm}.page2 table{font-size:8.3pt}.page2 th,.page2 td{padding:.8mm 1.2mm}"
            + "table.fixed{table-layout:auto}table.fixed th{font-size:8.3pt}td.coord{overflow-wrap:anywhere}td.ver{overflow-wrap:break-word}"
            + ".est{font-style:italic}.vocab td{font-size:8.5pt;padding:.6mm 1.5mm}"
            + "h1.p2{font-size:13pt}";

    public static String render(Scan scan, ReportLanguage lang) { return render(scan, lang, null); }

    /**
     * {@code demonstration} marks a simulated input in the document itself (test fixtures only); the API never sets it.
     */
    static String render(Scan scan, ReportLanguage lang, String demonstration) {
        return render(scan, ExecutiveSummary.forScan(scan), lang, demonstration);
    }

    /** Renders a computed summary (tests may alter it, for instance to withhold a path). */
    @SuppressWarnings("unchecked")
    static String render(Scan scan, Map<String,Object> s, ReportLanguage lang, String demonstration) {
        var cov = (Map<String,Object>) s.get("coverage");
        String state = (String) cov.get("state");
        String cause = cause(lang, cov);
        int inv = (Integer) cov.get("inventory");
        Integer q = (Integer) cov.get("queried");
        var counts = (Map<String,Object>) s.get("counts");
        var kev = (Map<String,Object>) s.get("kev");
        var epss = (Map<String,Object>) s.get("epss");
        var paths = (List<Map<String,Object>>) s.get("paths");
        var decisions = (List<String>) s.get("decisions");
        boolean minimum = !"COMPLETE".equals(state);
        String atLeast = minimum ? tr(lang, "atLeast") : "";
        String date = day(scan.createdAt());
        var overrides = OverrideSnippets.forScan(scan);

        StringBuilder o = new StringBuilder(24_000);
        String foot = tr(lang, "footer", "id", scan.id()).replace("\"", "").replace("\\", "");
        o.append("<!DOCTYPE html><html lang=\"").append(lang.code()).append("\"><head><meta charset=\"utf-8\"><title>")
                .append(e(tr(lang, "title") + " — " + scan.project())).append("</title><style>")
                .append(CSS.replace("%FOOT%", foot).replace("%PAGE%", tr(lang, "page")))
                .append("</style></head><body data-scan-id=\"").append(e(scan.id())).append("\" data-state=\"").append(state).append("\">");

        // Header
        String line;
        if ("COMPLETE".equals(state)) line = tr(lang, "line.complete", "q", q, "inv", inv);
        else if (q != null && "PARTIAL".equals(state)) line = tr(lang, "line.cause", "counters", tr(lang, "line.counted", "q", q, "inv", inv), "cause", cause);
        else if ("UNVERIFIED".equals(state) && q != null && (Boolean) cov.get("countersConsistent") && !"OFFLINE".equals(cov.get("cause")))
            line = tr(lang, "line.cause", "counters", tr(lang, "line.counted", "q", q, "inv", inv), "cause", cause);
        else if ("UNVERIFIED".equals(state)) line = tr(lang, "line.noLookup", "cause", cause);
        else line = tr(lang, "line.only", "cause", cause);
        o.append("<header class=\"head\"><div><h1>").append(e(tr(lang, "title") + " — " + scan.project())).append("</h1><div class=\"ref\">")
                .append(e(tr(lang, "ref", "date", date, "id", shortId(scan.id())))).append("</div>");
        if (demonstration != null)
            o.append("<div class=\"demo\" data-demonstration=\"true\">").append(e(tr(lang, "demo", "note", demonstration))).append("</div>");
        o.append("</div><div class=\"badge ").append(state)
                .append("\" role=\"status\">").append(e(tr(lang, "state." + state))).append("<small>").append(e(line)).append("</small></div></header>");
        // In brief
        o.append("<main><h2>").append(e(tr(lang, "brief"))).append("</h2><div class=\"brief\">");
        Map<String,Object> compatible = path(paths, "compatible");
        if ("UNVERIFIED".equals(state)) {
            String stack = stack(scan, lang);
            o.append(p(tr(lang, "b.unverified1", "inv", inv, "stack", stack, "cause", cause), "measured"));
            o.append("<p><b>").append(e(tr(lang, "b.unverified2"))).append("</b></p>");
        } else {
            var sev = (Map<String, Map<String,Integer>>) counts.get("bySeverity");
            Object[] a = {"q", q, "inv", inv, "distinct", counts.get("distinct"), "comp", counts.get("affectedComponents"),
                    "occ", counts.get("occurrences"), "crit", sev.get("CRITICAL").get("distinct"), "cause", cause};
            String key = switch (state) {
                case "COMPLETE" -> Integer.valueOf(0).equals(counts.get("distinct")) ? "b.completeNone" : "b.complete";
                case "UNMEASURED" -> "b.unmeasured";
                default -> q != null && q == inv ? "b.partialAll" : "b.partial";
            };
            o.append(p(tr(lang, key, a), "measured"));
            o.append(kevSentence(lang, kev, minimum));
            if (!minimum && compatible != null) {
                if ("ESTIMATED".equals(compatible.get("status")))
                    o.append(p(tr(lang, "b.candidate", "b", compatible.get("remaining"), "new", compatible.get("newAdvisories")), "projection"));
                else o.append(p(tr(lang, "b.withheld"), "withheld"));
            } else if (minimum) o.append(p(tr(lang, "b.rerun"), "measured"));
        }
        o.append("</div>");

        // Risks
        o.append("<h2>").append(e(tr(lang, "risks"))).append(" <span class=\"muted\">· ")
                .append(e("UNVERIFIED".equals(state) ? tr(lang, "notMeasured") : tr(lang, "measuredOn", "date", date))).append("</span></h2><div class=\"tiles\">");
        if ("UNVERIFIED".equals(state)) {
            for (String[] t : new String[][] {{"tile.kev", "kev"}, {"tile.critical", "critical"}, {"tile.high", "high"}, {"tile.epss", "epss"}})
                tile(o, tr(lang, t[0]), "—", tr(lang, "tile.notVerified"), t[1], "unknown");
        } else {
            if ("NOT_EVALUATED".equals(kev.get("status"))) tile(o, tr(lang, "tile.kev"), "—", tr(lang, "tile.kevNa"), "kev", "unknown");
            else if ((Integer) kev.get("cves") == 0)
                tile(o, tr(lang, "tile.kev"), "0", minimum ? tr(lang, "tile.kevZeroMin") : tr(lang, "tile.kevZero", "date", day(kev.get("catalogDate"))), "kev", "measured");
            else tile(o, tr(lang, "tile.kev"), atLeast + kev.get("cves"),
                    tr(lang, "tile.kevSub", "n", ((List<?>) kev.get("components")).size(), "o", kev.get("occurrences")), "kev", "measured");
            var sev = (Map<String, Map<String,Integer>>) counts.get("bySeverity");
            tile(o, tr(lang, "tile.critical"), atLeast + sev.get("CRITICAL").get("distinct"), tr(lang, "tile.distOcc", "o", sev.get("CRITICAL").get("occurrences")), "critical", "measured");
            tile(o, tr(lang, "tile.high"), atLeast + sev.get("HIGH").get("distinct"), tr(lang, "tile.distOcc", "o", sev.get("HIGH").get("occurrences")), "high", "measured");
            if ("NOT_EVALUATED".equals(epss.get("status"))) tile(o, tr(lang, "tile.epss"), "—", tr(lang, "tile.epssNa"), "epss", "unknown");
            else {
                int u = (Integer) epss.get("withoutScore");
                boolean all = "NOT_EVALUATED".equals(epss.get("kevExclusion"));
                tile(o, tr(lang, all ? "tile.epssAll" : "tile.epss"), atLeast + epss.get("atOrAboveThreshold"),
                        tr(lang, all ? "tile.epssAllSub" : "tile.epssSub") + (u > 0 ? tr(lang, "tile.epssUnscored", "u", u) : ""), "epss", "measured");
            }
        }
        o.append("</div>");

        // Coverage
        o.append("<h2>").append(e(tr(lang, "coverage"))).append("</h2><table class=\"cov\"><tbody>");
        String queried;
        if (q != null) queried = tr(lang, "cov.queriedValue", "q", q, "inv", inv);
        else if ((Boolean) cov.get("measured")) {
            var ann = (Map<String,Object>) cov.get("announced");
            queried = tr(lang, "cov.inconsistent", "aq", ann.get("queried"), "at", ann.get("total"), "inv", inv);
        } else queried = tr(lang, "cov.unmeasured", "inv", inv);
        row(o, tr(lang, "cov.queried"), queried);
        if (!"COMPLETE".equals(state)) row(o, tr(lang, "cov.cause"), cause);
        row(o, tr(lang, "cov.inventory"), tr(lang, "cov.inventoryValue",
                "boot", blank(scan.springBootVersion(), lang), "java", blank(scan.javaVersion(), lang)));
        row(o, tr(lang, "cov.catalogues"), tr(lang, "cov.cataloguesValue",
                "kev", scan.kevEvidence().available() ? day(scan.kevEvidence().catalogDate()) : tr(lang, "unavailable"),
                "epss", scan.epssEvidence().available() ? day(scan.epssEvidence().scoreDate()) : tr(lang, "unavailable")));
        o.append("</tbody></table>");

        // Decisions
        o.append("<h2>").append(e(tr(lang, "decisions"))).append("</h2>");
        StringBuilder rows = new StringBuilder();
        int n = 0;
        for (String d : decisions) {
            String text = decision(lang, d, s, scan, overrides, cause, inv);
            if (text == null) continue;
            String[] c = text.split("\\|");
            boolean projection = d.equals("TEST_CANDIDATE_BLOCK_ON_BRANCH") || d.equals("PLAN_MAJOR_MIGRATION");
            rows.append("<tr data-decision=\"").append(d).append("\"><td>").append(++n).append("</td><td><b>").append(e(c[1])).append(".</b> ").append(e(c[0]))
                    .append("</td><td").append(projection ? " class=\"est\" data-nature=\"projection\"" : "").append(">").append(e(c[2]))
                    .append("</td><td>").append(e(c[3])).append("</td></tr>");
        }
        if (n == 0) o.append("<p class=\"muted\" data-decisions=\"none\">").append(e(tr(lang, "d.none"))).append("</p>");
        else {
            o.append("<table class=\"dec\"><thead><tr><th scope=\"col\"><span hidden>#</span></th>");
            for (String h : tr(lang, "d.head").split("\\|")) o.append("<th scope=\"col\">").append(e(h)).append("</th>");
            o.append("</tr></thead><tbody>").append(rows).append("</tbody></table>");
        }

        // Proof: its three findings are written on every document, verified or not.
        {
            var proof = (Map<String,Object>) s.get("proof");
            o.append("<h2>").append(e(tr(lang, "proof"))).append("</h2><table class=\"proof\" data-proof=\"").append(e(proof.get("rescan") + " " + proof.get("build") + " " + proof.get("tests")))
                    .append("\"><tbody><tr><td><b>").append(e(tr(lang, "proof.rescan"))).append("</b>").append(lang == ReportLanguage.FR ? " : " : ": ")
                    .append(e(tr(lang, "proof." + proof.get("rescan")))).append("</td><td><b>").append(e(tr(lang, "proof.build"))).append("</b>").append(lang == ReportLanguage.FR ? " : " : ": ")
                    .append(e(tr(lang, "proof." + proof.get("build") + ".build"))).append("</td><td><b>").append(e(tr(lang, "proof.tests"))).append("</b>").append(lang == ReportLanguage.FR ? " : " : ": ")
                    .append(e(tr(lang, "proof." + proof.get("tests") + ".tests"))).append("</td></tr></tbody></table><p class=\"muted\" style=\"margin:.6mm 0 0\">")
                    .append(e(tr(lang, "proof.note"))).append("</p>");
        }
        o.append("<h2>").append(e(tr(lang, "limits"))).append("</h2><ul class=\"lim\">");
        if (!paths.isEmpty()) o.append("<li>").append(e(tr(lang, "l.projection"))).append("</li>");
        o.append("<li data-limit=\"scope\">").append(e(tr(lang, "l.scope"))).append("</li></ul>");

        if (!"UNVERIFIED".equals(state)) pageTwo(o, lang, s, scan, overrides, paths, cov, cause);
        o.append("</main></body></html>");
        return o.toString();
    }

    // ---------------------------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static void pageTwo(StringBuilder o, ReportLanguage lang, Map<String,Object> s, Scan scan, Map<String,Object> overrides,
                                List<Map<String,Object>> paths, Map<String,Object> cov, String cause) {
        o.append("<section class=\"page2\"><h1 class=\"p2\">").append(e(tr(lang, "p2"))).append("</h1><h2>").append(e(tr(lang, "paths"))).append("</h2>");
        if (paths.isEmpty()) {
            String reason = (String) s.get("pathsHiddenReason");
            if (reason == null || reason.isEmpty())
                reason = Integer.valueOf(0).equals(((Map<String,Object>) s.get("counts")).get("distinct")) ? "NO_ADVISORY" : "NO_PLAN";
            o.append("<p class=\"muted\" data-paths=\"hidden\">").append(e(tr(lang, "paths.hidden." + reason))).append("</p>");
        } else {
            o.append("<table class=\"fixed\"><colgroup><col style=\"width:21%\"><col style=\"width:9%\"><col style=\"width:7%\"><col style=\"width:9%\">"
                    + "<col style=\"width:8%\"><col style=\"width:11%\"><col style=\"width:10%\"><col style=\"width:25%\"></colgroup><thead><tr>");
            String[] head = tr(lang, "paths.head").split("\\|");
            for (int i = 0; i < head.length; i++) o.append("<th scope=\"col\"").append(i >= 2 && i <= 6 ? " class=\"n\"" : "").append(">").append(e(head[i])).append("</th>");
            o.append("</tr></thead><tbody>");
            String parent = Json.string(overrides.get("springBootParent"));
            for (var p : paths) {
                String label = Json.string(p.get("path"));
                String name = label.startsWith("spring-boot:") ? tr(lang, "path.boot", "v", label.substring("spring-boot:".length()))
                        : label.equals("compatible") ? (parent.isEmpty() ? tr(lang, "path.compatibleOverrides") : tr(lang, "path.compatible", "par", parent))
                        : tr(lang, "path.extended");
                String change = tr(lang, "change." + (Json.string(p.get("change")).isEmpty() ? "NONE" : p.get("change")));
                o.append("<tr data-path=\"").append(e(label)).append("\" data-nature=\"").append("ESTIMATED".equals(p.get("status")) ? "projection" : "withheld")
                        .append("\"><td>").append(e(name)).append("</td><td>").append(e(change)).append("</td>");
                if (!"ESTIMATED".equals(p.get("status"))) {
                    o.append("<td colspan=\"6\">").append(e(tr(lang, "path.withheld"))).append("</td></tr>");
                    continue;
                }
                var sev = (Map<String,Integer>) p.get("bySeverity");
                var k = (Map<String,Object>) p.get("kev");
                String kevCell = "NOT_EVALUATED".equals(k.get("status")) ? tr(lang, "kevNa") : k.get("identifiedRemaining") + " / " + k.get("identified");
                o.append("<td class=\"n est\">").append(p.get("remaining")).append("</td><td class=\"n est\">").append(p.get("newAdvisories"))
                        .append("</td><td class=\"n est\">").append(sev.get("CRITICAL")).append("</td><td class=\"n est\">").append(sev.get("UNKNOWN"))
                        .append("</td><td class=\"n est\">").append(e(kevCell)).append("</td><td>").append(e(limits(lang, p))).append("</td></tr>");
            }
            o.append("</tbody></table><p class=\"muted\" data-paths=\"note\">").append(e(tr(lang, "paths.note"))).append("</p>");
        }

        // Priority components
        var priority = (List<Map<String,Object>>) s.get("priorityComponents");
        o.append("<h2>").append(e(tr(lang, "comps"))).append("</h2>");
        if (priority.isEmpty()) o.append("<p class=\"muted\" data-components=\"none\">").append(e(tr(lang, "comps.none"))).append("</p>");
        else {
        o.append("<table class=\"fixed\"><colgroup><col style=\"width:29%\"><col style=\"width:16%\">"
                + "<col style=\"width:11%\"><col style=\"width:9%\"><col style=\"width:7%\"><col style=\"width:16%\"><col style=\"width:12%\"></colgroup><thead><tr>");
        String[] head = tr(lang, "comps.head").split("\\|");
        for (int i = 0; i < head.length; i++) o.append("<th scope=\"col\"").append(i == 2 || i == 6 ? " class=\"n\"" : "").append(">").append(e(head[i])).append("</th>");
        o.append("</tr></thead><tbody>");
        for (var r : priority) {
            Object kevFlag = r.get("kev");
            String kevText = kevFlag == null ? tr(lang, "unknown") : (Boolean) kevFlag ? tr(lang, "yes") : tr(lang, "no");
            String target = Json.string(r.get("compatibleTarget"));
            String remaining = target.isEmpty() ? "" : r.get("remainingAtTarget") == null ? tr(lang, "targetUnverified") : String.valueOf(r.get("remainingAtTarget"));
            o.append("<tr><td class=\"coord\">").append(e(r.get("coordinate"))).append("</td><td class=\"ver\">").append(e(r.get("version"))).append("</td><td class=\"n\">")
                    .append(r.get("distinct")).append(" (").append(r.get("occurrences")).append(")</td><td>").append(e(tr(lang, "sev." + r.get("maxSeverity"))))
                    .append("</td><td>").append(e(kevText)).append("</td><td>").append(e(target.isEmpty() ? tr(lang, "none") : target))
                    .append("</td><td class=\"n est\">").append(e(remaining)).append("</td></tr>");
        }
        o.append("</tbody></table>");
        }

        var gaps = (List<Map<String,Object>>) cov.get("gaps");
        if (!gaps.isEmpty() || !"COMPLETE".equals(cov.get("state"))) {
            o.append("<h2>").append(e(tr(lang, "gaps"))).append("</h2><p class=\"muted\">");
            if (gaps.isEmpty()) o.append(e(cause + "."));
            else {
                List<String> reasons = new ArrayList<>();
                ((Map<String,Integer>) cov.get("reasons")).entrySet().stream()
                        .sorted((x, y) -> y.getValue() - x.getValue())
                        .forEach(en -> reasons.add(en.getValue() + " × " + (T.containsKey("reason." + en.getKey()) ? tr(lang, "reason." + en.getKey()) : en.getKey())));
                List<String> names = gaps.stream().map(g -> Json.string(g.get("component"))).map(c -> c.contains(":") ? c.substring(c.indexOf(':') + 1) : c)
                        .sorted(String.CASE_INSENSITIVE_ORDER).toList();
                String more = names.size() > 10 ? tr(lang, "gaps.more", "n", names.size() - 10) : "";
                o.append(e(tr(lang, "gaps.line", "n", names.size(), "reasons", String.join(", ", reasons)))).append(' ')
                        .append(e(tr(lang, "gaps.names", "names", String.join(", ", names.subList(0, Math.min(10, names.size()))), "more", more)));
            }
            o.append("</p>");
        }
        o.append("<h2>").append(e(tr(lang, "vocab"))).append("</h2><table class=\"cov vocab\"><tbody>");
        for (int i = 1; i <= 6; i++) { String[] v = tr(lang, "v." + i).split("\\|"); row(o, v[0], v[1]); }
        o.append("</tbody></table><h2>").append(e(tr(lang, "annex"))).append("</h2><ul class=\"lim\"><li>").append(e(tr(lang, "annex.1")))
                .append("</li><li>").append(e(tr(lang, "annex.2"))).append("</li></ul></section>");
    }

    @SuppressWarnings("unchecked")
    private static String limits(ReportLanguage lang, Map<String,Object> p) {
        List<String> out = new ArrayList<>();
        int moved = (Integer) p.get("movedTargets"), probed = (Integer) p.get("probedTargets");
        if (probed < moved) out.add(tr(lang, "lim.unprobed", "n", moved - probed, "m", moved));
        String incoming = Json.string(p.get("incoming"));
        if (!incoming.equals("COMPLETE")) out.add(tr(lang, "lim." + incoming));
        int unqualified = ((List<?>) p.get("unqualifiedAdvisoryIds")).size();
        if (unqualified > 0) out.add(tr(lang, "lim.unqualified", "n", unqualified));
        var k = (Map<String,Object>) p.get("kev");
        if ("NOT_EVALUATED".equals(k.get("status"))) out.add(tr(lang, "kev.na"));
        else if (!Boolean.TRUE.equals(k.get("conclusive"))) out.add(tr(lang, "lim.kev"));
        return out.isEmpty() ? "—" : String.join(lang == ReportLanguage.FR ? " ; " : "; ", out);
    }

    @SuppressWarnings("unchecked")
    private static String decision(ReportLanguage lang, String code, Map<String,Object> s, Scan scan, Map<String,Object> overrides, String cause, int inv) {
        var paths = (List<Map<String,Object>>) s.get("paths");
        var kev = (Map<String,Object>) s.get("kev");
        return switch (code) {
            case "RERUN_AFTER_CAUSE" -> tr(lang, "d.RERUN_AFTER_CAUSE", "cause", cause, "inv", inv);
            case "CHECK_KEV_EXPOSURE" -> {
                List<String> comps = ((List<String>) kev.get("components")).stream().map(c -> c.substring(c.indexOf(':') + 1)).toList();
                yield tr(lang, "d.CHECK_KEV_EXPOSURE", "comps", shortList(lang, comps));
            }
            case "INVESTIGATE_PLAN_INCONSISTENCY" -> tr(lang, "d.INVESTIGATE_PLAN_INCONSISTENCY");
            case "TEST_CANDIDATE_BLOCK_ON_BRANCH" -> {
                var p = path(paths, "compatible");
                var k = (Map<String,Object>) p.get("kev");
                String kevText = "NOT_EVALUATED".equals(k.get("status")) ? tr(lang, "kev.na")
                        : tr(lang, "kev.left", "kl", k.get("identifiedRemaining"), "k", k.get("identified"))
                          + (Boolean.TRUE.equals(k.get("conclusive")) ? "" : tr(lang, "kev.inconclusive"));
                int entries = Json.arrayOrEmpty(Json.objectOrEmpty(overrides.get("compatible")).get("entries")).size();
                String parent = Json.string(overrides.get("springBootParent"));
                Object critical = ((Map<String,Integer>) p.get("bySeverity")).get("CRITICAL");
                // No parent target: the block is overrides only; the parent stays as it is, never an invented migration.
                if (parent.isEmpty()) {
                    String cur = Json.string(scan.springBootVersion());
                    yield tr(lang, "d.TEST_OVERRIDES_ONLY", "n", entries,
                            "parent", cur.isEmpty() ? tr(lang, "parent.none") : tr(lang, "parent.keep", "cur", cur),
                            "b", p.get("remaining"), "new", p.get("newAdvisories"), "c", critical, "kev", kevText);
                }
                yield tr(lang, "d.TEST_CANDIDATE_BLOCK_ON_BRANCH", "cur", blank(scan.springBootVersion(), lang),
                        "par", parent, "n", entries, "b", p.get("remaining"),
                        "new", p.get("newAdvisories"), "c", critical, "kev", kevText);
            }
            case "PLAN_MAJOR_MIGRATION" -> {
                Map<String,Object> p = null;
                for (var x : paths) if (Json.string(x.get("path")).startsWith("spring-boot:") && "MAJOR".equals(x.get("change"))) p = x;
                List<String> outside = ((List<String>) p.getOrDefault("remainingOutsideBom", List.of())).stream().map(c -> c.substring(c.indexOf(':') + 1)).toList();
                yield tr(lang, "d.PLAN_MAJOR_MIGRATION", "v", Json.string(p.get("path")).substring("spring-boot:".length()),
                        "r", p.get("remaining"), "c", ((Map<String,Integer>) p.get("bySeverity")).get("CRITICAL"),
                        "outside", outside.isEmpty() ? "" : tr(lang, "d.outside", "names", String.join(", ", outside)));
            }
            default -> null;
        };
    }

    private static String kevSentence(ReportLanguage lang, Map<String,Object> kev, boolean minimum) {
        if ("NOT_EVALUATED".equals(kev.get("status"))) return p(tr(lang, "b.kevNa"), "unknown");
        int cves = (Integer) kev.get("cves");
        @SuppressWarnings("unchecked") List<String> comps = ((List<String>) kev.get("components")).stream().map(c -> c.substring(c.indexOf(':') + 1)).toList();
        if (cves == 0) return minimum ? "" : p(tr(lang, "b.kevNone", "date", day(kev.get("catalogDate"))), "measured");
        return p(tr(lang, minimum ? "b.kevMin" : "b.kev", "n", cves, "comps", join(lang, comps)), "measured");
    }

    /** The cause in words; several causes are listed with their counts, so that page 1 stands alone. */
    @SuppressWarnings("unchecked")
    static String cause(ReportLanguage lang, Map<String,Object> cov) {
        if (!"MULTIPLE".equals(cov.get("cause"))) return tr(lang, "cause." + cov.get("cause"));
        var reasons = (Map<String,Integer>) cov.get("reasons");
        if (reasons == null || reasons.isEmpty()) return tr(lang, "cause.MULTIPLE");
        return tr(lang, "cause.MULTIPLE.list", "list", String.join(", ", reasonCounts(lang, reasons)));
    }

    static List<String> reasonCounts(ReportLanguage lang, Map<String,Integer> reasons) {
        List<String> out = new ArrayList<>();
        reasons.entrySet().stream().sorted((x, y) -> y.getValue() != x.getValue().intValue() ? y.getValue() - x.getValue() : x.getKey().compareTo(y.getKey()))
                .forEach(en -> out.add(en.getValue() + " × " + (T.containsKey("reason." + en.getKey()) ? tr(lang, "reason." + en.getKey()) : en.getKey())));
        return out;
    }

    private static Map<String,Object> path(List<Map<String,Object>> paths, String name) {
        for (var p : paths) if (name.equals(p.get("path"))) return p;
        return null;
    }

    private static String stack(Scan scan, ReportLanguage lang) {
        List<String> parts = new ArrayList<>();
        if (scan.springBootVersion() != null && !scan.springBootVersion().isBlank()) parts.add("Spring Boot " + scan.springBootVersion());
        if (scan.javaVersion() != null && !scan.javaVersion().isBlank()) parts.add("Java " + scan.javaVersion());
        return parts.isEmpty() ? "" : " (" + String.join(", ", parts) + ")";
    }

    private static String blank(String value, ReportLanguage lang) { return value == null || value.isBlank() ? tr(lang, "unknownValue") : value; }

    private static String join(ReportLanguage lang, List<String> items) {
        if (items.size() <= 1) return String.join("", items);
        return String.join(", ", items.subList(0, items.size() - 1)) + tr(lang, "and") + items.get(items.size() - 1);
    }

    private static String shortList(ReportLanguage lang, List<String> items) {
        if (items.size() <= 3) return join(lang, items);
        return String.join(", ", items.subList(0, 2)) + tr(lang, "others", "n", items.size() - 2);
    }

    /** The date part of an ISO timestamp (catalogue dates are stored with their time). */
    private static String day(Object value) { String v = String.valueOf(value); return v.length() >= 10 && v.charAt(4) == '-' ? v.substring(0, 10) : v; }

    private static String shortId(String id) { return id.length() > 8 ? id.substring(0, 8) : id; }

    private static String p(String text, String nature) {
        return text.isEmpty() ? "" : "<p data-nature=\"" + nature + "\"" + ("projection".equals(nature) ? " class=\"est\"" : "") + ">" + e(text) + "</p>";
    }

    private static void tile(StringBuilder o, String title, String value, String sub, String metric, String nature) {
        o.append("<div class=\"tile").append("kev".equals(metric) ? " kev" : "").append("\" data-metric=\"").append(metric).append("\" data-nature=\"").append(nature)
                .append("\"><span class=\"t\">").append(e(title)).append("</span><b>").append(e(value)).append("</b><span>").append(e(sub)).append("</span></div>");
    }

    private static void row(StringBuilder o, String label, String value) {
        o.append("<tr><th scope=\"row\" style=\"font-weight:400;background:none;color:#4a5a73;width:42mm\">").append(e(label)).append("</th><td>").append(e(value)).append("</td></tr>");
    }
}
