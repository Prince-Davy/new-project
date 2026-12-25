package com.legacyguard;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Core (3.0, lot 1C-1): the report catalogue. French, the source language, is written where each label is used
 * ({@link ReportText#t}); this class holds the other languages by stable key, and the French templates of the sentences
 * the engine stores in reports. Adding a language = adding its map here; nothing else changes.
 *
 * Never translated: identifiers (CVE, GHSA, OSV), coordinates, versions, scores, statuses and codes, commands, code
 * blocks, and the source advisories' own text. Those are values inserted into {n} placeholders or left outside.
 */
final class ReportCatalog {
    private ReportCatalog() {}

    /** English of a key; a key missing in English falls back to French (ReportI18nTests fails on any such key). */
    static String english(String key, String french) {
        String en = EN.get(key);
        return en != null ? en : french;
    }

    static Map<String,String> englishCatalogue() { return EN; }

    // -------------------------------------------------------------------------------------------- stored sentences
    /** key → {French template, English template}. The engine stores the French; an English report translates it back. */
    private static final Map<String,String[]> STORED = new HashMap<>();
    private static final List<Object[]> STORED_PATTERNS = new ArrayList<>(); // {Pattern, English template}

    private static void stored(String key, String fr, String en) {
        STORED.put(key, new String[] {fr, en});
        StringBuilder regex = new StringBuilder("^");
        Matcher m = Pattern.compile("\\{(\\d)\\}").matcher(fr);
        int last = 0;
        while (m.find()) {
            regex.append(Pattern.quote(fr.substring(last, m.start()))).append("(?<g").append(m.group(1)).append(">.+?)");
            last = m.end();
        }
        regex.append(Pattern.quote(fr.substring(last))).append("$");
        STORED_PATTERNS.add(new Object[] {Pattern.compile(regex.toString(), Pattern.DOTALL), en});
    }

    static String storedFrench(String key) {
        String[] t = STORED.get(key);
        if (t == null) throw new IllegalStateException("Unknown stored message key: " + key);
        return t[0];
    }

    static Set<String> storedKeys() { return STORED.keySet(); }

    /** English of a stored French sentence the catalogue knows, values kept as they were; null when unknown. */
    static String translateStored(String text) {
        for (Object[] p : STORED_PATTERNS) {
            Matcher m = ((Pattern) p[0]).matcher(text);
            if (!m.matches()) continue;
            String en = (String) p[1];
            Object[] args = new Object[10];
            for (int i = 0; i < 10; i++) {
                try { args[i] = m.group("g" + i); } catch (IllegalArgumentException absent) { args[i] = "{" + i + "}"; }
            }
            return ReportText.format(en, args);
        }
        return null;
    }

    /** Stored texts shown as they are in another language: known English (≤ 2.2, OSV client) or technical values. */
    static boolean knownAsIs(String text) {
        return KNOWN_TECHNICAL.contains(text) || knownEnglish(text);
    }

    /** Severity sources and other technical values stored by the engine: identifiers, not sentences. */
    private static final Set<String> KNOWN_TECHNICAL = Set.of(
            "OSV database_specific",
            "OSV ecosystem_specific",
            "OSV affected.database_specific");

    /** English sentences older versions (≤ 2.2) and the OSV client store: already English, shown as they are. */
    static boolean knownEnglish(String text) {
        return KNOWN_ENGLISH.contains(text)
                || text.matches("\\d+ components were not checked against OSV \\(unsupported or incomplete coordinates\\)")
                || text.matches("Review \\d+ OSV advisories with declared HIGH/CRITICAL severity first, then validate actual reachability and business exposure\\.")
                || text.matches("\\d+ advisories include OSV fixed-version candidates\\. Validate each candidate against all findings, dependency compatibility and tests; no version is automatically approved\\.");
    }

    private static final Set<String> KNOWN_ENGLISH = Set.of(
            "Offline mode: vulnerabilities were NOT checked. Zero findings is not a security clearance.",
            "A dependency inventory cannot detect application logic, configuration, or runtime vulnerabilities.",
            "OSV severity is source-declared; P0/P1/P2/P3 are triage suggestions, not confirmed exploitability. Candidate fixes are not certified safe.",
            "Plan the Spring Boot 2 to 3 migration (Jakarta namespace and security configuration); validate before considering Boot 4.",
            "Review Spring Boot 4 compatibility, migration notes and supporting libraries before updating.",
            "No Spring Boot core dependency was identified; verify the framework and build configuration manually.",
            "No matching known OSV advisories were returned for checked Maven coordinates; continue monitoring.",
            "Review SNAPSHOT dependencies and reproducibility of release builds.",
            "Investigate unknown severity and non-enriched advisories before considering the report complete.",
            "Run build, unit and integration tests after each dependency or framework migration.",
            "No queryable Maven components were identified",
            "Online queries are capped at 1000 Maven components per scan",
            "OSV query failed; results may be incomplete",
            "OSV returned a mismatched batch",
            "OSV returned a malformed component response",
            "OSV returned an invalid component payload",
            "OSV returned an oversized pagination token",
            "OSV batch pagination or availability prevented full coverage",
            "No previous scan of this application exists",
            "No previous scan of this application exists.",
            "Multiple versions in the SBOM; not evidence of a Maven resolution conflict.");

    static {
        stored("stored.offline",
                "Mode hors ligne : les vulnérabilités n’ont PAS été vérifiées. Zéro résultat ne garantit pas la sécurité.",
                "Offline mode: vulnerabilities were NOT checked. Zero findings does not mean the application is secure.");
        stored("stored.inventoryLimit",
                "Un inventaire de dépendances ne détecte pas les failles de logique applicative, de configuration ou d’exécution.",
                "A dependency inventory does not detect flaws in application logic, configuration or runtime behaviour.");
        stored("stored.severity",
                "La gravité d'un avis OSV est déclarée par la source ou calculée depuis un vecteur CVSS v3 de base complet. P0/P1/P2/P3 restent indicatifs, sans preuve d'exploitabilité ou de compatibilité des correctifs.",
                "The severity of an OSV advisory is declared by its source or computed from a complete CVSS v3 base vector. P0/P1/P2/P3 are indicative only and prove neither exploitability nor the compatibility of fixes.");
        stored("stored.rec.boot2",
                "Préparer la migration Spring Boot 2 vers 3 (Jakarta et configuration de sécurité), puis valider avant d’envisager Spring Boot 4.",
                "Prepare the Spring Boot 2 to 3 migration (Jakarta and security configuration), then validate it before considering Spring Boot 4.");
        stored("stored.rec.boot3",
                "Étudier la compatibilité avec Spring Boot 4, les notes de migration et les bibliothèques associées avant toute mise à jour.",
                "Review compatibility with Spring Boot 4, its migration notes and the related libraries before any upgrade.");
        stored("stored.rec.noBoot",
                "Aucune dépendance principale Spring Boot identifiée ; vérifier manuellement le framework et la configuration de build.",
                "No core Spring Boot dependency identified; check the framework and the build configuration manually.");
        stored("stored.rec.high",
                "Qualifier en priorité les {0} avis de gravité élevée ou critique (déclarée ou calculée depuis CVSS v3) : vérifier le contexte d'exécution, l'atteignabilité et l'exposition métier.",
                "Qualify the {0} high or critical advisories first (severity declared or computed from CVSS v3): check the runtime context, reachability and business exposure.");
        stored("stored.rec.unqualified",
                "Qualifier {0} avis sans gravité exploitable, à détails incomplets ou retirés. Un compteur HIGH/CRITICAL à zéro n'exclut pas des vulnérabilités graves.",
                "Qualify {0} advisories with no usable severity, incomplete details or withdrawn. A HIGH/CRITICAL count of zero does not rule out serious vulnerabilities.");
        stored("stored.rec.fixes",
                "{0} avis citent des versions corrigées dans OSV : contrôler chaque candidat sur tous les avis, la compatibilité et les tests, sans approbation automatique.",
                "{0} advisories cite fixed versions in OSV: check each candidate against every advisory, compatibility and tests; nothing is approved automatically.");
        stored("stored.rec.noFix",
                "Aucune version candidate non retirée n'est documentée dans cet instantané OSV ; consulter les avis sources et les guides de migration.",
                "No non-withdrawn candidate version is documented in this OSV snapshot; consult the source advisories and the migration guides.");
        stored("stored.rec.noAdvisory",
                "Aucun avis OSV connu correspondant aux dépendances Maven contrôlées ; poursuivre la surveillance.",
                "No known OSV advisory matches the Maven dependencies checked; keep monitoring.");
        stored("stored.rec.gaps",
                "Examiner les dépendances non interrogées dans le diagnostic de couverture OSV, corriger la cause indiquée et relancer l’analyse.",
                "Review the dependencies not queried in the OSV coverage diagnostic, fix the cause given and run the analysis again.");
        stored("stored.rec.snapshot",
                "Examiner les dépendances SNAPSHOT et la reproductibilité des builds de livraison.",
                "Review SNAPSHOT dependencies and the reproducibility of release builds.");
        stored("stored.rec.build",
                "Exécuter la compilation, les tests unitaires et d’intégration après chaque migration de dépendance ou de framework.",
                "Run the build, unit and integration tests after each dependency or framework migration.");
        stored("stored.centralStale",
                "Maven Central injoignable pendant l'analyse : {0} liste(s) de versions publiées reprise(s) du cache local (30 jours au plus) ; les publications les plus récentes peuvent manquer. Relancez l'analyse plus tard.",
                "Maven Central unreachable during the analysis: {0## list|# lists} of published versions taken from the local cache (30 days at most); the most recent releases may be missing. Run the analysis again later.");
        stored("stored.centralUnreadable",
                "Maven Central : {0} artefact(s) illisible(s) après {1} tentatives ({2}) ; leurs versions cibles ne sont pas confirmées comme publiées. Relancez l'analyse.",
                "Maven Central: {0## artifact|# artifacts} unreadable after {1} attempts ({2}); their target versions are not confirmed as published. Run the analysis again.");
        stored("stored.skipped",
                "{0} composants non contrôlés par OSV (coordonnées incomplètes ou non prises en charge)",
                "{0} components not checked by OSV (incomplete or unsupported coordinates)");
        stored("stored.cvssSource", "CVSS v{0} base calculé depuis le vecteur OSV", "CVSS v{0} base computed from the OSV vector");
        stored("stored.bootPlanUnavailable",
                "Plan Spring Boot indisponible : Maven Central n'a pas fourni les BOM Spring Boot pendant cette analyse (réseau ou limitation de débit). Relancez l'analyse pour obtenir les options de montée.",
                "Spring Boot plan unavailable: Maven Central did not provide the Spring Boot BOMs during this analysis (network or rate limiting). Run the analysis again to get the upgrade options.");
    }

    // ------------------------------------------------------------------------------------------------------ English
    private static final Map<String,String> EN = new HashMap<>();
    private static void en(String key, String english) {
        if (EN.put(key, english) != null) throw new IllegalStateException("Duplicate catalogue key: " + key);
    }

    static {
        // Report: header, metrics, executive summary
        en("report.kicker", "<p class='muted'>LEGACYGUARD / DEPENDENCY AND REMEDIATION REPORT</p><h1>");
        en("report.reference", "</h1><p class='muted'>Reference ");
        en("report.date", " · Analysis of ");
        en("report.osvStatus", "<p><span class='pill'>OSV check: ");
        en("report.metric.components", "Components");
        en("report.summary", "<h2>Executive summary</h2><p>A CycloneDX inventory was imported. The search covers only the Maven components that could be queried and the data available on the date of the scan. "
                + "OSV matches require a manual assessment of their exploitability and of the remediation plan. No automatic update was performed.</p>");
        en("report.notIdentified", "Not identified in the SBOM");
        en("report.java", "<p>Java: <strong>");
        en("report.bootLabel", "</strong> · Spring Boot: <strong>");
        en("report.semicolon", "; ");
        en("report.priorities", "<section class='decision'><h2>Operational priorities</h2><ol>");
        en("report.priorities.caveat", "</ol><p class='muted'>These decisions are indicative: no fix and no compatibility has been validated automatically.</p></section>");
        en("report.action.partial", "Complete the OSV check: the result is partial and some advisories may be missing.");
        en("report.action.notChecked", "Run an authorised OSV check to learn which advisories are referenced.");
        en("report.action.severe", "Qualify {0} severe advisories first, with their exposure context and business use.");
        en("report.action.unknown", "Qualify {0} incomplete, non-enriched or withdrawn advisories before drawing any conclusion.");
        en("report.action.hints", "Check the candidate versions against every advisory on OSV: no fix is certified.");
        en("report.action.boot2", "Plan the Spring Boot 2 to 3 migration study and the regression tests.");
        en("report.action.rebuild", "Plan a build, integration tests, a new SBOM and an OSV check after any change.");
        // KEV and EPSS
        en("report.kev.notEvaluated", "<p><strong>CISA KEV: not evaluated.</strong> ");
        en("report.kev.caveat", "A KEV listing means exploitation has been observed in the wild, not necessarily "
                + "a current exploitation of this application. No match does not guarantee the absence of exploitation.</p>");
        en("report.epss.found", "<p><strong>EPSS (FIRST):</strong> scores of {0} for {1} CVEs. ");
        en("report.epss.notEvaluated", "<p><strong>EPSS: not evaluated.</strong> ");
        en("report.epss.caveat", "EPSS estimates the probability of exploitation activity for a CVE on the Internet within the next 30 days; "
                + "it is not a risk score for this application. A CVE without a score is not “low risk”.</p>");
        en("kev.line", "CISA KEV: {0} @ {1} ({2}): exploitation observed in the wild; prioritise the exposure analysis and the fix.");
        en("kev.more.one", "CISA KEV: {0} other component with observed exploitation; see the advisory details.");
        en("kev.more.many", "CISA KEV: {0} other components with observed exploitation; see the advisory details.");
        en("epss.line", "EPSS ≥ 10%: {0} advisories outside KEV with a high probability of exploitation within 30 days ({1}); "
                + "handle them right after the KEV vulnerabilities.");
        // OSV coverage and gaps
        en("report.coverage.title", "<h2>OSV search coverage</h2>");
        en("report.coverage.counts", "<p><strong>{0} / {1}</strong> components queried with a complete OSV search response; "
                + "{2#all components were queried|# component was not queried|# components were not queried}.</p>");
        en("report.coverage.notRequested", "<p>OSV search not requested.</p>");
        en("report.coverage.partial", "<div class='notice'>Partial coverage or incomplete metadata; review the warnings before drawing any conclusion.</div>");
        en("report.coverage.historic", "<div class='notice'>OSV coverage was not measured in this older report. Its historic status does not prove a complete check.</div>");
        en("report.coverage.caveat", "<p class='muted'>These counts cover only the SBOM inventory and the OSV searches. "
                + "They guarantee neither the completeness of the SBOM, nor the absence of vulnerabilities, nor the exploitability or the fix of the advisories.</p>");
        en("report.gaps.title", "<h2>Dependencies not queried on OSV</h2>");
        en("report.gaps.historic", "<div class='notice'>Reasons unavailable for this historic report. They cannot be reconstructed from the counts alone.</div>");
        en("report.gaps.none", "<p>No unqueried entry recorded in this diagnostic. This guarantees neither the completeness of the SBOM nor the completeness of advisory metadata.</p>");
        en("report.gaps.count", "<p>{0## entry|# entries} not queried. Reasons derived from the checks made at scan time, with no inference about their security.</p>");
        en("report.gaps.header", "<table><thead><tr><th>SBOM entry</th><th>Component and version</th><th>Reason</th><th>Recommended action</th></tr></thead><tbody>");
        en("report.gaps.preview", "<p class='notice'>Preview of {0} / {1} entries: export the CSV of unqueried dependencies for the complete list.</p>");
        en("gap.title.MISSING_COORDINATES", "Incomplete Maven coordinates");
        en("gap.title.MISSING_VERSION", "Missing version");
        en("gap.title.UNSUPPORTED_ECOSYSTEM", "Ecosystem not supported by this Maven check");
        en("gap.title.QUERY_LIMIT", "Limit of 1,000 queries reached");
        en("gap.title.OSV_REQUEST_FAILED", "OSV request interrupted");
        en("gap.title.OSV_INVALID_RESPONSE", "Unusable OSV response");
        en("gap.title.OSV_PAGINATION_LIMIT", "OSV pagination incomplete");
        en("gap.title.NOT_ATTEMPTED_AFTER_FAILURE", "Not queried after an interruption");
        en("gap.title.NOT_REQUESTED", "OSV search not enabled");
        en("gap.title.OTHER", "Undetermined reason");
        en("gap.action.MISSING_COORDINATES", "Check groupId/artifactId in the SBOM and how Maven generated it.");
        en("gap.action.MISSING_VERSION", "Generate an SBOM with the Maven versions actually resolved.");
        en("gap.action.UNSUPPORTED_ECOSYSTEM", "Use an analyser that supports this ecosystem; do not declare it as Maven artificially.");
        en("gap.action.QUERY_LIMIT", "Run checks on a smaller scope; check the remaining dependencies.");
        en("gap.action.OSV_REQUEST_FAILED", "Check connectivity and OSV availability, then run again.");
        en("gap.action.OSV_INVALID_RESPONSE", "Examine the OSV response and retry the search.");
        en("gap.action.OSV_PAGINATION_LIMIT", "Reduce the scope or complete the search manually.");
        en("gap.action.NOT_ATTEMPTED_AFTER_FAILURE", "Run the analysis again once the previous error is resolved.");
        en("gap.action.NOT_REQUESTED", "Run the analysis again with the online OSV search enabled.");
        en("gap.action.OTHER", "Examine the dependency and the scope of the analysis.");
        // Action plan and migration
        en("report.plan.title", "<h2>Proposed action plan</h2><ol>");
        en("report.migration.header", "</ol><h2>Sequenced migration plan</h2><table><thead><tr><th>Step</th><th>Action</th><th>Rationale</th><th>Verification criterion</th></tr></thead><tbody>");
        en("migration.1.phase", "Prerequisite");
        en("migration.1.title", "Move the JDK to Java 17 at least");
        en("migration.1.rationale", "Spring Boot 3 requires Java 17; consider Java 21 depending on library and platform compatibility.");
        en("migration.1.verification", "Build, run the test suite and validate the target runtime.");
        en("migration.2.phase", "Diagnostic");
        en("migration.2.title", "Check the compatibility of the target JDK");
        en("migration.2.rationale", "The application reports a Java version older than 17; confirm the framework constraints before migrating.");
        en("migration.2.verification", "Review Maven/Gradle, the CI, the libraries and the container.");
        en("migration.3.phase", "Inventory");
        en("migration.3.title", "Identify the JDK actually used");
        en("migration.3.rationale", "The SBOM does not give a reliable Java version.");
        en("migration.3.verification", "Check the toolchain settings, the CI and the production runtime.");
        en("migration.4.phase", "Framework");
        en("migration.4.title", "Plan a Spring Boot 2.x → 3.x migration");
        en("migration.4.rationale", "Review Jakarta EE (javax → jakarta), Spring Framework 6, Spring Security 6 and the related dependencies.");
        en("migration.4.verification", "Compare the official migration guides and test the entry points and security rules.");
        en("migration.5.phase", "Validation");
        en("migration.5.title", "Secure the JPA, validation and security changes");
        en("migration.5.rationale", "Libraries and configurations may change behaviour.");
        en("migration.5.verification", "Integration, persistence, authentication, authorisation and business-scenario tests.");
        en("migration.6.phase", "Study");
        en("migration.6.title", "Assess Spring Boot 4 without automatic migration");
        en("migration.6.rationale", "Check the Java versions, the compatibility matrix and the breaking changes of the ecosystem.");
        en("migration.6.verification", "Create a test branch, build and validate the tests before any production change.");
        en("migration.7.phase", "Inventory");
        en("migration.7.title", "Confirm the web framework actually used");
        en("migration.7.rationale", "No root spring-boot component was detected in the SBOM.");
        en("migration.7.verification", "Check the build files and the dependencies actually loaded.");
        en("migration.8.phase", "Reproducibility");
        en("migration.8.title", "Review SNAPSHOT dependencies");
        en("migration.8.rationale", "Unpinned versions can compromise the reproducibility of a build.");
        en("migration.8.verification", "Pin the versions before any delivery and check the artifact checksums.");
        en("migration.9.phase", "Remediation");
        en("migration.9.title", "Test the candidate versions cited by OSV");
        en("migration.9.rationale", "A version marked fixed for one advisory does not guarantee that other vulnerabilities are fixed.");
        en("migration.9.verification", "Check every transitive dependency and run the security and regression tests.");
        en("migration.10.phase", "Delivery");
        en("migration.10.title", "Complete a full validation before merging");
        en("migration.10.rationale", "Any change to a dependency or to the runtime can cause regressions.");
        en("migration.10.verification", "Clean build, unit/integration tests, security analyses, code review and a rollback strategy.");
        // PR 3: projection wording of the technical report (SpringBootPlan.summaryLine stays as it is for the API and the UI)
        en("report.bootProjection.start", "Spring Boot {0}, bounded projection in distinct advisories: ");
        en("report.bootProjection.option", "with {0}, {1} of the {2} initial advisories would be absent, but {3} would remain, {4} of them new, brought in by the target versions");
        en("report.bootProjection.startPartial", "Spring Boot {0}, projection on the available data, in distinct advisories: ");
        en("report.bootProjection.optionPartial", "with {0}, {1} of the {2} initial advisories would be absent and {3} advisories would be found on the target versions, {4} of them outside the initial advisories (new, or present on components not queried)");
        en("report.bootProjection.full", " (no advisory estimated to remain on dependencies managed by Spring Boot)");
        en("report.bootProjection.major", ", major migration");
        en("report.bootProjection.sep", "; ");
        en("report.bootProjection.outside", "; {0} dependency(ies) outside the BOM to update separately");
        en("report.bootProjection.end", ". To be checked by build, tests and a comparable new scan.");
        en("report.projection.partial", "<div class='notice'>Partial OSV coverage: these projections rest on the available data. The initial advisories cover only the queried components, while the target versions may have been queried for components absent from them. The projected figures are therefore neither complete nor a guaranteed minimum.</div>");
        en("report.projection.unmeasured", "<div class='notice'>OSV coverage not measured: these projections rest on the recorded advisories; their completeness is not known.</div>");
        en("report.boot.table", "<table><thead><tr><th>Spring Boot</th><th>Change</th><th>Initial advisories estimated absent</th>"
                + "<th>Estimated remaining (new among them)</th><th>Remaining (managed by Boot, estimate)</th><th>Dependencies outside the BOM</th><th>Migration</th></tr></thead><tbody>");
        en("report.boot.noneLeftManaged", " (no advisory estimated to remain on dependencies managed by Spring Boot)");
        en("report.boot.left", "{0} ({1} new)");
        en("report.boot.leftPartial", "{0} ({1} outside the initial advisories)");
        en("report.incoming.noneFound", "<p>No new dependency and no moved version was found in the POMs read.</p>");
        en("report.incoming.noneFoundIncomplete", "<p>No new dependency and no moved version was found in the POMs read; some published POMs could not be read: this finding may be incomplete.</p>");
        en("report.overrides.projection", " — bounded projection after applying it: {0} of {1} distinct advisories</h3><p>");
        en("report.action.epss", "EPSS ≥ 10%: {0} distinct advisories outside KEV ({1} occurrences) with a high probability of exploitation within 30 days ({2}); handle them right after the KEV vulnerabilities.");
        en("report.action.epssNoKev", "EPSS ≥ 10%: {0} distinct advisories ({1} occurrences) with a high probability of exploitation within 30 days ({2}); KEV exclusion not assessed: catalogue unavailable.");
        en("report.metric.notVerified", "<small>not verified: no component compared with OSV advisories</small>");
        en("report.metric.minimumPartial", " · at least: partial coverage");
        en("report.metric.minimumUnmeasured", " · at least: coverage not measured");
        en("report.metric.distinct", "<small>{0} distinct advisories{1}</small>");
        en("report.metric.occurrences", "OSV advisory occurrences");
        en("report.metric.highOccurrences", "HIGH/CRITICAL occurrences, declared or computed from CVSS v3");
        en("report.metric.hintOccurrences", "Occurrences with a candidate version cited by OSV (not verified)");
        en("report.metric.unqualifiedOccurrences", "Unqualified or withdrawn occurrences to review");
        en("report.kev.occurrences", "<p><strong>CISA KEV:</strong> {0} OSV advisory occurrence(s) ({1} distinct advisories) linked to {2} distinct CVE(s) in the catalogue published on {3}{4}. ");
        en("report.kev.scope", ", on the queried components only");
        en("report.advisories.notVerified", "<tr><td colspan='5'>No advisory found because no component was compared with OSV advisories: this is not a nil result.</td></tr>");
        en("report.advisories.nonePartial", "<tr><td colspan='5'>No advisory found on the queried components; the components not queried were not checked.</td></tr>");
        en("report.advisories.noneUnmeasured", "<tr><td colspan='5'>No advisory recorded; the coverage of the OSV search was not measured.</td></tr>");
        en("report.advisories.noneKnown", "<tr><td colspan='5'>No known OSV advisory on the queried components at the date of the analysis; this does not guarantee the absence of vulnerabilities.</td></tr>");
        // Spring Boot plan
        en("report.boot.title", "<h2>Upgrade Spring Boot rather than each dependency</h2><p>");
        en("report.boot.bestSameMajor", " (best option without a major version change)");
        en("boot.notice", "Managed versions read from the published Spring Boot BOMs (spring-boot-dependencies and imported BOMs). "
                + "A version set explicitly in your pom.xml is not replaced by the BOM. Compatibility not tested.");
        en("boot.note.sameMajor", "Same major version: follow the release notes of each minor line.");
        en("boot.note.boot3", "Spring Boot 3+: Java 17 minimum and javax → jakarta migration; follow the official migration guide.");
        en("boot.note.major", "Major version change: follow the official Spring Boot migration guide.");
        en("boot.summary.start", "Spring Boot {0}: ");
        en("boot.summary.sep", "; ");
        en("boot.summary.sameMajor", "upgrading to {0} is estimated to address {1} of {2} advisories");
        en("boot.summary.best", "{0} is estimated to address {1} advisories");
        en("boot.summary.full", " (every dependency managed by Spring Boot)");
        en("boot.summary.major", ", major migration");
        en("boot.summary.outside", "; {0## dependency|# dependencies} outside the BOM to update separately");
        en("report.change.patch", "fix on the current branch");
        en("report.change.minor", "minor version upgrade");
        en("report.change.major", "MAJOR version upgrade");
        en("report.change.other", "change to qualify");
        // Ready-to-copy fixes
        en("report.overrides.intro", "<h2>Ready-to-copy fixes</h2><p>Estimate based on the OSV advisories of the installed versions, of the target "
                + "versions, of the new dependencies they bring in and of the versions they move as a side effect "
                + "(published POMs read and checked during the analysis). Build, test and run the analysis again.</p>");
        en("report.overrides.compatible", "Block compatible with the current stack (recommended)");
        en("report.overrides.extended", "Extended block, to be tested");
        en("report.overrides.beyond", "<p><strong>Not included in this block:</strong></p><ul>");
        en("report.colon", ": ");
        en("snippets.boot.parent", "Spring Boot modules: upgrade the parent version (see the Spring Boot plan), not each module.");
        en("snippets.boot.covered", "Spring Boot modules: covered by upgrading the parent to {0}.");
        en("snippets.reason.major", "major version upgrade required");
        en("snippets.reason.bootLine", "beyond the {0}.x line managed by Spring Boot {1}");
        en("snippets.breaking.ch.qos.logback", "logback 1.3+ requires SLF4J 2 and Java 11 (incompatible with Spring Boot 2.x)");
        en("snippets.breaking.org.slf4j", "SLF4J 2 changes the binding mechanism (incompatible with Spring Boot 2.x)");
        en("snippets.beyond.none", "No compatible version reduces the known advisories: {0}.");
        en("snippets.beyond.partial", "{0} advisories would remain open with {1}; complete fix: {2}.");
        en("snippets.notice.extended", "Extended block, to be tested: minor versions beyond the lines managed by Spring Boot (often compatible, "
                + "without guarantee). No major upgrade and no known incompatible threshold; build, test and run the analysis again.");
        en("snippets.notice.compatible", "Block compatible with the current stack: no major upgrade, Spring Boot "
                + "{0}managed lines kept, known incompatible thresholds not crossed. Build, test and run the analysis again.");
        en("report.incoming.title", "<p><strong>New dependencies brought in:</strong></p><ul>");
        en("report.incoming.via", ", brought in by ");
        en("report.incoming.noAdvisory", " — no known advisory");
        en("report.incoming.advisories", " — {0} advisories: {1}");
        en("report.incoming.shifted", "<p><strong>Versions moved as a side effect:</strong></p><ul>");
        en("report.incoming.incomplete", "<p>List possibly incomplete: some published POMs could not be read during the analysis.</p>");
        // Remediation worksheet
        en("report.remediation.title", "<h2>Remediation Engine — fix hypotheses per component</h2>");
        en("report.remediation.notice", "<div class='notice'>The versions cited below are HINTS derived from OSV fixed events, "
                + "not validated versions: check ALL vulnerabilities, compatibility and tests.</div>");
        en("report.remediation.header", "<table><thead><tr><th>Component and version</th><th>OSV advisories</th><th>Priority</th><th>Candidate to assess</th><th>State</th></tr></thead><tbody>");
        en("report.remediation.target", "Target: {0} ({1}, {2}{3}). ");
        en("report.remediation.published", "published on Maven Central");
        en("report.remediation.unpublished", "existence not verified");
        en("report.remediation.checkedOsv", ", checked on OSV");
        en("report.remediation.stay", " To stay on the major version: {0} ({1} advisories would remain open).");
        en("report.remediation.noCandidate", "No candidate available in the OSV advisories");
        en("report.remediation.common", "; first common OSV threshold to check: {0} (not validated)");
        en("report.remediation.untested", "<td>NOT TESTED / ");
        en("report.remediation.none", "<tr><td colspan='5'>No plan can be computed from this scan (check the OSV status).</td></tr>");
        en("report.remediation.protocol", "</tbody></table><p>Protocol before deployment: dependency:tree → validate the target against OSV ");
        en("report.remediation.protocol2", "→ change branch → build and tests → new SBOM → rescan → human review.</p>");
        en("remediation.family.unknown", "No common target can be determined for the {0} {1} family: manual review.");
        en("remediation.family.align", "Upgrade the {0} {1} modules together ({2}{3}): {4} → {5}. "
                + "Check that each module exists in that version (Maven Central / BOM).");
        en("remediation.family.and", " and {0}");
        en("remediation.target.major", "No version of the {0} branch covers every known advisory: "
                + "MAJOR version upgrade required (Java, API and framework compatibility to assess).");
        en("remediation.target.minor", "No version of the {0} branch covers every known advisory: minor version upgrade required.");
        en("remediation.target.patch", "A documented fix exists on the {0} branch for every known advisory (to be tested).");
        en("remediation.target.noFix", "No version documented by OSV covers every known advisory: "
                + "replacement, mitigation or commercial support to consider.");
        en("remediation.target.oldScan", "Threshold computed without OSV ranges (older scan): run the analysis again.");
        en("remediation.target.insufficient", "Insufficient OSV data to propose a target: manual review.");
        en("remediation.warning.clear", "The target is outside the ranges affected by the known OSV advisories for the installed version. "
                + "It is not tested: other advisories may affect the target version. Check the target on OSV, "
                + "check the Maven/BOM graph, build, test and rescan.");
        en("remediation.warning.threshold", "The first common threshold computed from OSV fixed events is NOT a proven minimum fixed "
                + "version: branches, reintroductions and new advisories remain possible. Use the live "
                + "OSV check, check the Maven/BOM graph and the tests.");
        // Limits and advisories
        en("report.limits.title", "<h2>Limits and assumptions</h2>");
        en("report.original.title", "Original wording, not translated");
        en("report.original.note", "Passages underlined with dots are shown as the analysis recorded them (original wording, not translated).");
        en("report.limits.triage", "<div class='notice'>The P0–P3 labels derive from a declared severity or from a CVSS v3 BASE score computed from a complete OSV vector. They measure neither exploitability nor the risk specific to your application. UNKNOWN / NONE advisories, withdrawn advisories and missing metadata must be reviewed. A 'fixed' version cited by OSV remains a candidate to test; this document is neither a penetration test nor a regulatory attestation.</div>");
        en("report.advisories.header", "<h2>Security advisories — fix leads</h2><table><thead><tr><th>OSV / CVE</th><th>Dependency</th><th>Source / priority</th><th>'Fixed' versions cited</th><th>Source summary</th></tr></thead><tbody>");
        en("report.advisory.kev", "<small class='kev'>CISA KEV · Exploitation observed: ");
        en("report.advisory.epss", "<small>EPSS: {0} · percentile {1}</small>");
        en("report.advisory.cvss", "<small>CVSS v{0} base: {1}/10 (computed from the OSV vector, not a risk score)</small>");
        en("report.advisory.noFix", "To be determined");
        en("report.advisory.noSummary", "See the source advisory");
        // Dependency graph and inventory
        en("report.graph.title", "</tbody></table><h2>Maven dependency graph (CycloneDX declarations)</h2>");
        en("report.graph.summary", "<div class='notice'>Status: {0} — direct: {1}; transitive: {2}; unclassified: {3}; unknown references: {4}. "
                + "The classification comes only from the relations declared in the SBOM, not from a Maven resolution or a runtime analysis.</div>");
        en("graph.warning.noDependencies", "No CycloneDX dependencies section: direct/transitive cannot be classified.");
        en("graph.warning.noRoot", "Project root missing from the relations: the direct/transitive classification is unknown.");
        en("graph.warning.missingRefs", "bom-ref references missing from the inventory: partial coverage.");
        en("graph.warning.unreachable", "Some components cannot be reached from the declared root.");
        en("graph.warning.bom", "An SBOM does not prove where a version managed by a Maven BOM or a parent POM comes from. Use effective-pom and dependency:tree.");
        en("report.graph.variants", "<h3>Multiple versions in the inventory (Maven conflict not demonstrated)</h3><ul>");
        en("report.graph.header", "<table><thead><tr><th>Component</th><th>Version</th><th>Classification</th><th>Depends on / example path</th></tr></thead><tbody>");
        en("report.graph.none", "<tr><td colspan='4'>Graph not available in this report.</td></tr>");
        en("report.graph.limit", "<p class='notice'>Display limited to 150 components. Use the complete CSV export from the application.</p>");
        en("report.inventory.header", "</tbody></table><h2>Component inventory</h2><table><thead><tr><th>Group</th><th>Artifact</th><th>Version</th></tr></thead><tbody>");
        en("report.footer", "</tbody></table><p class='muted'>LegacyGuard · Self-contained HTML report, printable as PDF · OSV information may change after the scan.</p></body></html>");
        // CSV exports: headers and the cells written for people (coded values never change)
        en("csv.vulnerabilities.header", "OSV ID,Component,Version,Severity (declared or computed from CVSS v3),Severity source,Computed CVSS v3 base score,CVSS vector,Indicative priority,CVE / Aliases,CISA KEV,CVE listed in KEV,EPSS 30 days (FIRST),EPSS percentile,Fixed versions cited,Description,Enrichment status,OSV URL");
        en("csv.enriched.yes", "Detailed");
        en("csv.enriched.no", "Identifier only");
        en("csv.remediations.header", "Component,Installed version,Indicative priority,OSV advisories,OSV metadata,Indicative candidate,Common OSV fixed threshold (not validated),Change type,Target status,Target change type,Maven Central publication,Common family target,Stay on the major version,Advisories remaining if the major version is kept,Verification,Caveat");
        en("csv.dependencies.header", "Component,Version,Declared classification,Depth,Number of parents,Example path,BOM management");
        en("csv.gaps.header", "SBOM index,Component,Version,Reason code,Reason,Recommended action");
        en("csv.gaps.historic", "Diagnostic not available for this historic report");
        en("csv.gaps.historicAction", "Run an OSV analysis again to get a per-component diagnostic");
    }
}
