package com.legacyguard;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Stable persistence model. New fields have defaults so v0.1 reports remain readable. */
public final class ScanModel {
    private ScanModel() {}

    public record Component(String name, String group, String version, String purl, String type) {
        public Map<String,Object> toMap() {
            return Map.of("name", name, "group", group, "version", version, "purl", purl, "type", type);
        }
        public static Component fromMap(Map<String,Object> m) {
            return new Component(Json.string(m.get("name")), Json.string(m.get("group")),
                    Json.string(m.get("version")), Json.string(m.get("purl")), Json.string(m.get("type")));
        }
        public String coordinate() { return group.isBlank() ? name : group + ":" + name; }
    }

    /** OSV source data only; no automatic claim that a vulnerability is exploitable or fixed. */
    public record Vulnerability(String id, String component, String version, String sourceUrl,
                                String summary, List<String> aliases, String severity,
                                String severitySource, String cvssVector, List<String> fixedVersions,
                                String published, boolean enriched, boolean withdrawn) {
        public Vulnerability {
            aliases = List.copyOf(aliases);
            fixedVersions = List.copyOf(fixedVersions);
        }
        public Vulnerability(String id, String component, String version, String sourceUrl) {
            this(id, component, version, sourceUrl, "", List.of(), "UNKNOWN", "", "", List.of(), "", false, false);
        }
        public String triage() {
            if (withdrawn) return "REVIEW";
            return switch (severity) {
                case "CRITICAL" -> "P0";
                case "HIGH" -> "P1";
                case "MEDIUM", "MODERATE" -> "P2";
                case "LOW" -> "P3";
                default -> "REVIEW";
            };
        }
        public Map<String,Object> toMap() {
            Map<String,Object> m = new LinkedHashMap<>();
            m.put("id", id); m.put("component", component); m.put("version", version);
            m.put("sourceUrl", sourceUrl); m.put("summary", summary); m.put("aliases", aliases);
            m.put("severity", severity); m.put("severitySource", severitySource);
            m.put("cvssVector", cvssVector);
            var parsedCvss = CvssV3.assess(cvssVector);
            m.put("cvssBaseScore", parsedCvss.map(CvssV3.Score::base).orElse(null));
            m.put("cvssVersion", parsedCvss.map(CvssV3.Score::version).orElse(""));
            m.put("fixedVersions", fixedVersions);
            m.put("published", published); m.put("enriched", enriched);
            m.put("withdrawn", withdrawn); m.put("triage", triage());
            return m;
        }
        public static Vulnerability fromMap(Map<String,Object> m) {
            return new Vulnerability(Json.string(m.get("id")), Json.string(m.get("component")),
                    Json.string(m.get("version")), Json.string(m.get("sourceUrl")),
                    Json.string(m.get("summary")), strings(m.get("aliases")),
                    blankAsUnknown(Json.string(m.get("severity"))),
                    Json.string(m.get("severitySource")), Json.string(m.get("cvssVector")),
                    strings(m.get("fixedVersions")), Json.string(m.get("published")),
                    Boolean.TRUE.equals(m.get("enriched")), Boolean.TRUE.equals(m.get("withdrawn")));
        }
        private static String blankAsUnknown(String value) { return value.isBlank() ? "UNKNOWN" : value; }
        private static List<String> strings(Object value) {
            List<String> out = new ArrayList<>();
            for (Object x : Json.arrayOrEmpty(value)) out.add(Json.string(x));
            return List.copyOf(out);
        }
    }

    /** OSV coverage describes confirmed query responses against SBOM inventory entries.
     * It is NOT a measure of application security or SBOM completeness. */
    public record OsvCoverage(boolean available, int total, int queried) {
        public OsvCoverage {
            if (total < 0 || total > 10_000 || queried < 0 || queried > total)
                throw new IllegalArgumentException("Invalid OSV coverage counts");
            if (!available && (total != 0 || queried != 0))
                throw new IllegalArgumentException("Unavailable OSV coverage cannot carry counts");
        }
        public static OsvCoverage unavailable() { return new OsvCoverage(false, 0, 0); }
        public Map<String,Object> toMap() {
            return Map.of("available", available, "total", total,
                    "queried", queried, "notQueried", total - queried);
        }
        public static OsvCoverage fromMap(Object value) {
            if (!(value instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available")))
                return unavailable(); // Pre-V1.3 scans lack measurements; never invent coverage.
            if (!(raw.get("total") instanceof Number t) || !(raw.get("queried") instanceof Number q))
                return unavailable();
            long total = t.longValue(), queried = q.longValue();
            if (total < 0 || total > 10_000 || queried < 0 || queried > total
                    || t.doubleValue() != total || q.doubleValue() != queried)
                return unavailable();
            return new OsvCoverage(true, (int) total, (int) queried);
        }
    }

    /** Exact per-component lookup gaps. Values come from the supplied SBOM and OSV response state.
     * "Not queried" is not synonymous with "vulnerable". */
    public record OsvGap(int index, String component, String version, String reason) {
        public OsvGap {
            if (index < 0 || index >= 10_000 || component == null || component.length() > 610
                    || version == null || version.length() > 300 || !validReason(reason))
                throw new IllegalArgumentException("Invalid OSV gap");
        }
        private static boolean validReason(String reason) {
            return switch (reason) {
                case "MISSING_COORDINATES", "MISSING_VERSION", "UNSUPPORTED_ECOSYSTEM",
                     "QUERY_LIMIT", "OSV_REQUEST_FAILED", "OSV_INVALID_RESPONSE",
                     "OSV_PAGINATION_LIMIT", "NOT_ATTEMPTED_AFTER_FAILURE", "NOT_REQUESTED" -> true;
                default -> false;
            };
        }
        public String title() {
            return switch (reason) {
                case "MISSING_COORDINATES" -> "Coordonnées Maven incomplètes";
                case "MISSING_VERSION" -> "Version absente";
                case "UNSUPPORTED_ECOSYSTEM" -> "Écosystème non pris en charge par ce contrôle Maven";
                case "QUERY_LIMIT" -> "Limite de 1 000 requêtes atteinte";
                case "OSV_REQUEST_FAILED" -> "Requête OSV interrompue";
                case "OSV_INVALID_RESPONSE" -> "Réponse OSV inexploitable";
                case "OSV_PAGINATION_LIMIT" -> "Pagination OSV inachevée";
                case "NOT_ATTEMPTED_AFTER_FAILURE" -> "Non interrogé après une interruption";
                case "NOT_REQUESTED" -> "Recherche OSV non activée";
                default -> "Motif non déterminé";
            };
        }
        public String action() {
            return switch (reason) {
                case "MISSING_COORDINATES" -> "Vérifier groupId/artifactId dans le SBOM et sa génération Maven.";
                case "MISSING_VERSION" -> "Générer un SBOM avec les versions Maven réellement résolues.";
                case "UNSUPPORTED_ECOSYSTEM" -> "Utiliser un analyseur compatible avec cet écosystème ; ne pas le déclarer Maven artificiellement.";
                case "QUERY_LIMIT" -> "Réaliser des contrôles par périmètre réduit ; vérifier les dépendances restantes.";
                case "OSV_REQUEST_FAILED" -> "Contrôler la connectivité et la disponibilité d’OSV, puis relancer.";
                case "OSV_INVALID_RESPONSE" -> "Examiner la réponse OSV et réessayer la recherche.";
                case "OSV_PAGINATION_LIMIT" -> "Réduire le périmètre ou compléter la recherche manuellement.";
                case "NOT_ATTEMPTED_AFTER_FAILURE" -> "Relancer l’analyse après résolution de l’erreur précédente.";
                case "NOT_REQUESTED" -> "Relancer l’analyse en activant la recherche OSV en ligne.";
                default -> "Examiner la dépendance et le périmètre de l’analyse.";
            };
        }
        public Map<String,Object> toMap() {
            return Map.of("index", index, "component", component, "version", version, "reason", reason);
        }
        public static OsvGap fromMap(Map<String,Object> value) {
            Object index = value.get("index");
            if (!(index instanceof Number n) || n.longValue() != n.doubleValue()
                    || n.longValue() < 0 || n.longValue() >= 10_000)
                throw new IllegalArgumentException("Invalid OSV gap index");
            return new OsvGap(n.intValue(), Json.string(value.get("component")),
                    Json.string(value.get("version")), Json.string(value.get("reason")));
        }
    }

    /** Old scans have no query-level evidence. Never recreate unqueried reasons from a status alone. */
    public record OsvDiagnostics(boolean available, List<OsvGap> gaps) {
        public OsvDiagnostics {
            gaps = List.copyOf(gaps);
            if (gaps.size() > 10_000 || (!available && !gaps.isEmpty()))
                throw new IllegalArgumentException("Invalid OSV diagnostics");
        }
        public static OsvDiagnostics unavailable() { return new OsvDiagnostics(false, List.of()); }
        public Map<String,Object> toMap() {
            return Map.of("available", available, "gaps", gaps.stream().map(OsvGap::toMap).toList());
        }
        public static OsvDiagnostics fromMap(Object value) {
            if (!(value instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available")))
                return unavailable();
            if (!(raw.get("gaps") instanceof List<?> entries) || entries.size() > 10_000)
                return unavailable();
            try {
                var gaps = new ArrayList<OsvGap>();
                var indices = new java.util.HashSet<Integer>();
                for (Object entry : entries) {
                    var gap = OsvGap.fromMap(Json.object(entry));
                    if (!indices.add(gap.index())) return unavailable();
                    gaps.add(gap);
                }
                return new OsvDiagnostics(true, List.copyOf(gaps));
            } catch (RuntimeException ex) {
                return unavailable(); // A malformed optional extension must not hide a historical scan.
            }
        }
    }

    /** V1.8: measured workload for this scan, NOT a latency SLA or security score. */
    public record OsvPerformance(boolean available, int uniqueEligible, int reusedEntries,
                                 int batchRequests, int detailRequests, long durationMillis) {
        public OsvPerformance {
            if (uniqueEligible < 0 || uniqueEligible > 10_000 || reusedEntries < 0
                    || reusedEntries > 10_000 || batchRequests < 0 || batchRequests > 1000
                    || detailRequests < 0 || detailRequests > 1000 || durationMillis < 0
                    || durationMillis > 86_400_000L)
                throw new IllegalArgumentException("Invalid OSV performance counters");
            if (!available && (uniqueEligible != 0 || reusedEntries != 0 || batchRequests != 0
                    || detailRequests != 0 || durationMillis != 0))
                throw new IllegalArgumentException("Unavailable performance cannot carry counters");
        }
        public static OsvPerformance unavailable() {
            return new OsvPerformance(false, 0, 0, 0, 0, 0);
        }
        public Map<String,Object> toMap() {
            return Map.of("available", available, "uniqueEligible", uniqueEligible,
                    "reusedEntries", reusedEntries, "batchRequests", batchRequests,
                    "detailRequests", detailRequests, "durationMillis", durationMillis);
        }
        public static OsvPerformance fromMap(Object value) {
            if (!(value instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available")))
                return unavailable(); // Older scans never measured request-level work.
            try {
                long unique = count(raw.get("uniqueEligible"));
                long reused = count(raw.get("reusedEntries"));
                long batch = count(raw.get("batchRequests"));
                long details = count(raw.get("detailRequests"));
                long duration = count(raw.get("durationMillis"));
                return new OsvPerformance(true, Math.toIntExact(unique), Math.toIntExact(reused),
                        Math.toIntExact(batch), Math.toIntExact(details), duration);
            } catch (RuntimeException ex) {
                return unavailable(); // A malformed optional extension must not hide a historical scan.
            }
        }
        private static long count(Object value) {
            if (!(value instanceof Number n) || n.doubleValue() != n.longValue())
                throw new IllegalArgumentException("Invalid OSV workload counter");
            return n.longValue();
        }
    }

    public record Scan(String id, String project, String createdAt, String status, Integer riskScore,
                       String springBootVersion, String javaVersion,
                       List<Component> components, List<Vulnerability> vulnerabilities,
                       List<String> recommendations, List<String> warnings,
                       DependencyGraph.Data graph, OsvCoverage osvCoverage, OsvDiagnostics osvDiagnostics,
                       OsvPerformance osvPerformance) {
        public Scan {
            graph = graph == null ? DependencyGraph.Data.empty() : graph;
            osvCoverage = osvCoverage == null ? OsvCoverage.unavailable() : osvCoverage;
            osvDiagnostics = osvDiagnostics == null ? OsvDiagnostics.unavailable() : osvDiagnostics;
            osvPerformance = osvPerformance == null ? OsvPerformance.unavailable() : osvPerformance;
        }
        /** Retains the V1.4 constructor signature and old scan factories. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings,
                    DependencyGraph.Data graph, OsvCoverage osvCoverage, OsvDiagnostics osvDiagnostics) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, osvCoverage,
                    osvDiagnostics, OsvPerformance.unavailable());
        }
        /** Retains the V1.3 constructor signature. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings,
                    DependencyGraph.Data graph, OsvCoverage osvCoverage) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, osvCoverage,
                    OsvDiagnostics.unavailable());
        }
        /** Retains source compatibility for existing graph-aware test and scan factories. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings, DependencyGraph.Data graph) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, OsvCoverage.unavailable());
        }
        /** Retains source compatibility for existing tests and legacy scan factories. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, DependencyGraph.Data.empty());
        }
        public Map<String,Object> toMap(boolean includeComponents) {
            Map<String,Object> data = new LinkedHashMap<>();
            data.put("id", id); data.put("project", project); data.put("createdAt", createdAt);
            data.put("status", status); data.put("riskScore", riskScore);
            data.put("springBootVersion", springBootVersion); data.put("javaVersion", javaVersion);
            data.put("componentCount", components.size()); data.put("vulnerabilityCount", vulnerabilities.size());
            data.put("vulnerabilities", vulnerabilities.stream().map(Vulnerability::toMap).toList());
            data.put("recommendations", recommendations); data.put("warnings", warnings);
            data.put("osvCoverage", osvCoverage.toMap());
            data.put("osvPerformance", osvPerformance.toMap());
            if (includeComponents) {
                data.put("migrationPlan", MigrationPlanner.forScan(this));
                data.put("remediationPlan", RemediationPlanner.forScan(this));
                data.put("components", components.stream().map(Component::toMap).toList());
                data.put("dependencyGraph", graph.toMap());
                data.put("dependencyAnalysis", DependencyGraph.forScan(this));
                data.put("osvDiagnostics", osvDiagnostics.toMap());
            }
            return data;
        }
        public static Scan fromMap(Map<String,Object> data) {
            var cs = new ArrayList<Component>();
            for (var x : Json.arrayOrEmpty(data.get("components"))) cs.add(Component.fromMap(Json.object(x)));
            var vs = new ArrayList<Vulnerability>();
            for (var x : Json.arrayOrEmpty(data.get("vulnerabilities"))) vs.add(Vulnerability.fromMap(Json.object(x)));
            var recs = new ArrayList<String>();
            for (var x : Json.arrayOrEmpty(data.get("recommendations"))) recs.add(Json.string(x));
            var warns = new ArrayList<String>();
            for (var x : Json.arrayOrEmpty(data.get("warnings"))) warns.add(Json.string(x));
            Object score = data.get("riskScore");
            var coverage = OsvCoverage.fromMap(data.get("osvCoverage"));
            var diagnostics = OsvDiagnostics.fromMap(data.get("osvDiagnostics"));
            if (diagnostics.available() && (!coverage.available()
                    || diagnostics.gaps().size() != coverage.total() - coverage.queried()
                    || diagnostics.gaps().stream().anyMatch(g -> g.index() >= coverage.total()))) {
                diagnostics = OsvDiagnostics.unavailable(); // Fail closed on inconsistent optional evidence.
            }
            var performance = OsvPerformance.fromMap(data.get("osvPerformance"));
            if (performance.available() && (!coverage.available()
                    || performance.uniqueEligible() + performance.reusedEntries() > coverage.total())) {
                performance = OsvPerformance.unavailable(); // Workload cannot exceed imported SBOM.
            }
            return new Scan(Json.string(data.get("id")), Json.string(data.get("project")),
                    Json.string(data.get("createdAt")), Json.string(data.get("status")),
                    score instanceof Number n ? n.intValue() : null,
                    Json.string(data.get("springBootVersion")), Json.string(data.get("javaVersion")),
                    List.copyOf(cs), List.copyOf(vs), List.copyOf(recs), List.copyOf(warns),
                    DependencyGraph.Data.fromMap(data.get("dependencyGraph")),
                    coverage, diagnostics, performance);
        }
    }
}