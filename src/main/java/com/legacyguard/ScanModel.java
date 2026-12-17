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
            m.put("cvssVector", cvssVector); m.put("fixedVersions", fixedVersions);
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

    public record Scan(String id, String project, String createdAt, String status, Integer riskScore,
                       String springBootVersion, String javaVersion,
                       List<Component> components, List<Vulnerability> vulnerabilities,
                       List<String> recommendations, List<String> warnings,
                       DependencyGraph.Data graph, OsvCoverage osvCoverage) {
        public Scan {
            graph = graph == null ? DependencyGraph.Data.empty() : graph;
            osvCoverage = osvCoverage == null ? OsvCoverage.unavailable() : osvCoverage;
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
            if (includeComponents) {
                data.put("migrationPlan", MigrationPlanner.forScan(this));
                data.put("remediationPlan", RemediationPlanner.forScan(this));
                data.put("components", components.stream().map(Component::toMap).toList());
                data.put("dependencyGraph", graph.toMap());
                data.put("dependencyAnalysis", DependencyGraph.forScan(this));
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
            return new Scan(Json.string(data.get("id")), Json.string(data.get("project")),
                    Json.string(data.get("createdAt")), Json.string(data.get("status")),
                    score instanceof Number n ? n.intValue() : null,
                    Json.string(data.get("springBootVersion")), Json.string(data.get("javaVersion")),
                    List.copyOf(cs), List.copyOf(vs), List.copyOf(recs), List.copyOf(warns),
                    DependencyGraph.Data.fromMap(data.get("dependencyGraph")),
                    OsvCoverage.fromMap(data.get("osvCoverage")));
        }
    }
}