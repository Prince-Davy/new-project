package com.legacyguard;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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

    public record Vulnerability(String id, String component, String version, String sourceUrl) {
        public Map<String,Object> toMap() {
            return Map.of("id", id, "component", component, "version", version, "sourceUrl", sourceUrl);
        }
        public static Vulnerability fromMap(Map<String,Object> m) {
            return new Vulnerability(Json.string(m.get("id")), Json.string(m.get("component")),
                    Json.string(m.get("version")), Json.string(m.get("sourceUrl")));
        }
    }

    public record Scan(String id, String project, String createdAt, String status, Integer riskScore,
                       String springBootVersion, String javaVersion,
                       List<Component> components, List<Vulnerability> vulnerabilities,
                       List<String> recommendations, List<String> warnings) {
        public Map<String,Object> toMap(boolean includeComponents) {
            Map<String,Object> data = new LinkedHashMap<>();
            data.put("id", id); data.put("project", project); data.put("createdAt", createdAt);
            data.put("status", status); data.put("riskScore", riskScore);
            data.put("springBootVersion", springBootVersion); data.put("javaVersion", javaVersion);
            data.put("componentCount", components.size()); data.put("vulnerabilityCount", vulnerabilities.size());
            data.put("vulnerabilities", vulnerabilities.stream().map(Vulnerability::toMap).toList());
            data.put("recommendations", recommendations); data.put("warnings", warnings);
            if (includeComponents) data.put("components", components.stream().map(Component::toMap).toList());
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
                    List.copyOf(cs), List.copyOf(vs), List.copyOf(recs), List.copyOf(warns));
        }
    }
}