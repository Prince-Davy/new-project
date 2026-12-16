package com.legacyguard;

import com.legacyguard.ScanModel.Component;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Imports CycloneDX JSON without running code from the analyzed repository. */
public final class SbomParser {
    public record Inventory(String project, String javaVersion, String springBootVersion, List<Component> components, DependencyGraph.Data graph) {}

    public Inventory read(String json) {
        Map<String,Object> bom = Json.object(Json.parse(json));
        if (!"CycloneDX".equals(bom.get("bomFormat")))
            throw new IllegalArgumentException("Expected CycloneDX JSON (bomFormat: CycloneDX)");
        if (!Json.string(bom.get("specVersion")).startsWith("1."))
            throw new IllegalArgumentException("Unsupported CycloneDX specVersion");
        Map<String,Object> metadata = Json.objectOrEmpty(bom.get("metadata"));
        Map<String,Object> root = Json.objectOrEmpty(metadata.get("component"));
        String project = Json.string(root.get("name"));
        if (project.isBlank()) project = "Imported SBOM";
        String javaVersion = "";
        for (Object prop : Json.arrayOrEmpty(metadata.get("properties"))) {
            var item = Json.objectOrEmpty(prop);
            if ("legacyguard:java-version".equals(item.get("name"))) javaVersion = Json.string(item.get("value"));
        }
        List<Object> entries = Json.arrayOrEmpty(bom.get("components"));
        if (entries.size() > 10_000) throw new IllegalArgumentException("SBOM has more than 10000 components");
        List<Component> components = new ArrayList<>();
        LinkedHashSet<String> seen = new LinkedHashSet<>();
        String bootVersion = "";
        for (Object entry : entries) {
            Map<String,Object> raw = Json.object(entry);
            String name = limit(Json.string(raw.get("name")));
            if (name.isBlank()) continue;
            String group = limit(Json.string(raw.get("group")));
            String version = limit(Json.string(raw.get("version")));
            String purl = limit(Json.string(raw.get("purl")));
            String type = limit(Json.string(raw.get("type")));
            Component component = new Component(name, group, version, purl, type);
            String key = group + "/" + name + "/" + version + "/" + purl;
            if (!seen.add(key)) continue;
            components.add(component);
            if ("org.springframework.boot".equals(group) && "spring-boot".equals(name)) bootVersion = version;
            if (javaVersion.isBlank() && "openjdk".equalsIgnoreCase(name)) javaVersion = version;
        }
        return new Inventory(limit(project), javaVersion, bootVersion, List.copyOf(components), DependencyGraph.fromCycloneDx(bom));
    }

    private static String limit(String s) { return s.length() <= 300 ? s : s.substring(0, 300); }
}