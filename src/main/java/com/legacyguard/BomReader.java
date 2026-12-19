package com.legacyguard;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal reader for a Maven BOM's &lt;dependencyManagement&gt; (no XML parser: no DTD, entity or
 * external resource handling). Versions written as ${property} are resolved from the same POM's
 * &lt;properties&gt; and ${project.version}; anything unresolved is dropped, never guessed.
 */
public final class BomReader {
    private BomReader() {}

    /** One managed entry; {@code imported} marks a BOM pulled in with &lt;scope&gt;import&lt;/scope&gt;. */
    public record Managed(String groupId, String artifactId, String version, boolean imported, String versionProperty) {
        public String coordinate() { return groupId + ":" + artifactId; }
    }

    private static final int MAX_TEXT = 1024 * 1024;
    private static final Pattern COMMENT = Pattern.compile("<!--.*?-->", Pattern.DOTALL);
    private static final Pattern PROPERTIES = Pattern.compile("<properties>(.*?)</properties>", Pattern.DOTALL);
    private static final Pattern PROPERTY = Pattern.compile("<([A-Za-z0-9_.\\-]{1,100})>\\s*([^<]{0,200}?)\\s*</\\1>");
    private static final Pattern MANAGEMENT = Pattern.compile("<dependencyManagement>(.*?)</dependencyManagement>", Pattern.DOTALL);
    private static final Pattern DEPENDENCY = Pattern.compile("<dependency>(.*?)</dependency>", Pattern.DOTALL);
    private static final Pattern REF = Pattern.compile("\\$\\{([A-Za-z0-9_.\\-]{1,100})}");
    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_.\\-]{1,120}");

    private static String tag(String block, String name) {
        Matcher m = Pattern.compile("<" + name + ">\\s*([^<]{0,200}?)\\s*</" + name + ">").matcher(block);
        return m.find() ? m.group(1) : "";
    }

    private static String resolve(String value, Map<String,String> properties) {
        String current = value;
        for (int i = 0; i < 10 && current.contains("${"); i++) {
            Matcher m = REF.matcher(current);
            StringBuilder out = new StringBuilder();
            while (m.find()) {
                String replacement = properties.get(m.group(1));
                if (replacement == null) return "";
                m.appendReplacement(out, Matcher.quoteReplacement(replacement));
            }
            m.appendTail(out);
            current = out.toString();
        }
        return current.contains("${") ? "" : current;
    }

    /** Managed dependencies of a BOM whose own version is {@code bomVersion}. */
    public static List<Managed> read(String pom, String bomVersion) { return read(pom, bomVersion, Map.of()); }

    /**
     * Same, with properties inherited from the importing BOM when this POM uses them without defining
     * them (kotlin-bom uses ${kotlin.version}, the very property Spring Boot sets for its version).
     */
    public static List<Managed> read(String pom, String bomVersion, Map<String,String> inherited) {
        if (pom == null || pom.length() > MAX_TEXT) return List.of();
        String text = COMMENT.matcher(pom).replaceAll("");
        Map<String,String> properties = new LinkedHashMap<>();
        properties.put("project.version", bomVersion);
        properties.put("revision", bomVersion);
        // project.groupId: the POM's own <groupId>, outside any <parent> block.
        Matcher ownGroup = Pattern.compile("<groupId>\\s*([A-Za-z0-9_.\\-]{1,120})\\s*</groupId>")
                .matcher(Pattern.compile("<parent>.*?</parent>", Pattern.DOTALL).matcher(text).replaceFirst(""));
        if (ownGroup.find()) properties.put("project.groupId", ownGroup.group(1));
        Matcher props = PROPERTIES.matcher(text);
        if (props.find()) {
            Matcher p = PROPERTY.matcher(props.group(1));
            while (p.find() && properties.size() < 2_000) properties.putIfAbsent(p.group(1), p.group(2));
        }
        inherited.forEach(properties::putIfAbsent);
        Matcher management = MANAGEMENT.matcher(text);
        if (!management.find()) return List.of();
        List<Managed> out = new ArrayList<>();
        Matcher dep = DEPENDENCY.matcher(management.group(1));
        while (dep.find() && out.size() < 5_000) {
            String block = dep.group(1);
            String group = resolve(tag(block, "groupId"), properties), artifact = resolve(tag(block, "artifactId"), properties);
            String rawVersion = tag(block, "version");
            String version = resolve(rawVersion, properties);
            Matcher single = REF.matcher(rawVersion);
            String property = single.matches() ? single.group(1) : "";
            if (!SAFE.matcher(group).matches() || !SAFE.matcher(artifact).matches()
                    || !SAFE.matcher(version).matches()) continue;
            boolean imported = "import".equals(tag(block, "scope"));
            out.add(new Managed(group, artifact, version, imported, property));
        }
        return List.copyOf(out);
    }
}
