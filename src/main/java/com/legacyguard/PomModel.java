package com.legacyguard;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Read-only view of a pom.xml that keeps the exact text position of every element, so that a version can be
 * changed where it is written without touching anything else (formatting and comments preserved).
 * A small tokenizer is used on purpose: DOCTYPE, entities and external resources are rejected, never resolved.
 */
public final class PomModel {
    /** An element with its text offsets: [start, end) for the whole element, [contentStart, contentEnd) inside. */
    public record Element(String path, String name, int start, int contentStart, int contentEnd, int end) {
        public boolean selfClosing() { return contentStart == contentEnd && contentStart == end; }
    }

    /** One &lt;dependency&gt; with the raw &lt;version&gt; text ("" when absent) and its version element. */
    public record Dependency(String groupId, String artifactId, String rawVersion, String scope, String type,
                             Element element, Element version, boolean optional) {
        public Dependency(String groupId, String artifactId, String rawVersion, String scope, String type, Element element, Element version) {
            this(groupId, artifactId, rawVersion, scope, type, element, version, false);
        }
        public String coordinate() { return groupId + ":" + artifactId; }
    }

    private static final int MAX_TEXT = 2 * 1024 * 1024;
    public final String text;
    public final List<Element> elements;

    private PomModel(String text, List<Element> elements) {
        this.text = text;
        this.elements = elements;
    }

    public static PomModel parse(String text) {
        if (text == null || text.isBlank()) throw new IllegalArgumentException("pom.xml vide");
        if (text.length() > MAX_TEXT) throw new IllegalArgumentException("pom.xml trop volumineux (2 Mo maximum)");
        if (text.contains("<!DOCTYPE") || text.contains("<!ENTITY"))
            throw new IllegalArgumentException("pom.xml refusé : DOCTYPE et entités XML ne sont pas acceptés");
        List<Element> out = new ArrayList<>();
        List<String> stack = new ArrayList<>();
        List<int[]> opens = new ArrayList<>();   // {start, contentStart}
        int i = 0;
        while (true) {
            int lt = text.indexOf('<', i);
            if (lt < 0) break;
            if (text.startsWith("<!--", lt)) { i = end(text, text.indexOf("-->", lt + 4), 3); continue; }
            if (text.startsWith("<![CDATA[", lt)) { i = end(text, text.indexOf("]]>", lt + 9), 3); continue; }
            if (text.startsWith("<?", lt)) { i = end(text, text.indexOf("?>", lt + 2), 2); continue; }
            int gt = tagEnd(text, lt);
            String inner = text.substring(lt + 1, gt).trim();
            if (inner.startsWith("/")) {
                String name = inner.substring(1).trim();
                if (stack.isEmpty() || !stack.get(stack.size() - 1).equals(name))
                    throw new IllegalArgumentException("pom.xml mal formé près de </" + name + ">");
                int[] open = opens.remove(opens.size() - 1);
                String path = String.join("/", stack);
                stack.remove(stack.size() - 1);
                out.add(new Element(path, name, open[0], open[1], lt, gt + 1));
            } else {
                boolean selfClosing = inner.endsWith("/");
                String name = inner.split("[\\s/]", 2)[0];
                if (!name.matches("[A-Za-z_][A-Za-z0-9_.:\\-]{0,120}")) throw new IllegalArgumentException("pom.xml : balise invalide");
                if (selfClosing) {
                    String path = stack.isEmpty() ? name : String.join("/", stack) + "/" + name;
                    out.add(new Element(path, name, lt, gt + 1, gt + 1, gt + 1));
                } else {
                    stack.add(name);
                    opens.add(new int[] {lt, gt + 1});
                    if (stack.size() > 64) throw new IllegalArgumentException("pom.xml trop profond");
                }
            }
            i = gt + 1;
        }
        if (!stack.isEmpty()) throw new IllegalArgumentException("pom.xml mal formé : <" + stack.get(stack.size() - 1) + "> non fermée");
        if (out.stream().noneMatch(e -> e.path().equals("project")))
            throw new IllegalArgumentException("Ce fichier n'est pas un pom.xml Maven (pas d'élément <project>)");
        out.sort(java.util.Comparator.comparingInt(Element::start));
        return new PomModel(text, List.copyOf(out));
    }

    private static int end(String text, int found, int length) {
        if (found < 0) throw new IllegalArgumentException("pom.xml mal formé : commentaire ou section non fermé");
        return found + length;
    }

    private static int tagEnd(String text, int lt) {
        char quote = 0;
        for (int j = lt + 1; j < text.length(); j++) {
            char c = text.charAt(j);
            if (quote != 0) { if (c == quote) quote = 0; }
            else if (c == '"' || c == '\'') quote = c;
            else if (c == '>') return j;
        }
        throw new IllegalArgumentException("pom.xml mal formé : balise non fermée");
    }

    public String content(Element e) {
        return e == null || e.selfClosing() ? "" : text.substring(e.contentStart(), e.contentEnd()).trim();
    }

    public List<Element> all(String path) {
        return elements.stream().filter(e -> e.path().equals(path)).toList();
    }

    public Optional<Element> first(String path) {
        return elements.stream().filter(e -> e.path().equals(path)).findFirst();
    }

    /** Direct child of {@code parent} named {@code name}. */
    public Optional<Element> child(Element parent, String name) {
        String path = parent.path() + "/" + name;
        return elements.stream().filter(e -> e.path().equals(path) && e.start() >= parent.contentStart()
                && e.end() <= parent.contentEnd()).findFirst();
    }

    public String childText(Element parent, String name) {
        return child(parent, name).map(this::content).orElse("");
    }

    public Map<String,String> properties() {
        Map<String,String> out = new LinkedHashMap<>();
        first("project/properties").ifPresent(props -> elements.stream()
                .filter(e -> e.path().startsWith("project/properties/") && e.path().indexOf('/', "project/properties/".length()) < 0)
                .forEach(e -> out.putIfAbsent(e.name(), content(e))));
        return out;
    }

    public Optional<Element> property(String name) {
        return first("project/properties/" + name);
    }

    private List<Dependency> dependencies(String containerPath) {
        List<Dependency> out = new ArrayList<>();
        for (Element dep : all(containerPath + "/dependency")) {
            Element version = child(dep, "version").orElse(null);
            out.add(new Dependency(childText(dep, "groupId"), childText(dep, "artifactId"), content(version),
                    childText(dep, "scope"), childText(dep, "type"), dep, version, "true".equals(childText(dep, "optional"))));
        }
        return out;
    }

    /** project/dependencies (not plugin dependencies). */
    public List<Dependency> dependencies() { return dependencies("project/dependencies"); }

    /** project/dependencyManagement/dependencies, imported BOMs included (scope import). */
    public List<Dependency> managed() { return dependencies("project/dependencyManagement/dependencies"); }

    public String parentCoordinate() {
        return first("project/parent").map(p -> childText(p, "groupId") + ":" + childText(p, "artifactId")).orElse("");
    }

    public Optional<Element> parentVersion() {
        return first("project/parent").flatMap(p -> child(p, "version"));
    }

    public boolean multiModule() { return first("project/modules").isPresent(); }

    /** Value of ${name} when the reference is a single property defined in this pom, else null. */
    public String propertyName(String raw) {
        if (raw == null || !raw.matches("\\$\\{[A-Za-z0-9_.\\-]{1,100}}")) return null;
        return raw.substring(2, raw.length() - 1);
    }

    /** Java release declared by the pom (java.version, maven.compiler.release, target or source), "" when absent. */
    public String javaVersion() {
        var props = properties();
        for (String key : List.of("java.version", "maven.compiler.release", "maven.compiler.target", "maven.compiler.source")) {
            String value = props.getOrDefault(key, "");
            String name = propertyName(value);
            if (name != null) value = props.getOrDefault(name, "");
            if (!value.isBlank() && value.matches("[0-9.]{1,6}")) return value.startsWith("1.") ? value.substring(2) : value;
        }
        return "";
    }
}
