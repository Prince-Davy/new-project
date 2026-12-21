package com.legacyguard;

import static com.legacyguard.ReportText.t;

import com.legacyguard.ScanModel.Scan;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * CycloneDX declared dependency topology. No Maven resolution, BOM inference,
 * build execution, or claim of runtime reachability is performed.
 */
public final class DependencyGraph {
    private DependencyGraph() {}
    private static final int MAX_NODES = 10_001;
    private static final int MAX_EDGES = 50_000;

    public record Node(String ref, String component, String version, String type) {
        Map<String,Object> toMap() {
            return Map.of("ref", ref, "component", component, "version", version, "type", type);
        }
        static Node fromMap(Map<String,Object> m) {
            return new Node(Json.string(m.get("ref")), Json.string(m.get("component")),
                    Json.string(m.get("version")), Json.string(m.get("type")));
        }
    }
    public record Relation(String ref, List<String> dependsOn) {
        public Relation { dependsOn = List.copyOf(dependsOn); }
        Map<String,Object> toMap() { return Map.of("ref", ref, "dependsOn", dependsOn); }
        static Relation fromMap(Map<String,Object> m) {
            List<String> edges = new ArrayList<>();
            for (Object x : Json.arrayOrEmpty(m.get("dependsOn"))) {
                String value = Json.string(x);
                if (!value.isBlank()) edges.add(value);
            }
            return new Relation(Json.string(m.get("ref")), edges);
        }
    }
    public record Data(boolean declared, String rootRef, List<Node> nodes, List<Relation> relations) {
        public Data { nodes = List.copyOf(nodes); relations = List.copyOf(relations); }
        public static Data empty() { return new Data(false, "", List.of(), List.of()); }
        public Map<String,Object> toMap() {
            return Map.of("declared", declared, "rootRef", rootRef,
                    "nodes", nodes.stream().map(Node::toMap).toList(),
                    "relations", relations.stream().map(Relation::toMap).toList());
        }
        public static Data fromMap(Object raw) {
            if (!(raw instanceof Map<?,?>)) return empty();
            var m = Json.object(raw);
            List<Node> nodes = new ArrayList<>();
            for (Object x : Json.arrayOrEmpty(m.get("nodes"))) {
                if (nodes.size() >= MAX_NODES) break;
                nodes.add(Node.fromMap(Json.object(x)));
            }
            List<Relation> relations = new ArrayList<>();
            int edges = 0;
            for (Object x : Json.arrayOrEmpty(m.get("relations"))) {
                if (relations.size() >= MAX_NODES || edges >= MAX_EDGES) break;
                Relation r = Relation.fromMap(Json.object(x));
                if (edges + r.dependsOn().size() > MAX_EDGES) break;
                edges += r.dependsOn().size();
                relations.add(r);
            }
            return new Data(Boolean.TRUE.equals(m.get("declared")), Json.string(m.get("rootRef")), nodes, relations);
        }
    }

    /** Read bom-ref/dependsOn verbatim; do not infer direct dependencies from list order. */
    public static Data fromCycloneDx(Map<String,Object> bom) {
        Map<String,Object> root = Json.objectOrEmpty(Json.objectOrEmpty(bom.get("metadata")).get("component"));
        String rootRef = id(root.get("bom-ref"));
        if (rootRef.isBlank()) rootRef = id(root.get("purl"));
        List<Node> nodes = new ArrayList<>();
        if (!rootRef.isBlank()) nodes.add(node(rootRef, root));
        Set<String> seen = new HashSet<>();
        if (!rootRef.isBlank()) seen.add(rootRef);
        for (Object item : Json.arrayOrEmpty(bom.get("components"))) {
            Map<String,Object> m = Json.object(item);
            String ref = id(m.get("bom-ref"));
            if (ref.isBlank()) ref = id(m.get("purl"));
            if (ref.isBlank() || !seen.add(ref)) continue;
            if (nodes.size() >= MAX_NODES) throw new IllegalArgumentException("Dependency graph has too many components");
            nodes.add(node(ref, m));
        }
        boolean declared = bom.containsKey("dependencies");
        List<Relation> relations = new ArrayList<>();
        int total = 0;
        for (Object item : Json.arrayOrEmpty(bom.get("dependencies"))) {
            Map<String,Object> m = Json.object(item);
            String ref = id(m.get("ref"));
            if (ref.isBlank()) continue;
            LinkedHashSet<String> children = new LinkedHashSet<>();
            for (Object child : Json.arrayOrEmpty(m.get("dependsOn"))) {
                String dep = id(child);
                if (!dep.isBlank()) children.add(dep);
            }
            total += children.size();
            if (total > MAX_EDGES || relations.size() >= MAX_NODES)
                throw new IllegalArgumentException("Dependency graph exceeds 50000 edges or 10001 declarations");
            relations.add(new Relation(ref, List.copyOf(children)));
        }
        return new Data(declared, rootRef, nodes, relations);
    }
    private static String id(Object raw) {
        String value = Json.string(raw);
        return value.length() > 350 ? "" : value;
    }
    private static Node node(String ref, Map<String,Object> m) {
        String group = Json.string(m.get("group")), name = Json.string(m.get("name"));
        String component = group.isBlank() ? name : group + ":" + name;
        return new Node(ref, cut(component, 350), cut(Json.string(m.get("version")), 100),
                cut(Json.string(m.get("type")), 80));
    }
    private static String cut(String s, int n) { return s.length() > n ? s.substring(0,n) : s; }

    public static Map<String,Object> forScan(Scan scan) { return analyze(scan.graph()); }

    public static Map<String,Object> analyze(Data source) {
        Data data = source == null ? Data.empty() : source;
        Map<String,Node> nodes = new LinkedHashMap<>();
        for (Node node : data.nodes()) nodes.putIfAbsent(node.ref(), node);
        Map<String,Set<String>> adjacency = new LinkedHashMap<>();
        for (Relation relation : data.relations())
            adjacency.computeIfAbsent(relation.ref(), x -> new LinkedHashSet<>()).addAll(relation.dependsOn());
        Set<String> missingRefs = new LinkedHashSet<>();
        for (Map.Entry<String,Set<String>> pair : adjacency.entrySet()) {
            if (!nodes.containsKey(pair.getKey())) missingRefs.add(pair.getKey());
            for (String child : pair.getValue()) if (!nodes.containsKey(child)) missingRefs.add(child);
        }
        boolean canTraverse = data.declared() && !data.rootRef().isBlank() && adjacency.containsKey(data.rootRef())
                && nodes.containsKey(data.rootRef());
        Map<String,Integer> depth = new HashMap<>();
        Map<String,String> parent = new HashMap<>();
        Set<String> direct = new HashSet<>();
        if (canTraverse) {
            ArrayDeque<String> queue = new ArrayDeque<>();
            queue.add(data.rootRef()); depth.put(data.rootRef(), 0);
            direct.addAll(adjacency.get(data.rootRef()));
            while (!queue.isEmpty()) {
                String ref = queue.removeFirst();
                for (String next : adjacency.getOrDefault(ref, Set.of())) {
                    if (!nodes.containsKey(next) || depth.containsKey(next)) continue;
                    depth.put(next, depth.get(ref) + 1);
                    parent.put(next, ref);
                    queue.addLast(next);
                }
            }
        }
        Map<String,Set<String>> reverse = new HashMap<>();
        for (var entry : adjacency.entrySet())
            for (String child : entry.getValue()) reverse.computeIfAbsent(child, x -> new LinkedHashSet<>()).add(entry.getKey());
        List<Map<String,Object>> components = new ArrayList<>();
        int directCount=0, transitiveCount=0, unclassified=0;
        Map<String,Set<String>> versions = new LinkedHashMap<>();
        for (Node n : nodes.values()) {
            if (n.ref().equals(data.rootRef())) continue;
            String classification = !depth.containsKey(n.ref()) ? "UNCLASSIFIED" :
                    direct.contains(n.ref()) ? "DIRECT_DECLARED" : "TRANSITIVE_DECLARED";
            if (classification.equals("DIRECT_DECLARED")) directCount++;
            else if (classification.equals("TRANSITIVE_DECLARED")) transitiveCount++;
            else unclassified++;
            if (!n.component().isBlank() && !n.version().isBlank())
                versions.computeIfAbsent(n.component(), ignored -> new LinkedHashSet<>()).add(n.version());
            Map<String,Object> m = new LinkedHashMap<>();
            m.put("ref", n.ref()); m.put("component", n.component()); m.put("version", n.version());
            m.put("classification", classification); m.put("depth", depth.get(n.ref()));
            m.put("parentCount", reverse.getOrDefault(n.ref(), Set.of()).size());
            m.put("parents", reverse.getOrDefault(n.ref(), Set.of()).stream()
                    .filter(nodes::containsKey).limit(10).map(p -> label(nodes.get(p))).toList());
            m.put("examplePath", path(n.ref(), data.rootRef(), parent, nodes));
            components.add(m);
        }
        components.sort(Comparator.comparing((Map<String,Object> m) -> classificationOrder((String)m.get("classification")))
                .thenComparing(m -> (String)m.get("component")).thenComparing(m -> (String)m.get("version")));
        List<Map<String,Object>> variants = new ArrayList<>();
        for (var e : versions.entrySet()) if (e.getValue().size() > 1) {
            variants.add(Map.of("component",e.getKey(),"versions",List.copyOf(e.getValue()),
                    "interpretation","Multiple versions in the SBOM; not evidence of a Maven resolution conflict."));
        }
        variants.sort(Comparator.comparing(m -> (String)m.get("component")));
        List<String> warnings = new ArrayList<>();
        if (!data.declared()) warnings.add(t("graph.warning.noDependencies", "Aucune section CycloneDX dependencies : impossible de classer direct/transitif."));
        else if (!canTraverse) warnings.add(t("graph.warning.noRoot", "Racine du projet absente des relations : le classement direct/transitif est inconnu."));
        if (!missingRefs.isEmpty()) warnings.add(t("graph.warning.missingRefs", "References bom-ref absentes de l'inventaire : couverture partielle."));
        if (unclassified > 0) warnings.add(t("graph.warning.unreachable", "Certains composants ne sont pas atteignables depuis la racine declaree."));
        warnings.add(t("graph.warning.bom", "Un SBOM ne prouve pas l'origine d'une version geree par un BOM Maven ou un parent POM. Utiliser effective-pom et dependency:tree."));
        String status = !canTraverse ? "UNAVAILABLE" : missingRefs.isEmpty() && unclassified == 0 ? "DECLARED_GRAPH" : "PARTIAL_GRAPH";
        int edgeCount = adjacency.values().stream().mapToInt(Set::size).sum();
        Map<String,Object> summary = new LinkedHashMap<>();
        summary.put("declaredComponents", Math.max(0, nodes.size()- (nodes.containsKey(data.rootRef()) ? 1 : 0)));
        summary.put("declaredEdges", edgeCount);
        summary.put("directDependencies", directCount);
        summary.put("transitiveDependencies", transitiveCount);
        summary.put("unclassifiedComponents", unclassified);
        summary.put("unresolvedRefs", missingRefs.size());
        summary.put("coordinatesWithMultipleVersions", variants.size());
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("status", status); result.put("rootRef", data.rootRef());
        result.put("summary", summary); result.put("components", components);
        result.put("versionVariants", variants); result.put("warnings", warnings);
        result.put("bomManagement", "NOT_DETERMINABLE_FROM_SBOM");
        return result;
    }
    private static int classificationOrder(String label) {
        return switch (label) {case "DIRECT_DECLARED" -> 0; case "TRANSITIVE_DECLARED" -> 1; default -> 2;};
    }
    private static String label(Node n) { return n.component() + (n.version().isBlank() ? "" : "@" + n.version()); }
    private static List<String> path(String ref, String root, Map<String,String> parent, Map<String,Node> nodes) {
        if (!ref.equals(root) && !parent.containsKey(ref)) return List.of();
        List<String> result = new ArrayList<>();
        String current = ref;
        while (current != null && result.size() <= 20) {
            Node n = nodes.get(current);
            result.add(n == null ? current : label(n));
            if (current.equals(root)) break;
            current = parent.get(current);
        }
        java.util.Collections.reverse(result);
        return result;
    }

    /** Scope-only impact from saved graph; deliberately no prediction of post-update resolution. */
    public static Map<String,Object> impact(Data data, String coordinate, String version) {
        return impactFromAnalysis(analyze(data), coordinate, version);
    }
    public static Map<String,Object> impactFromAnalysis(Map<String,Object> analyzed, String coordinate, String version) {
        List<Map<String,Object>> matches = new ArrayList<>();
        for (Object raw : Json.arrayOrEmpty(analyzed.get("components"))) {
            Map<String,Object> c = Json.object(raw);
            if (coordinate.equals(c.get("component")) && version.equals(c.get("version"))) matches.add(c);
        }
        Set<String> parents = new LinkedHashSet<>();
        List<List<String>> paths = new ArrayList<>();
        Set<String> classifications = new LinkedHashSet<>();
        for (Map<String,Object> m : matches) {
            classifications.add(Json.string(m.get("classification")));
            for (Object p : Json.arrayOrEmpty(m.get("parents"))) parents.add(Json.string(p));
            List<String> path = new ArrayList<>();
            for (Object p : Json.arrayOrEmpty(m.get("examplePath"))) path.add(Json.string(p));
            if (!path.isEmpty() && paths.size() < 3) paths.add(path);
        }
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("status", analyzed.get("status"));
        result.put("found", !matches.isEmpty());
        result.put("instances", matches.size());
        result.put("classifications", List.copyOf(classifications));
        result.put("immediateParents", parents.stream().limit(10).toList());
        result.put("examplePaths", List.copyOf(paths));
        result.put("bomManagement", "UNKNOWN");
        result.put("compatibility", "NOT_VERIFIED");
        result.put("notice", "Declared graph impact only; Maven BOM management, dependency convergence and runtime compatibility are not verified.");
        return result;
    }
}