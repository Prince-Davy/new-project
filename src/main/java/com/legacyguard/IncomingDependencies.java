package com.legacyguard;

import com.legacyguard.ScanModel.BootOption;
import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.Incoming;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Dependencies that the proposed versions bring into the project although the SBOM does not contain them yet
 * (commons-compress 1.26 brings commons-io and commons-codec, for example). For every artifact@version that a
 * copy-ready block or the recommended Spring Boot line moves, the published POM is read with its parent chain
 * (properties and dependencyManagement, imported BOMs included) and its compile/runtime, non-optional dependencies
 * are listed; versions managed by the project's Spring Boot line or by the block itself win, as they do in Maven.
 * Two levels deep. Each new artifact is then checked on OSV, so the estimate counts its advisories too.
 * Only coordinates and versions leave the machine.
 */
public final class IncomingDependencies {
    private IncomingDependencies() {}

    static final int MAX_ROOTS = 300, MAX_INCOMING = 200, MAX_DEPTH = 2, MAX_PARENTS = 8;
    private static final Pattern REF = Pattern.compile("\\$\\{([A-Za-z0-9_.\\-]{1,100})}");
    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_.\\-]{1,100}");
    private static final Set<String> TRANSMITTED = Set.of("", "compile", "runtime");

    /** One transmitted dependency: coordinate, resolved version ("" when unknown) and the exclusions declared on it. */
    record Dep(String coordinate, String version, Set<String> exclusions) {
        Dep { exclusions = Set.copyOf(exclusions); }
    }

    /** Effective view of one published POM: its own dependencies and the management that applies to them. */
    record Effective(List<Dep> dependencies, Map<String,String> managed, boolean complete) {
        Dep dependency(String coordinate) {
            return dependencies.stream().filter(d -> d.coordinate().equals(coordinate)).findFirst().orElse(null);
        }
    }

    /** "group:artifact" excluded by a set of exclusions (Maven accepts "*" for either part). */
    static boolean excluded(Set<String> exclusions, String coordinate) {
        if (exclusions.isEmpty()) return false;
        String group = coordinate.substring(0, coordinate.indexOf(':'));
        return exclusions.contains(coordinate) || exclusions.contains("*:*") || exclusions.contains(group + ":*")
                || exclusions.contains("*:" + coordinate.substring(coordinate.indexOf(':') + 1));
    }

    /** artifact@version → the dependencies it transmits, resolved against its own POM hierarchy. */
    static final class Reader {
        private final MavenCentralClient central;
        private final Map<String, Effective> cache = new ConcurrentHashMap<>();
        Reader(MavenCentralClient central) { this.central = central; }

        Effective read(String coordinate, String version) { return read(coordinate, version, Map.of(), 0); }

        /** Same POM with some properties forced, as the client's build does when it sets a Spring Boot property. */
        Effective read(String coordinate, String version, Map<String,String> overrides) { return read(coordinate, version, overrides, 0); }

        private static final int MAX_IMPORT_DEPTH = 5;

        private Effective read(String coordinate, String version, Map<String,String> overrides, int importDepth) {
            String key = coordinate + "@" + version + (overrides.isEmpty() ? "" : "#" + new java.util.TreeMap<>(overrides));
            Effective cached = cache.get(key);
            if (cached != null) return cached;
            Effective loaded = load(coordinate, version, overrides, importDepth);
            Effective previous = cache.putIfAbsent(key, loaded);
            return previous == null ? loaded : previous;
        }

        private Effective load(String coordinate, String version, Map<String,String> overrides, int importDepth) {
            String text = central.pom(coordinate, version);
            if (text == null) return new Effective(List.of(), Map.of(), false);
            boolean complete = true;
            List<PomModel> chain = new ArrayList<>();       // the artifact first, then its parents
            List<String> versions = new ArrayList<>();
            try {
                PomModel pom = PomModel.parse(text);
                chain.add(pom);
                versions.add(version);
                for (int i = 0; i < MAX_PARENTS; i++) {
                    var parent = pom.first("project/parent");
                    if (parent.isEmpty()) break;
                    String pg = pom.childText(parent.get(), "groupId"), pa = pom.childText(parent.get(), "artifactId"),
                            pv = pom.childText(parent.get(), "version");
                    if (!MavenCentralClient.valid(pg + ":" + pa) || !SAFE.matcher(pv).matches()) { complete = false; break; }
                    String parentText = central.pom(pg + ":" + pa, pv);
                    if (parentText == null) { complete = false; break; }
                    pom = PomModel.parse(parentText);
                    chain.add(pom);
                    versions.add(pv);
                }
            } catch (IllegalArgumentException ex) {
                return new Effective(List.of(), Map.of(), false);
            }
            // Properties: the child wins over its parents.
            Map<String,String> properties = new LinkedHashMap<>();
            for (int i = chain.size() - 1; i >= 0; i--) properties.putAll(chain.get(i).properties());
            String groupId = chain.get(0).first("project/groupId").map(chain.get(0)::content)
                    .orElse(coordinate.substring(0, coordinate.indexOf(':')));
            properties.put("project.version", version);
            properties.put("project.groupId", groupId);
            properties.put("project.artifactId", coordinate.substring(coordinate.indexOf(':') + 1));
            properties.put("pom.version", version);
            if (versions.size() > 1) { properties.put("project.parent.version", versions.get(1)); properties.put("parent.version", versions.get(1)); }
            properties.putAll(overrides);
            // dependencyManagement: declared entries of the nearest POM win; imported BOMs come after.
            Map<String,String> managed = new LinkedHashMap<>(), managedScope = new LinkedHashMap<>();
            List<String[]> imports = new ArrayList<>();
            for (PomModel pom : chain)
                for (var d : pom.managed()) {
                    String v = resolve(d.rawVersion(), properties);
                    if ("import".equals(d.scope())) { if (!v.isEmpty()) imports.add(new String[] {d.coordinate(), v}); continue; }
                    if (!v.isEmpty()) managed.putIfAbsent(d.coordinate(), v);
                    // A scope set in dependencyManagement (often "test" in parent POMs) applies to undeclared scopes.
                    if (!d.scope().isEmpty()) managedScope.putIfAbsent(resolve(d.groupId(), properties) + ":" + resolve(d.artifactId(), properties), d.scope());
                }
            // Imported BOMs are read like Maven does: on their own, with their parents and their own imports.
            for (String[] bom : imports) {
                if (!MavenCentralClient.valid(bom[0]) || !SAFE.matcher(bom[1]).matches() || importDepth >= MAX_IMPORT_DEPTH) { complete = false; continue; }
                Effective imported = read(bom[0], bom[1], Map.of(), importDepth + 1);
                if (imported.managed().isEmpty() && !imported.complete()) { complete = false; continue; }
                if (!imported.complete()) complete = false;
                imported.managed().forEach(managed::putIfAbsent);
            }
            // Dependencies: the artifact's own, plus those its parents declare (inherited by every child).
            List<Dep> deps = new ArrayList<>();
            Set<String> seen = new HashSet<>();
            for (PomModel pom : chain)
                for (var d : pom.dependencies()) {
                    String dep = resolve(d.groupId(), properties) + ":" + resolve(d.artifactId(), properties);
                    String scope = d.scope().isEmpty() ? managedScope.getOrDefault(dep, "") : d.scope();
                    if (d.optional() || !TRANSMITTED.contains(scope) || !(d.type().isEmpty() || d.type().equals("jar") || d.type().equals("bundle")))
                        continue;
                    if (!MavenCentralClient.valid(dep) || !seen.add(dep)) continue;
                    String v = d.rawVersion().isEmpty() ? managed.getOrDefault(dep, "") : resolve(d.rawVersion(), properties);
                    if (!SAFE.matcher(v).matches()) { complete = false; v = ""; }
                    Set<String> exclusions = new HashSet<>();
                    var block = pom.child(d.element(), "exclusions");
                    if (block.isPresent())
                        for (var e : pom.all(block.get().path() + "/exclusion"))
                            if (e.start() >= block.get().contentStart() && e.end() <= block.get().contentEnd())
                                exclusions.add(resolve(pom.childText(e, "groupId"), properties) + ":" + resolve(pom.childText(e, "artifactId"), properties));
                    deps.add(new Dep(dep, v, exclusions));
                }
            return new Effective(deps, managed, complete);
        }
    }

    static String resolve(String value, Map<String,String> properties) {
        String current = value == null ? "" : value.trim();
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

    /** artifact → version that each mode puts in place (block overrides, then the Spring Boot line, never lower). */
    static Map<String, Map<String,String>> movedByMode(Scan scan) {
        var overrides = OverrideSnippets.forScan(scan);
        Map<String, Map<String,String>> out = new LinkedHashMap<>();
        if (!Boolean.TRUE.equals(overrides.get("available"))) return out;
        String bootLine = Json.string(overrides.get("springBootParent"));
        BootOption reference = bootLine.isEmpty() ? null
                : scan.bootEvidence().options().stream().filter(o -> o.version().equals(bootLine)).findFirst().orElse(null);
        for (String mode : List.of("compatible", "extended")) {
            Map<String,String> entries = new LinkedHashMap<>();
            for (Object raw : Json.arrayOrEmpty(Json.objectOrEmpty(overrides.get(mode)).get("entries"))) {
                var e = Json.objectOrEmpty(raw);
                entries.put(Json.string(e.get("coordinate")), Json.string(e.get("to")));
            }
            Map<String,String> moved = new LinkedHashMap<>();
            for (Component c : scan.components()) {
                String coordinate = c.group() + ":" + c.name();
                String to = entries.get(coordinate);
                if (to == null && reference != null) {
                    String managed = reference.managed().get(coordinate);
                    if (managed != null && MavenVersion.compare(managed, c.version()) > 0) to = managed;
                }
                if (to != null && !to.equals(c.version()) && SAFE.matcher(to).matches()) moved.put(coordinate, to);
            }
            out.put(mode, moved);
        }
        return out;
    }

    /**
     * Version the client's build would actually use for a transitive dependency in this mode: the block's own
     * override, else the version the project's Spring Boot line manages (its whole BOM, imports included), else the
     * version the bringing POM declares.
     */
    private static String effectiveVersion(String coordinate, String declared, Map<String,String> moved, Map<String,String> bootManaged) {
        if (moved.containsKey(coordinate)) return moved.get(coordinate);
        if (bootManaged.containsKey(coordinate)) return bootManaged.get(coordinate);
        return declared;
    }

    static final String BOOT_BOM = "org.springframework.boot:spring-boot-dependencies";
    /**
     * Platform BOMs a project imports without the SBOM showing them, recognised by a core artifact of the same version:
     * they pin the versions of what they manage, so a moved artifact's POM does not move those.
     */
    static final Map<String,String> PLATFORM_BOMS = Map.of("io.quarkus:quarkus-core", "io.quarkus:quarkus-bom",
            "io.micronaut:micronaut-core", "io.micronaut:micronaut-bom");

    /**
     * Dependencies of {@code coordinate} excluded on every nearest path into the project. Each consumer is read at the
     * version it will have (moved or installed). The application itself is not published: what the installed version
     * already declared without reaching the SBOM is taken as excluded by the project. Without a dependency graph,
     * nothing is assumed excluded (a cautious estimate).
     */
    static Set<String> rootExclusions(String coordinate, Map<String,String> moved, Map<String,String> installed,
                                      Map<String, Set<String>> consumers, Map<String,String> refToCoordinate, String applicationRef,
                                      boolean graphKnown, Reader reader) {
        Set<String> refs = consumers.getOrDefault(coordinate, Set.of());
        if (!graphKnown || refs.isEmpty()) return Set.of();
        Set<String> common = null;
        for (String ref : refs) {
            Set<String> here = new HashSet<>();
            String consumer = refToCoordinate.get(ref);
            if (ref.equals(applicationRef) || consumer == null || !installed.containsKey(consumer)) {
                String before = installed.get(coordinate);
                if (before != null) for (Dep old : reader.read(coordinate, before).dependencies()) here.add(old.coordinate());
            } else {
                String version = moved.getOrDefault(consumer, installed.get(consumer));
                Dep declared = reader.read(consumer, version).dependency(coordinate);
                if (declared != null) here.addAll(declared.exclusions());
            }
            if (common == null) common = here; else common.retainAll(here);
            if (common.isEmpty()) return Set.of();
        }
        return common == null ? Set.of() : common;
    }

    public static Scan check(Scan scan, MavenCentralClient central, OsvClient osv) {
        if (!central.enabled() || !scan.targetEvidence().available()) return scan;
        var moved = movedByMode(scan);
        if (moved.isEmpty()) return scan;
        var overrides = OverrideSnippets.forScan(scan);
        String bootLine = Json.string(overrides.get("springBootParent"));
        BootOption reference = bootLine.isEmpty() ? null
                : scan.bootEvidence().options().stream().filter(o -> o.version().equals(bootLine)).findFirst().orElse(null);
        Set<String> present = new HashSet<>();
        Map<String,String> installed = new LinkedHashMap<>();
        for (Component c : scan.components()) { present.add(c.group() + ":" + c.name()); installed.putIfAbsent(c.group() + ":" + c.name(), c.version()); }

        boolean complete = true;
        Reader reader = new Reader(central);
        // Spring Boot management per mode: the BOM of the recommended line, re-read with the block's Boot properties.
        Map<String, Map<String,String>> bootManagedByMode = new LinkedHashMap<>();
        for (String mode : moved.keySet()) {
            Map<String,String> properties = new LinkedHashMap<>();
            Json.objectOrEmpty(Json.objectOrEmpty(overrides.get(mode)).get("bootProperties")).forEach((k, v) -> properties.put(k, Json.string(v)));
            Map<String,String> managed = new LinkedHashMap<>();
            if (reference != null) {
                Effective bom = reader.read(BOOT_BOM, reference.version(), properties);
                if (bom.managed().isEmpty()) complete = false;
                managed.putAll(bom.managed());
            }
            bootManagedByMode.put(mode, managed);
        }
        // Roots: every artifact@version moved by either mode (POMs are read in parallel, at most 6 at a time).
        Set<String> roots = new LinkedHashSet<>();
        for (var m : moved.values()) m.forEach((coordinate, version) -> roots.add(coordinate + "@" + version));
        complete = complete && roots.size() <= MAX_ROOTS;
        List<String> limited = roots.stream().limit(MAX_ROOTS).toList();
        Semaphore slots = new Semaphore(6);
        List<CompletableFuture<Effective>> futures = new ArrayList<>();
        for (String root : limited) {
            int at = root.lastIndexOf('@');
            String coordinate = root.substring(0, at), before = installed.get(coordinate);
            futures.add(CompletableFuture.supplyAsync(() -> {
                slots.acquireUninterruptibly();
                try {
                    if (before != null) reader.read(coordinate, before);
                    return reader.read(coordinate, root.substring(at + 1));
                } finally { slots.release(); }
            }));
        }
        for (var f : futures) f.join();

        // Who brings each artifact in (SBOM dependency graph): consumers whose POM may exclude some of its dependencies.
        Map<String,String> refToCoordinate = new LinkedHashMap<>();
        for (var node : scan.graph().nodes()) refToCoordinate.put(node.ref(), node.component());
        Map<String, Set<String>> consumers = new LinkedHashMap<>();    // coordinate → consumer refs
        for (var relation : scan.graph().relations())
            for (String child : relation.dependsOn()) {
                String coordinate = refToCoordinate.get(child);
                if (coordinate != null) consumers.computeIfAbsent(coordinate, k -> new LinkedHashSet<>()).add(relation.ref());
            }
        boolean graphKnown = scan.graph().declared() && !consumers.isEmpty();
        // Depth of every node from the application: Maven keeps the nearest occurrence of an artifact, so only the
        // consumers on the shortest path decide which of its dependencies are excluded.
        Map<String,Integer> depthOf = new LinkedHashMap<>();
        Map<String, List<String>> children = new LinkedHashMap<>();
        for (var relation : scan.graph().relations()) children.put(relation.ref(), relation.dependsOn());
        if (!scan.graph().rootRef().isBlank()) {
            List<String> queue = new ArrayList<>(List.of(scan.graph().rootRef()));
            depthOf.put(scan.graph().rootRef(), 0);
            while (!queue.isEmpty()) {
                String ref = queue.remove(0);
                for (String child : children.getOrDefault(ref, List.of()))
                    if (!depthOf.containsKey(child)) { depthOf.put(child, depthOf.get(ref) + 1); queue.add(child); }
            }
        }
        // Maven's rule: the nearest occurrence wins, then the first declared (breadth-first order of the graph).
        List<String> order = new ArrayList<>(depthOf.keySet());
        for (var entry : consumers.entrySet()) {
            String winner = entry.getValue().stream().filter(depthOf::containsKey)
                    .min(java.util.Comparator.comparingInt((String r) -> depthOf.get(r)).thenComparingInt(order::indexOf)).orElse(null);
            if (winner == null) continue;
            entry.getValue().retainAll(Set.of(winner));
        }

        // Versions pinned by a platform BOM the project imports (Quarkus, Micronaut), at the installed platform version.
        Map<String,String> platformManaged = new LinkedHashMap<>();
        for (var platform : PLATFORM_BOMS.entrySet()) {
            String version = installed.get(platform.getKey());
            if (version == null) continue;
            Effective bom = reader.read(platform.getValue(), version);
            if (bom.managed().isEmpty()) complete = false;
            bom.managed().forEach(platformManaged::putIfAbsent);
        }
        for (var managed : bootManagedByMode.values()) platformManaged.forEach(managed::putIfAbsent);
        for (String mode : moved.keySet()) bootManagedByMode.putIfAbsent(mode, platformManaged);

        // Side effects on artifacts already present: a Spring Boot property set by the block moves every artifact
        // it manages (jackson-bom.version moves all Jackson modules), not only those the block names.
        Map<String, Map<String,String>> shifted = new LinkedHashMap<>();
        for (var modeEntry : moved.entrySet()) {
            String mode = modeEntry.getKey();
            Map<String,String> movedHere = modeEntry.getValue(), shiftedHere = new LinkedHashMap<>();
            Set<String> explicit = new HashSet<>();
            for (Object raw : Json.arrayOrEmpty(Json.objectOrEmpty(overrides.get(mode)).get("entries")))
                explicit.add(Json.string(Json.objectOrEmpty(raw).get("coordinate")));
            if (reference != null)
                for (var c : installed.entrySet()) {
                    String managed = bootManagedByMode.get(mode).get(c.getKey());
                    if (managed == null || explicit.contains(c.getKey()) || !SAFE.matcher(managed).matches()) continue;
                    if (!managed.equals(movedHere.getOrDefault(c.getKey(), c.getValue())) && MavenVersion.compare(managed, c.getValue()) > 0) {
                        shiftedHere.put(c.getKey(), managed);
                        movedHere.put(c.getKey(), managed);
                    }
                }
            shifted.put(mode, shiftedHere);
        }

        // Walk each mode: a dependency is new when the SBOM lacks it; it keeps the root that brings it.
        Map<String, Incoming> found = new LinkedHashMap<>();       // coordinate@version → incoming
        for (var modeEntry : moved.entrySet()) {
            Map<String,String> movedHere = modeEntry.getValue();
            Map<String,String> shiftedHere = shifted.get(modeEntry.getKey());
            Map<String,String> bootManaged = bootManagedByMode.getOrDefault(modeEntry.getKey(), Map.of());
            record Node(String coordinate, String version, String root, Set<String> exclusions) {}
            List<Node> frontier = new ArrayList<>();
            for (var e : movedHere.entrySet())
                frontier.add(new Node(e.getKey(), e.getValue(), e.getKey() + "@" + e.getValue(),
                        rootExclusions(e.getKey(), movedHere, installed, consumers, refToCoordinate, scan.graph().rootRef(), graphKnown, reader)));
            Set<String> expanded = new HashSet<>();
            for (int depth = 0; depth <= MAX_DEPTH && !frontier.isEmpty(); depth++) {
                List<Node> next = new ArrayList<>();
                for (Node node : frontier) {
                    if (!expanded.add(node.coordinate() + "@" + node.version())) continue;
                    Effective effective = reader.read(node.coordinate(), node.version());
                    if (!effective.complete()) complete = false;
                    for (Dep dep : effective.dependencies()) {
                        if (excluded(node.exclusions(), dep.coordinate())) continue;
                        if (present.contains(dep.coordinate())) {
                            // Already in the project: its version follows the moved artifact when that artifact is the
                            // nearest one bringing it, unless the block or Spring Boot manages it.
                            Set<String> winner = consumers.getOrDefault(dep.coordinate(), Set.of());
                            if (depth == 0 && !movedHere.containsKey(dep.coordinate()) && !bootManaged.containsKey(dep.coordinate())
                                    && winner.size() == 1 && node.coordinate().equals(refToCoordinate.get(winner.iterator().next()))
                                    && SAFE.matcher(dep.version()).matches() && !dep.version().equals(installed.get(dep.coordinate())))
                                shiftedHere.put(dep.coordinate(), dep.version());
                            continue;
                        }
                        String version = effectiveVersion(dep.coordinate(), dep.version(), movedHere, bootManaged);
                        if (version.isEmpty()) { complete = false; continue; }
                        String key = dep.coordinate() + "@" + version;
                        if (!found.containsKey(key)) {
                            if (found.size() >= MAX_INCOMING) { complete = false; continue; }
                            found.put(key, new Incoming(dep.coordinate(), version, node.root(), List.of()));
                        }
                        // Exclusions declared on a dependency apply to its whole subtree.
                        Set<String> inherited = new HashSet<>(node.exclusions());
                        inherited.addAll(dep.exclusions());
                        if (depth < MAX_DEPTH) next.add(new Node(dep.coordinate(), version, node.root(), inherited));
                    }
                }
                frontier = next;
            }
        }
        // OSV: advisories of every shifted artifact@version not checked yet (kept as target evidence), then of every new one.
        List<String> extraProbed = new ArrayList<>();
        List<Vulnerability> extraAdvisories = new ArrayList<>();
        Set<String> shiftProbes = new LinkedHashSet<>();
        for (var m : shifted.values())
            m.forEach((coordinate, version) -> {
                if (!scan.targetEvidence().probed(coordinate, version)) shiftProbes.add(coordinate + "@" + version);
            });
        if (!shiftProbes.isEmpty()) {
            List<String> probes = new ArrayList<>(shiftProbes);
            List<Component> probeComponents = new ArrayList<>();
            for (String probe : probes) {
                int at = probe.lastIndexOf('@'), colon = probe.indexOf(':');
                probeComponents.add(new Component(probe.substring(colon + 1, at), probe.substring(0, colon), probe.substring(at + 1),
                        "pkg:maven/" + probe.substring(0, colon) + "/" + probe.substring(colon + 1, at) + "@" + probe.substring(at + 1), "library"));
            }
            OsvClient.Result shiftResult = osv.checkIds(probeComponents);
            Set<Integer> gaps = new HashSet<>();
            for (var gap : shiftResult.gaps()) gaps.add(gap.index());
            if (!gaps.isEmpty()) complete = false;
            Map<String, Vulnerability> detailed = new LinkedHashMap<>();
            for (Vulnerability v : scan.vulnerabilities()) detailed.put(v.component() + "\u0000" + v.id(), v);
            List<Vulnerability> unknown = new ArrayList<>();
            for (Vulnerability v : shiftResult.vulnerabilities()) if (!detailed.containsKey(v.component() + "\u0000" + v.id())) unknown.add(v);
            for (Vulnerability v : osv.enrich(unknown)) detailed.putIfAbsent(v.component() + "\u0000" + v.id(), v);
            for (Vulnerability v : shiftResult.vulnerabilities())
                extraAdvisories.add(TargetVerifier.atVersion(detailed.get(v.component() + "\u0000" + v.id()), v.component(), v.version(), v));
            for (int i = 0; i < probes.size(); i++) if (!gaps.contains(i)) extraProbed.add(probes.get(i));
        }
        if (found.isEmpty())
            return scan.withTargetEvidence(scan.targetEvidence().withIncoming(List.of(), shifted, extraProbed, extraAdvisories, complete));

        // OSV: advisories of every new artifact@version.
        List<Component> components = new ArrayList<>();
        List<String> keys = new ArrayList<>(found.keySet());
        for (String key : keys) {
            Incoming i = found.get(key);
            String group = i.coordinate().substring(0, i.coordinate().indexOf(':')), name = i.coordinate().substring(i.coordinate().indexOf(':') + 1);
            components.add(new Component(name, group, i.version(), "pkg:maven/" + group + "/" + name + "@" + i.version(), "library"));
        }
        OsvClient.Result result = osv.checkIds(components);
        if (!result.gaps().isEmpty()) complete = false;
        Map<String, Set<String>> ids = new LinkedHashMap<>();
        for (Vulnerability v : result.vulnerabilities())
            if (!v.withdrawn()) ids.computeIfAbsent(v.component() + "@" + v.version(), k -> new LinkedHashSet<>()).add(v.id());
        List<Incoming> incoming = new ArrayList<>();
        for (String key : keys) {
            Incoming i = found.get(key);
            incoming.add(new Incoming(i.coordinate(), i.version(), i.via(), List.copyOf(ids.getOrDefault(key, Set.of()))));
        }
        return scan.withTargetEvidence(scan.targetEvidence().withIncoming(incoming, shifted, extraProbed, extraAdvisories, complete));
    }
}
