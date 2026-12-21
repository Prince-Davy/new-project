package com.legacyguard;

import com.legacyguard.PomModel.Dependency;
import com.legacyguard.PomModel.Element;
import com.legacyguard.ScanModel.Scan;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Applies a copy-ready block to a whole Maven project (one or many pom.xml files), changing each version in the file
 * that actually governs it:
 * <ul>
 *   <li>a version declared in a module: literal → replaced there; {@code ${property}} → the property is changed in the
 *       nearest pom (the module or one of its local parents) that defines it, or redefined at the top of the chain
 *       when it comes from an external parent;</li>
 *   <li>an existing &lt;dependencyManagement&gt; entry, in whichever pom holds it;</li>
 *   <li>otherwise, at the top of each inheritance chain: a Spring Boot property when the chain inherits
 *       spring-boot-starter-parent (definitions overriding it lower in the chain are updated too), else a new
 *       &lt;dependencyManagement&gt; entry, inherited by every module below;</li>
 *   <li>the Spring Boot parent (or imported spring-boot-dependencies BOM) is raised where it is declared.</li>
 * </ul>
 * Parents are linked as Maven does: &lt;relativePath&gt; (default ../pom.xml), then the parent coordinates among the
 * provided files. Formatting, comments, plugins and &lt;build&gt; are never touched; no version is ever lowered.
 */
public final class ProjectPatcher {
    private ProjectPatcher() {}

    /** One pom.xml of the project, with its path relative to the project root ("pom.xml", "api/pom.xml"...). */
    public record PomFile(String path, String text) {}

    /** Build files: all read, or the patch is refused explicitly. Sizes in UTF-8 bytes. */
    static final int MAX_FILES = 300;
    static final int MAX_BUILD_FILE_BYTES = 2 * 1024 * 1024;
    static final long MAX_BUILD_BYTES = 16L * 1024 * 1024;
    /**
     * Application properties and SQL scripts: read only, for the compatibility notes, in a fixed order (application files,
     * then SQL scripts, each by path). Those beyond these limits, unreadable or not sent are counted as not read, never a
     * reason to refuse the build patch.
     */
    static final int MAX_RESOURCES = 100;
    static final int MAX_RESOURCE_BYTES = 512 * 1024;
    static final long MAX_RESOURCES_BYTES = 8L * 1024 * 1024;
    /** Entries of one request, listed or not read: beyond this, an explicit refusal rather than a silent cut. */
    static final int MAX_ENTRIES = 100_000;

    /** Resources the caller listed but did not send (the browser keeps the transport under its limit). */
    public record Omitted(int application, int sql) {
        public static final Omitted NONE = new Omitted(0, 0);
        public Omitted {
            if (application < 0 || sql < 0 || application > MAX_ENTRIES || sql > MAX_ENTRIES) throw new IllegalArgumentException("Omissions invalides");
        }
    }

    /** Fixed reading order of resources: application files first, then SQL scripts, each by path. */
    static final java.util.Comparator<String> RESOURCE_ORDER =
            java.util.Comparator.comparing((String p) -> p.endsWith(".sql") ? 1 : 0).thenComparing(java.util.Comparator.naturalOrder());

    /**
     * The resources to read, decided from their sizes before reading them (bytes; negative when unreadable): in
     * {@link #RESOURCE_ORDER}, at most {@link #MAX_RESOURCES} files of at most {@link #MAX_RESOURCE_BYTES}, and
     * {@link #MAX_RESOURCES_BYTES} in all. The same rule applies to the command line, the web interface and GitHub.
     */
    static List<String> resourcesToRead(Map<String,Long> sizes) {
        List<String> keep = new ArrayList<>();
        long total = 0;
        for (String path : sizes.keySet().stream().sorted(RESOURCE_ORDER).toList()) {
            long size = sizes.get(path);
            if (size < 0 || size > MAX_RESOURCE_BYTES || keep.size() >= MAX_RESOURCES || total + size > MAX_RESOURCES_BYTES) continue;
            keep.add(path);
            total += size;
        }
        return keep;
    }

    private static int lineAt(String text, int offset) {
        int n = 1;
        for (int i = 0; i < offset && i < text.length(); i++) if (text.charAt(i) == '\n') n++;
        return n;
    }

    static long utf8Length(String text) {
        long n = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 0x80) n++;
            else if (c < 0x800) n += 2;
            else if (Character.isHighSurrogate(c) && i + 1 < text.length() && Character.isLowSurrogate(text.charAt(i + 1))) { n += 4; i++; }
            else n += 3;
        }
        return n;
    }

    private static final String BOOT_PARENT = "org.springframework.boot:spring-boot-starter-parent";
    private static final String BOOT_BOM = "org.springframework.boot:spring-boot-dependencies";
    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_.\\-]{1,120}");
    private static final Pattern SEGMENT = Pattern.compile("[^/\\\\:*?\"<>|\\x00-\\x1f]{1,120}");

    private record Edit(int start, int end, String text) {}

    private static final class Module {
        final String path, dir;
        final PomModel pom;
        final String groupId, artifactId, newline;
        Module parent;
        final List<Module> children = new ArrayList<>();
        final List<Edit> edits = new ArrayList<>();
        final Map<String,String> propertyValues = new LinkedHashMap<>();
        final Map<String,String> propertyReasons = new LinkedHashMap<>();
        final Map<String,String[]> additions = new LinkedHashMap<>();   // coordinate -> {groupId, artifactId, version, comment}
        final Map<String,String> propertyRefs = new LinkedHashMap<>();  // coordinate -> property of this pom that holds its version

        Module(String path, PomModel pom) {
            this.path = path;
            this.pom = pom;
            this.dir = path.contains("/") ? path.substring(0, path.lastIndexOf('/')) : "";
            String g = pom.first("project/groupId").map(pom::content).orElse("");
            if (g.isEmpty()) g = pom.first("project/parent").map(p -> pom.childText(p, "groupId")).orElse("");
            this.groupId = g;
            this.artifactId = pom.first("project/artifactId").map(pom::content).orElse("");
            this.newline = pom.text.contains("\r\n") ? "\r\n" : "\n";
        }
        String coordinate() { return groupId + ":" + artifactId; }
        Module top() { Module m = this; while (m.parent != null) m = m.parent; return m; }
        boolean inheritsBoot() { return BOOT_PARENT.equals(top().pom.parentCoordinate()); }
        /** Nearest pom of the chain (this one first) that defines the property. */
        Module definer(String property) {
            for (Module m = this; m != null; m = m.parent) if (m.pom.property(property).isPresent()) return m;
            return null;
        }
        String effectiveProperty(String name) {
            Module d = definer(name);
            return d == null ? null : d.pom.properties().get(name);
        }
        List<Module> subtree() {
            List<Module> out = new ArrayList<>();
            List<Module> todo = new ArrayList<>(List.of(this));
            while (!todo.isEmpty()) { Module m = todo.remove(todo.size() - 1); out.add(m); todo.addAll(m.children); }
            return out;
        }
        boolean aggregatorOnly() {
            return "pom".equals(pom.first("project/packaging").map(pom::content).orElse("")) && pom.multiModule();
        }
    }

    /** Mode "compatible" or "extended" (see {@link OverrideSnippets}). */
    /** Result when the analysis leaves nothing to fix: every file unchanged, an empty patch and the reason. */
    private static Map<String,Object> nothingToFix(List<PomFile> files, Scan scan, String buildSystem) {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("buildSystem", buildSystem);
        out.put("mode", "");
        out.put("files", files.stream().map(f -> (Object) Map.of("path", f.path(), "changed", false)).toList());
        out.put("patch", "");
        out.put("changes", List.of());
        out.put("notes", List.of(scan.vulnerabilities().isEmpty()
                ? "Aucune faille connue dans les " + scan.components().size() + " dépendances analysées : rien à corriger."
                : "Aucune version corrigée publiée ne s'applique aux " + scan.vulnerabilities().size() + " avis restants : rien à modifier automatiquement (voir le rapport)."));
        out.put("modules", List.of());
        out.put("javaVersion", "");
        out.put("predictedAdvisoriesAfter", distinct(scan));
        out.put("distinctAdvisories", distinct(scan));
        out.put("nothingToFix", true);
        return out;
    }

    private static long distinct(Scan scan) {
        return scan.vulnerabilities().stream().map(v -> v.id()).distinct().count();
    }

    /** A Maven or Gradle build file this engine reads (path relative to the project root, '/' separators). */
    static boolean isBuildFile(String path) {
        return path.equals("pom.xml") || path.endsWith("/pom.xml") || GradlePatcher.isGradleFile(path);
    }

    /** Files read for the patch: build files (changed) and, read only, application properties and SQL scripts. */
    static boolean isProjectFile(String path) { return isBuildFile(path) || Compatibility.isResourceFile(path); }

    public static Map<String,Object> patch(List<PomFile> files, Scan scan, String mode) {
        return patch(files, scan, mode, Omitted.NONE);
    }

    /**
     * files: build files (all read and checked) and resources (application properties, SQL scripts; a null text means
     * listed but not read). omitted: resources the caller did not send at all. Both kinds of omission are reported.
     */
    public static Map<String,Object> patch(List<PomFile> files, Scan scan, String mode, Omitted omitted) {
        // Maven or Gradle: a root pom.xml makes it a Maven build; otherwise Gradle build scripts make it a Gradle build.
        if (files == null || files.isEmpty()) throw new IllegalArgumentException("Aucun fichier de build fourni");
        if (files.size() > MAX_ENTRIES) throw new IllegalArgumentException("Trop de fichiers listés (" + MAX_ENTRIES + " maximum)");
        List<PomFile> normalized = new ArrayList<>(), listed = new ArrayList<>();
        long total = 0;
        for (PomFile f : files) {
            var n = new PomFile(normalize(f.path()), f.text());
            if (Compatibility.isResourceFile(n.path()) && !isBuildFile(n.path())) { listed.add(n); continue; }
            if (n.text() == null) throw new IllegalArgumentException(n.path() + " : fichier de build illisible (UTF-8 attendu)");
            long bytes = utf8Length(n.text());
            if (bytes > MAX_BUILD_FILE_BYTES) throw new IllegalArgumentException(n.path() + " dépasse 2 Mo");
            total += bytes;
            if (total > MAX_BUILD_BYTES) throw new IllegalArgumentException("Projet trop volumineux (16 Mo de fichiers de build maximum)");
            normalized.add(n);
        }
        if (normalized.size() > MAX_FILES) throw new IllegalArgumentException("Trop de fichiers de build (" + MAX_FILES + " maximum)");
        if (normalized.isEmpty()) throw new IllegalArgumentException("Aucun pom.xml ni script Gradle (build.gradle, build.gradle.kts) fourni");
        // Resources: the same reading rule wherever they come from, decided before use; the rest is counted, by kind.
        Map<String,PomFile> byPath = new LinkedHashMap<>();
        Map<String,Long> sizes = new LinkedHashMap<>();
        for (PomFile r : listed)
            if (byPath.putIfAbsent(r.path(), r) == null) sizes.put(r.path(), r.text() == null ? -1L : utf8Length(r.text()));
        List<PomFile> resources = resourcesToRead(sizes).stream().map(byPath::get).toList();
        int appRead = (int) resources.stream().filter(r -> !r.path().endsWith(".sql")).count(), sqlRead = resources.size() - appRead;
        int appListed = (int) sizes.keySet().stream().filter(p -> !p.endsWith(".sql")).count(), sqlListed = sizes.size() - appListed;
        var coverage = new Compatibility.Coverage(appRead, appListed - appRead + omitted.application(), sqlRead, sqlListed - sqlRead + omitted.sql());
        boolean rootPom = normalized.stream().anyMatch(f -> f.path().equals("pom.xml"));
        List<PomFile> gradle = normalized.stream().filter(f -> GradlePatcher.isGradleFile(f.path())).toList();
        boolean gradleBuild = gradle.stream().anyMatch(f -> f.path().endsWith("build.gradle") || f.path().endsWith("build.gradle.kts")
                || f.path().endsWith("settings.gradle") || f.path().endsWith("settings.gradle.kts"));
        // Nothing to fix (no known advisory, or none with a fixed version): an empty result, not an error.
        var available = OverrideSnippets.forScan(scan);
        if (!Boolean.TRUE.equals(available.get("available"))) {
            if (!"CHECKED".equals(scan.status()) && !"PARTIAL".equals(scan.status()))
                throw new IllegalArgumentException("Analyse non vérifiée en ligne : relancez l'analyse avec --online (OSV) avant de corriger le projet");
            return withCoverage(nothingToFix(normalized, scan, !rootPom && gradleBuild ? "gradle" : "maven"), scan);
        }
        if (!rootPom && gradleBuild)
            return withCompatibility(reconcile(GradlePatcher.patch(gradle, scan, mode), available, mode, scan), scan, mode, resources, coverage);
        List<PomFile> poms = normalized.stream().filter(f -> f.path().equals("pom.xml") || f.path().endsWith("/pom.xml")).toList();
        if (poms.isEmpty()) throw new IllegalArgumentException("Aucun pom.xml ni script Gradle (build.gradle, build.gradle.kts) fourni");
        return withCompatibility(reconcile(maven(poms, scan, mode), available, mode, scan), scan, mode, resources, coverage);
    }

    /** OSV coverage of the analysis: every dependency queried, or how many were not. */
    static boolean complete(Scan scan) {
        var c = scan.osvCoverage();
        // CHECKED is only given when every queryable dependency was checked; reports older than the coverage
        // counters carry it without counters.
        return "CHECKED".equals(scan.status()) && (c == null || !c.available() || c.queried() >= c.total());
    }

    private static String coverageNote(Scan scan) {
        var c = scan.osvCoverage();
        int total = c == null ? scan.components().size() : c.total(), queried = c == null ? 0 : c.queried();
        return "Analyse incomplète : " + (total - queried) + " dépendance(s) sur " + total + " n'ont pas pu être vérifiées sur OSV "
                + "(coordonnées incomplètes, écosystème non pris en charge ou service indisponible). Les résultats ne valent que pour les "
                + queried + " dépendance(s) vérifiée(s) ; l'absence de faille n'est pas démontrée pour les autres.";
    }

    /** Adds the coverage verdict; a clean but incomplete analysis is never reported as « no known vulnerability ». */
    private static Map<String,Object> withCoverage(Map<String,Object> out, Scan scan) {
        boolean complete = complete(scan);
        out.put("analysisComplete", complete);
        if (!complete) {
            List<String> notes = new ArrayList<>();
            notes.add(coverageNote(scan));
            for (Object n : Json.arrayOrEmpty(out.get("notes")))
                if (!String.valueOf(n).startsWith("Aucune faille connue")) notes.add(String.valueOf(n));
            if (Boolean.TRUE.equals(out.get("nothingToFix")) && scan.vulnerabilities().isEmpty())
                notes.add("Aucune faille trouvée parmi les dépendances vérifiées : rien à corriger automatiquement, mais ce résultat ne vaut pas validation.");
            out.put("notes", List.copyOf(notes));
        }
        return out;
    }

    /**
     * The block's estimate assumes every override is placed. When an override could not be placed in the files (no
     * consumer found, version defined outside them) or the Spring Boot upgrade was not applied, the advisories of the
     * components concerned are counted again: the estimate matches the patch actually produced, never the theory.
     */
    @SuppressWarnings("unchecked")
    private static Map<String,Object> reconcile(Map<String,Object> out, Map<String,Object> overrides, String mode, Scan scan) {
        var block = Json.objectOrEmpty(overrides.get("extended".equals(mode) ? "extended" : "compatible"));
        Set<String> changed = new HashSet<>();
        boolean parentApplied = false;
        for (Object raw : Json.arrayOrEmpty(out.get("changes"))) {
            var c = Json.object(raw);
            changed.add(Json.string(c.get("coordinate")));
            parentApplied |= isBootUpgrade(c);
        }
        List<String> unplaced = new ArrayList<>();
        for (Object raw : Json.arrayOrEmpty(block.get("entries"))) {
            String coordinate = Json.string(Json.object(raw).get("coordinate"));
            if (!changed.contains(coordinate)) unplaced.add(coordinate);
        }
        String bootTarget = Json.string(overrides.get("springBootParent"));
        boolean bootMissing = !bootTarget.isEmpty() && !bootTarget.equals(scan.springBootVersion()) && !parentApplied;
        Set<String> ids = new java.util.TreeSet<>();
        for (Object id : Json.arrayOrEmpty(out.get("predictedAdvisoryIds"))) ids.add(String.valueOf(id));
        int before = ids.size();
        for (var v : scan.vulnerabilities()) {
            boolean stays = bootMissing ? !changed.contains(v.component()) : unplaced.contains(v.component());
            if (stays) ids.add(v.id());
        }
        List<String> notes = new ArrayList<>();
        for (Object n : Json.arrayOrEmpty(out.get("notes"))) notes.add(String.valueOf(n));
        if (bootMissing)
            notes.add("La montée de Spring Boot vers " + bootTarget + " n'a pas pu être placée dans les fichiers fournis : l'estimation "
                    + "compte les avis de toutes les dépendances non modifiées explicitement.");
        else if (!unplaced.isEmpty())
            notes.add(unplaced.size() + " correction(s) du bloc non placée(s) dans les fichiers fournis (" + String.join(", ", unplaced.subList(0, Math.min(6, unplaced.size())))
                    + (unplaced.size() > 6 ? "…" : "") + ") : leurs avis restent comptés dans l'estimation.");
        out.put("notes", List.copyOf(notes));
        if (ids.size() != before || bootMissing || !unplaced.isEmpty()) {
            out.put("predictedAdvisoriesAfter", (long) ids.size());
            out.put("predictedAdvisoryIds", List.copyOf(ids));
            out.put("estimateAdjusted", true);
        }
        out.put("unplacedCorrections", List.copyOf(unplaced));
        return withCoverage(out, scan);
    }

    private static Map<String,Object> maven(List<PomFile> files, Scan scan, String mode) {
        List<String> notes = new ArrayList<>();
        List<Module> modules = reactor(load(files), notes);
        var overrides = OverrideSnippets.forScan(scan);
        if (!Boolean.TRUE.equals(overrides.get("available"))) throw new IllegalArgumentException("Aucun correctif disponible pour cette analyse");
        boolean compatible = "compatible".equals(mode);
        var block = Json.objectOrEmpty(overrides.get(compatible ? "compatible" : "extended"));
        String bootParent = Json.string(overrides.get("springBootParent"));

        link(modules, notes);
        List<Module> tops = tops(modules);
        // The project analysed (SBOM metadata) must be one of these poms, otherwise the fix targets another project.
        String analysed = scan.project() == null ? "" : scan.project().trim();
        Boolean projectMatch = analysed.isEmpty() || analysed.equals("Imported SBOM") ? null
                : modules.stream().anyMatch(m -> m.artifactId.equals(analysed));
        if (Boolean.FALSE.equals(projectMatch))
            notes.add("Aucun pom.xml fourni n'a l'artifactId « " + analysed + " » du projet analysé : vérifiez que ces fichiers"
                    + " correspondent bien à l'analyse avant d'appliquer la correction.");
        List<Map<String,Object>> changes = new ArrayList<>();

        // 1. Spring Boot parent, or imported spring-boot-dependencies BOM. bootManaged: the poms whose versions come from
        // the Spring Boot this patch upgrades (the changed parent's tree, the trees of the poms importing the changed BOM).
        Set<Module> bootManaged = new HashSet<>();
        if (!bootParent.isEmpty() && SAFE.matcher(bootParent).matches()) {
            for (Module t : tops) {
                if (!BOOT_PARENT.equals(t.pom.parentCoordinate())) continue;
                var version = t.pom.parentVersion().orElse(null);
                String current = t.pom.content(version);
                if (version != null && SAFE.matcher(current).matches()) {
                    if (MavenVersion.compare(bootParent, current) > 0) {
                        t.edits.add(new Edit(version.contentStart(), version.contentEnd(), bootParent));
                        changes.add(change(BOOT_PARENT, current, bootParent, "PARENT", "version du parent Spring Boot", t.path));
                        bootManaged.addAll(t.subtree());
                    }
                } else if (version != null) {
                    notes.add(t.path + " : version du parent Spring Boot « " + current + " » non littérale : à passer en " + bootParent + " à sa source.");
                }
            }
            for (Module m : modules)
                if (!m.inheritsBoot())
                    for (Dependency d : m.pom.managed())
                        if (BOOT_BOM.equals(d.coordinate()) && "import".equals(d.scope()) && d.version() != null) {
                            setVersion(m, d, BOOT_BOM, d.rawVersion(), bootParent, "BOM Spring Boot importé", changes, notes);
                            if (bomPlaced(m, d.rawVersion(), changes)) bootManaged.addAll(m.subtree());
                        }
        }

        // 1b. The Boot upgrade placed above may move the MySQL driver coordinates (Spring Boot 2.7.8): a versionless
        // mysql:mysql-connector-java under that Spring Boot would no longer resolve, so its coordinates follow. Only in
        // poms whose versions come from the upgraded parent or imported BOM; explicit versions and other poms are reported.
        List<String> relocated = new ArrayList<>(), explicitMysql = new ArrayList<>(), reviewMysql = new ArrayList<>();
        String[] boot = bootUpgrade(changes);
        if (Compatibility.crosses(boot[0], boot[1], Compatibility.MYSQL_RELOCATED_IN)) {
            Set<Module> managed = bootManaged;
            for (Module m : modules) {
                for (Dependency d : m.pom.dependencies()) {
                    if (!Compatibility.MYSQL_OLD.equals(d.coordinate())) continue;
                    String where = m.path + ":" + lineAt(m.pom.text, d.element().start());
                    if (!d.rawVersion().isEmpty()) { explicitMysql.add(where); continue; }
                    var g = m.pom.child(d.element(), "groupId");
                    var a = m.pom.child(d.element(), "artifactId");
                    if (!managed.contains(m) || g.isEmpty() || a.isEmpty()) { reviewMysql.add(where); continue; }
                    m.edits.add(new Edit(g.get().contentStart(), g.get().contentEnd(), "com.mysql"));
                    m.edits.add(new Edit(a.get().contentStart(), a.get().contentEnd(), "mysql-connector-j"));
                    relocated.add(m.path);
                }
                for (Dependency d : m.pom.managed())
                    if (Compatibility.MYSQL_OLD.equals(d.coordinate()))
                        (d.rawVersion().isEmpty() ? reviewMysql : explicitMysql).add(m.path + ":" + lineAt(m.pom.text, d.element().start()));
            }
        }

        // 2. Each block entry.
        for (Object raw : Json.arrayOrEmpty(block.get("entries"))) {
            var e = Json.objectOrEmpty(raw);
            String coordinate = Json.string(e.get("coordinate")), from = Json.string(e.get("from")), to = Json.string(e.get("to"));
            if (!MavenCentralClient.valid(coordinate) || !SAFE.matcher(to).matches()) continue;
            // 2a. Wherever its version is written: module dependencies and dependencyManagement entries.
            for (Module m : modules) {
                for (Dependency d : m.pom.dependencies())
                    if (coordinate.equals(d.coordinate()) && !d.rawVersion().isEmpty())
                        setVersion(m, d, coordinate, from, to, "version déclarée dans <dependencies>", changes, notes);
                for (Dependency d : m.pom.managed())
                    if (coordinate.equals(d.coordinate()) && !"import".equals(d.scope()) && !d.rawVersion().isEmpty())
                        setVersion(m, d, coordinate, from, to, "entrée existante de <dependencyManagement>", changes, notes);
            }
            // 2b. Transitive use: every inheritance chain must manage it.
            String property = Json.string(e.get("bootProperty"));
            for (Module t : tops) {
                if (covered(t, coordinate)) continue;
                if (!property.isEmpty() && t.inheritsBoot()) {
                    for (Module s : t.subtree()) {
                        if (s == t || s.pom.property(property).isEmpty()) continue;
                        String current = s.pom.properties().get(property);
                        if (SAFE.matcher(current).matches() && MavenVersion.compare(to, current) > 0) {
                            setProperty(s, property, to, coordinate);
                            changes.add(change(coordinate, current, to, "BOOT_PROPERTY",
                                    "propriété Spring Boot <" + property + "> redéfinie dans ce module", s.path));
                        }
                    }
                    String current = t.pom.properties().get(property);
                    if (current == null || (SAFE.matcher(current).matches() && MavenVersion.compare(to, current) > 0)) {
                        setProperty(t, property, to, coordinate);
                        changes.add(change(coordinate, from, to, "BOOT_PROPERTY", "propriété Spring Boot <" + property + ">", t.path));
                    }
                    continue;
                }
                String[] c = coordinate.split(":");
                String[] previous = t.additions.get(coordinate);
                String reference = t.propertyRefs.get(coordinate);
                String version = reference != null && to.equals(t.propertyValues.get(reference)) ? "${" + reference + "}" : to;
                if (previous == null || MavenVersion.compare(to, previous[4]) > 0) {
                    t.additions.put(coordinate, new String[] {c[0], c[1], version, coordinate + " " + from + " → " + to, to});
                    if (previous == null)
                        changes.add(change(coordinate, from, to, "DEPENDENCY_MANAGEMENT_ADDED", "nouvelle entrée de <dependencyManagement>", t.path));
                }
            }
        }

        // 3. Apply, file by file.
        List<Map<String,Object>> fileResults = new ArrayList<>();
        StringBuilder patch = new StringBuilder();
        for (Module m : modules) {
            String patched = apply(m);
            String diff = UnifiedDiff.of(m.path, m.pom.text, patched);
            Map<String,Object> f = new LinkedHashMap<>();
            f.put("path", m.path);
            f.put("changed", !diff.isEmpty());
            if (!diff.isEmpty()) {
                f.put("patchedPom", patched);
                f.put("diff", diff);
                patch.append("diff --git a/").append(m.path).append(" b/").append(m.path).append('\n').append(diff);
            }
            fileResults.add(f);
            for (var p : m.propertyReasons.entrySet())
                if (m.pom.property(p.getKey()).isPresent())
                    notes.add("Propriété <" + p.getKey() + "> modifiée dans " + m.path
                            + " : elle s'applique à toutes les dépendances qui l'utilisent"
                            + (m.children.isEmpty() ? "." : ", dans ce pom et les modules qui en héritent."));
        }

        String java = javaVersion(modules);
        if (!java.isBlank() && !bootParent.isEmpty() && Integer.parseInt(java.split("\\.")[0]) < 17)
            notes.add("Java " + java + " déclaré : le bloc reste sur Spring Boot " + MavenVersion.segment(bootParent, 0)
                    + ".x ; une migration vers Spring Boot 3+ demandera Java 17.");

        Map<String,Object> out = new LinkedHashMap<>();
        out.put("mode", compatible ? "compatible" : "extended");
        out.put("buildSystem", "maven");
        out.put("files", fileResults);
        out.put("patch", patch.toString());
        out.put("changes", dedupe(changes));
        out.put("notes", List.copyOf(new LinkedHashSet<>(notes)));
        out.put("javaVersion", java);
        out.put("modules", modules.stream().map(ProjectPatcher::describe).toList());
        out.put("predictedAdvisoriesAfter", block.get("predictedAdvisoriesAfter"));
        out.put("distinctAdvisories", overrides.get("distinctAdvisories"));
        out.put("projectMatch", projectMatch);
        for (String key : List.of("incoming", "shifted", "incomingChecked", "incomingComplete", "predictedAdvisoryIds"))
            if (block.containsKey(key)) out.put(key, block.get(key));
        out.put("beyondThisBlock", block.get("beyondThisBlock"));
        out.put("mysqlRelocated", List.copyOf(new LinkedHashSet<>(relocated)));
        out.put("mysqlExplicit", List.copyOf(new LinkedHashSet<>(explicitMysql)));
        out.put("mysqlReview", List.copyOf(new LinkedHashSet<>(reviewMysql)));
        return out;
    }

    /**
     * A change that moves Spring Boot itself: the Maven parent or Gradle plugin (how PARENT), or the imported
     * spring-boot-dependencies BOM, whether its version is written in place or in a property.
     */
    static boolean isBootUpgrade(Map<?,?> change) {
        return "PARENT".equals(change.get("how")) || BOOT_PARENT.equals(change.get("coordinate")) || BOOT_BOM.equals(change.get("coordinate"));
    }

    /** The BOM version of this pom ("2.6.3" or "${boot.version}") was changed where it is written. */
    private static boolean bomPlaced(Module m, String raw, List<Map<String,Object>> changes) {
        String where = m.path;
        var property = java.util.regex.Pattern.compile("^\\$\\{([^}]+)\\}$").matcher(raw == null ? "" : raw.strip());
        if (property.matches()) {
            Module definer = m.definer(property.group(1));
            if (definer == null) return false;
            where = definer.path;
        }
        for (var c : changes) if (BOOT_BOM.equals(c.get("coordinate")) && where.equals(c.get("file"))) return true;
        return false;
    }

    /** The Spring Boot upgrade placed by these changes: {lowest from, to}, or {"", ""} when none. */
    static String[] bootUpgrade(List<Map<String,Object>> changes) {
        String from = "", to = "";
        for (var c : changes)
            if (isBootUpgrade(c)) {
                String f = String.valueOf(c.get("from")), t = String.valueOf(c.get("to"));
                if (from.isEmpty() || (SAFE.matcher(f).matches() && MavenVersion.compare(f, from) < 0)) from = f;
                if (to.isEmpty() || MavenVersion.compare(t, to) > 0) to = t;
            }
        return new String[] {from, to};
    }

    /**
     * Compatibility notes of the patch (see {@link Compatibility}) and its verification state: generated only. Nothing
     * here was compiled, tested or analysed again, and the result never says otherwise.
     */
    @SuppressWarnings("unchecked")
    private static Map<String,Object> withCompatibility(Map<String,Object> out, Scan scan, String mode, List<PomFile> resources,
                                                       Compatibility.Coverage coverage) {
        var block = Json.objectOrEmpty(OverrideSnippets.forScan(scan).get("compatible".equals(mode) ? "compatible" : "extended"));
        List<Map<String,Object>> entries = new ArrayList<>();
        for (Object raw : Json.arrayOrEmpty(block.get("entries"))) entries.add(Json.objectOrEmpty(raw));
        List<Map<String,Object>> changes = (List<Map<String,Object>>) out.getOrDefault("changes", List.of());
        String[] boot = bootUpgrade(changes);
        var mysql = new Compatibility.Mysql(strings(out.get("mysqlRelocated")), strings(out.get("mysqlExplicit")),
                strings(out.get("mysqlCatalog")), strings(out.get("mysqlReview")));
        var compat = Compatibility.notes(scan, boot[0], boot[1], entries, mysql, resources, coverage);
        out.put("compatibility", compat);
        out.put("resourceCoverage", coverage.toMap());
        List<String> notes = new ArrayList<>((List<String>) out.getOrDefault("notes", List.of()));
        for (var n : compat) notes.add(Compatibility.asText(n));
        // Shown whatever else is said: what was not read can hide a point to check.
        String partial = coverage.omissionText();
        if (!partial.isEmpty()) notes.add(partial);
        out.put("notes", List.copyOf(new LinkedHashSet<>(notes)));
        boolean generated = Json.arrayOrEmpty(out.get("files")).stream().anyMatch(f -> Boolean.TRUE.equals(Json.objectOrEmpty(f).get("changed")));
        out.put("verification", verification(generated));
        return out;
    }

    private static List<String> strings(Object value) {
        return value instanceof List<?> l ? l.stream().map(String::valueOf).toList() : List.of();
    }

    /** What has been shown about the patch: generated (or not); compilation, tests and a new analysis are not verified. */
    static Map<String,Object> verification(boolean generated) {
        Map<String,Object> v = new LinkedHashMap<>();
        v.put("generated", generated);
        v.put("compiled", "NOT_VERIFIED");
        v.put("tested", "NOT_VERIFIED");
        v.put("reanalysed", "NOT_VERIFIED");
        return v;
    }

    /**
     * Every explicit version of the project, resolved through local parents: "coordinate" → ["file: version"].
     * Versions that cannot be resolved locally are reported as "file: ${property}". Used to check a patch.
     */
    static Map<String,List<String>> declaredVersions(List<PomFile> files) {
        List<Module> modules = load(files);
        link(modules, new ArrayList<>());
        Map<String,List<String>> out = new java.util.TreeMap<>();
        for (Module m : modules) {
            List<Dependency> all = new ArrayList<>(m.pom.dependencies());
            for (Dependency d : m.pom.managed()) if (!"import".equals(d.scope())) all.add(d);
            for (Dependency d : all) {
                if (d.rawVersion().isEmpty()) continue;
                String version = d.rawVersion(), property = m.pom.propertyName(version);
                if (property != null) { String value = m.effectiveProperty(property); if (value != null) version = value; }
                out.computeIfAbsent(d.coordinate(), k -> new ArrayList<>()).add(m.path + ": " + version);
            }
        }
        return out;
    }

    // ---------------------------------------------------------------- loading and linking

    private static List<Module> load(List<PomFile> files) {
        if (files == null || files.isEmpty()) throw new IllegalArgumentException("Aucun pom.xml fourni");
        if (files.size() > MAX_FILES) throw new IllegalArgumentException("Trop de fichiers (" + MAX_FILES + " pom.xml maximum)");
        long total = 0;
        Map<String,Module> byPath = new LinkedHashMap<>();
        for (PomFile f : files) {
            String path = normalize(f.path());
            if (byPath.containsKey(path)) throw new IllegalArgumentException("Fichier fourni deux fois : " + path);
            total += f.text() == null ? 0 : f.text().length();
            if (total > MAX_BUILD_BYTES) throw new IllegalArgumentException("Projet trop volumineux (16 Mo de pom.xml maximum)");
            PomModel pom;
            try { pom = PomModel.parse(f.text()); }
            catch (IllegalArgumentException ex) { throw new IllegalArgumentException(path + " : " + ex.getMessage()); }
            byPath.put(path, new Module(path, pom));
        }
        List<Module> out = new ArrayList<>(byPath.values());
        out.sort(Comparator.comparingInt((Module m) -> m.path.split("/").length).thenComparing(m -> m.path));
        return out;
    }

    /**
     * The Maven reactor: with a root pom.xml, only the poms reachable through &lt;modules&gt; (profiles included), as
     * Maven builds them; test fixtures such as src/test/resources/**&#47;pom.xml are left alone. Without a root pom,
     * every pom outside a "src" folder.
     */
    private static List<Module> reactor(List<Module> modules, List<String> notes) {
        Map<String,Module> byPath = new LinkedHashMap<>();
        for (Module m : modules) byPath.put(m.path, m);
        Set<String> kept = new LinkedHashSet<>();
        Module root = byPath.get("pom.xml");
        if (root != null) {
            List<Module> todo = new ArrayList<>(List.of(root));
            while (!todo.isEmpty()) {
                Module m = todo.remove(0);
                if (!kept.add(m.path)) continue;
                List<Element> declared = new ArrayList<>(m.pom.all("project/modules/module"));
                declared.addAll(m.pom.all("project/profiles/profile/modules/module"));
                for (Element e : declared) {
                    String target = resolve(m.dir, m.pom.content(e));
                    if (target != null && byPath.containsKey(target)) todo.add(byPath.get(target));
                }
            }
        } else {
            for (Module m : modules) if (!List.of(m.path.split("/")).contains("src")) kept.add(m.path);
            if (kept.isEmpty()) kept.addAll(byPath.keySet());
        }
        List<String> ignored = modules.stream().map(m -> m.path).filter(p -> !kept.contains(p)).toList();
        if (!ignored.isEmpty())
            notes.add(ignored.size() + " pom.xml hors du projet Maven ignoré(s), non modifié(s) (" + String.join(", ",
                    ignored.subList(0, Math.min(3, ignored.size()))) + (ignored.size() > 3 ? "…" : "")
                    + ") : ni modules du pom.xml racine, ni projets indépendants.");
        return modules.stream().filter(m -> kept.contains(m.path)).toList();
    }

    /** Relative path, "/" separated, without "." or ".." segments, ending with pom.xml. */
    static String normalize(String raw) {
        String shown = raw == null ? "" : raw.length() > 120 ? raw.substring(0, 120) + "…" : raw;
        if (raw == null || raw.isBlank() || raw.length() > 500) throw new IllegalArgumentException("Chemin de fichier invalide : " + shown);
        String p = raw.replace('\\', '/');
        while (p.startsWith("./")) p = p.substring(2);
        if (p.startsWith("/") || p.matches("^[A-Za-z]:.*")) throw new IllegalArgumentException("Chemin absolu refusé : " + shown);
        String[] segments = p.split("/");
        if (segments.length > 30) throw new IllegalArgumentException("Chemin trop profond : " + shown);
        for (String s : segments)
            if (s.isEmpty() || s.equals(".") || s.equals("..") || !SEGMENT.matcher(s).matches())
                throw new IllegalArgumentException("Chemin refusé : " + shown);
        String joined = String.join("/", segments);
        if (!segments[segments.length - 1].equals("pom.xml") && !GradlePatcher.isGradleFile(joined) && !Compatibility.isResourceFile(joined))
            throw new IllegalArgumentException("Seuls les fichiers de build Maven ou Gradle sont acceptés (pom.xml, build.gradle(.kts), "
                    + "settings.gradle(.kts), gradle.properties, gradle/*.versions.toml), plus, en lecture seule, "
                    + "src/main/resources/application*.properties|yml et les scripts .sql : " + shown);
        return joined;
    }

    /** dir + relative, normalized; null when it leaves the provided tree. A directory designates its pom.xml. */
    static String resolve(String dir, String relative) {
        List<String> parts = new ArrayList<>();
        if (!dir.isEmpty()) parts.addAll(List.of(dir.split("/")));
        for (String s : relative.replace('\\', '/').split("/")) {
            if (s.isEmpty() || s.equals(".")) continue;
            if (s.equals("..")) { if (parts.isEmpty()) return null; parts.remove(parts.size() - 1); }
            else parts.add(s);
        }
        if (parts.isEmpty()) return null;
        if (!parts.get(parts.size() - 1).endsWith(".xml")) parts.add("pom.xml");
        return String.join("/", parts);
    }

    private static void link(List<Module> modules, List<String> notes) {
        Map<String,Module> byPath = new LinkedHashMap<>();
        for (Module m : modules) byPath.put(m.path, m);
        for (Module m : modules) {
            var parentElement = m.pom.first("project/parent");
            if (parentElement.isEmpty()) continue;
            String pg = m.pom.childText(parentElement.get(), "groupId"), pa = m.pom.childText(parentElement.get(), "artifactId");
            Optional<Element> relative = m.pom.child(parentElement.get(), "relativePath");
            String explicit = relative.map(m.pom::content).orElse(null);
            Module candidate = null;
            String resolved = null;
            if (explicit == null || !explicit.isEmpty()) {
                resolved = resolve(m.dir, explicit == null ? "../pom.xml" : explicit);
                Module c = resolved == null ? null : byPath.get(resolved);
                if (c != null && c != m && c.groupId.equals(pg) && c.artifactId.equals(pa)) candidate = c;
            }
            if (candidate == null) {
                List<Module> same = modules.stream().filter(x -> x != m && x.groupId.equals(pg) && x.artifactId.equals(pa)).toList();
                if (same.size() == 1) candidate = same.get(0);
            }
            if (candidate != null) {
                boolean cycle = false;
                for (Module a = candidate; a != null; a = a.parent) if (a == m) { cycle = true; break; }
                if (cycle) throw new IllegalArgumentException("Héritage circulaire entre " + m.path + " et " + candidate.path);
                m.parent = candidate;
                candidate.children.add(m);
            } else if (resolved != null && !byPath.containsKey(resolved) && !pg.startsWith("org.springframework.boot")) {
                notes.add(m.path + " : parent " + pg + ":" + pa + " attendu en " + resolved
                        + " mais non fourni ; importez tout le projet pour corriger aussi les versions qu'il définit.");
            }
        }
        // Modules listed in <modules> but not provided.
        List<String> missing = new ArrayList<>();
        for (Module m : modules)
            for (Element e : m.pom.all("project/modules/module")) {
                String target = resolve(m.dir, m.pom.content(e));
                if (target != null && !byPath.containsKey(target)) missing.add(target);
            }
        if (!missing.isEmpty())
            notes.add("Modules déclarés mais non fournis (" + String.join(", ", missing.subList(0, Math.min(5, missing.size())))
                    + (missing.size() > 5 ? "…" : "") + ") : importez le dossier complet du projet pour corriger aussi leurs versions.");
    }

    /**
     * Tops of the inheritance chains that need management. An aggregator whose provided modules inherit from another
     * parent manages nothing for them, so it is left alone.
     */
    private static List<Module> tops(List<Module> modules) {
        Set<String> provided = new HashSet<>();
        for (Module m : modules) provided.add(m.path);
        List<Module> out = new ArrayList<>();
        for (Module m : modules) {
            if (m.parent != null) continue;
            boolean pureAggregator = m.children.isEmpty() && m.aggregatorOnly() && m.pom.all("project/modules/module").stream()
                    .map(e -> resolve(m.dir, m.pom.content(e))).anyMatch(provided::contains);
            if (!pureAggregator) out.add(m);
        }
        return out.isEmpty() ? List.copyOf(modules.stream().filter(m -> m.parent == null).toList()) : out;
    }

    /** The chain manages the coordinate at its top, or is a single pom that declares it. */
    private static boolean covered(Module top, String coordinate) {
        for (Dependency d : top.pom.managed())
            if (coordinate.equals(d.coordinate()) && !"import".equals(d.scope()) && !d.rawVersion().isEmpty()) return true;
        if (top.children.isEmpty())
            for (Dependency d : top.pom.dependencies())
                if (coordinate.equals(d.coordinate()) && !d.rawVersion().isEmpty()) return true;
        return false;
    }

    // ---------------------------------------------------------------- version edits

    private static void setProperty(Module where, String property, String value, String coordinate) {
        String previous = where.propertyValues.get(property);
        if (previous == null || MavenVersion.compare(value, previous) > 0) where.propertyValues.put(property, value);
        where.propertyReasons.merge(property, coordinate, (a, b) -> a.contains(b) ? a : a + ", " + b);
    }

    /** Literal version: replaced. ${property}: changed where it is defined, or redefined at the top of the chain. */
    private static void setVersion(Module m, Dependency d, String coordinate, String from, String to, String where,
                                   List<Map<String,Object>> changes, List<String> notes) {
        String raw = d.rawVersion();
        String property = m.pom.propertyName(raw);
        if (property != null) {
            Module definer = m.definer(property);
            if (definer != null) {
                String current = definer.pom.properties().get(property);
                if (!SAFE.matcher(current).matches()) {
                    notes.add(coordinate + " : propriété <" + property + "> de " + definer.path + " vaut « " + current
                            + " » : à passer en " + to + " à sa source.");
                    return;
                }
                if (MavenVersion.compare(to, current) <= 0) return;   // already at or above: never downgrade
                setProperty(definer, property, to, d.coordinate());
                if (definer == m.top()) definer.propertyRefs.putIfAbsent(coordinate, property);
                changes.add(change(coordinate, current, to, "PROJECT_PROPERTY", "propriété <" + property + "> (" + where + ")", definer.path));
            } else if (builtin(property)) {
                notes.add(m.path + " : " + coordinate + " utilise « " + raw + " », valeur calculée par Maven : à passer en " + to + " à la main.");
            } else {
                Module top = m.top();
                setProperty(top, property, to, d.coordinate());
                changes.add(change(coordinate, from, to, "INHERITED_PROPERTY",
                        "propriété <" + property + "> héritée d'un parent externe, redéfinie (" + where + ")", top.path));
            }
        } else if (SAFE.matcher(raw).matches()) {
            if (MavenVersion.compare(to, raw) <= 0) return;
            m.edits.add(new Edit(d.version().contentStart(), d.version().contentEnd(), to));
            changes.add(change(coordinate, raw, to, "DECLARED_VERSION", where, m.path));
        } else {
            notes.add(m.path + " : " + coordinate + " version « " + raw + " » non modifiable automatiquement : à passer en " + to + ".");
        }
    }

    private static boolean builtin(String property) {
        return property.startsWith("project.") || property.startsWith("pom.") || property.startsWith("env.")
                || property.startsWith("settings.") || property.startsWith("maven.") || property.startsWith("parent.")
                || Set.of("revision", "sha1", "changelist", "basedir", "version").contains(property);
    }

    private static Map<String,Object> change(String coordinate, String from, String to, String how, String where, String file) {
        Map<String,Object> m = new LinkedHashMap<>();
        m.put("coordinate", coordinate); m.put("from", from); m.put("to", to); m.put("how", how); m.put("where", where); m.put("file", file);
        return m;
    }

    private static List<Map<String,Object>> dedupe(List<Map<String,Object>> changes) {
        Map<String,Map<String,Object>> out = new LinkedHashMap<>();
        for (var c : changes) out.putIfAbsent(c.get("coordinate") + "|" + c.get("how") + "|" + c.get("where") + "|" + c.get("file"), c);
        return List.copyOf(out.values());
    }

    // ---------------------------------------------------------------- applying to one file

    private static String apply(Module m) {
        PomModel pom = m.pom;
        String nl = m.newline, indent = indentUnit(pom);
        List<Edit> edits = new ArrayList<>(m.edits);
        StringBuilder newProperties = new StringBuilder();
        for (var p : m.propertyValues.entrySet()) {
            var existing = pom.property(p.getKey());
            if (existing.isPresent()) edits.add(new Edit(existing.get().contentStart(), existing.get().contentEnd(), p.getValue()));
            else newProperties.append(indent).append(indent).append('<').append(p.getKey()).append('>').append(p.getValue())
                    .append("</").append(p.getKey()).append('>').append(nl);
        }
        if (newProperties.length() > 0) {
            var props = pom.first("project/properties");
            if (props.isPresent() && !props.get().selfClosing()) {
                int at = lineStart(pom.text, props.get().contentEnd());
                String prefix = at == props.get().contentEnd() && !pom.text.substring(props.get().contentStart(), at).contains("\n") ? nl : "";
                edits.add(new Edit(at, at, prefix + newProperties));
            } else if (props.isPresent()) {
                edits.add(new Edit(props.get().start(), props.get().end(), "<properties>" + nl + newProperties + indent + "</properties>"));
            } else {
                int at = insertionPoint(pom);
                edits.add(new Edit(at, at, indent + "<properties>" + nl + newProperties + indent + "</properties>" + nl));
            }
        }
        if (!m.additions.isEmpty()) {
            String entryIndent = indent + indent + indent;
            StringBuilder b = new StringBuilder();
            for (String[] a : m.additions.values())
                b.append(entryIndent).append("<!-- LegacyGuard : ").append(a[3].replace("--", "-")).append(" -->").append(nl)
                 .append(entryIndent).append("<dependency>").append(nl)
                 .append(entryIndent).append(indent).append("<groupId>").append(a[0]).append("</groupId>").append(nl)
                 .append(entryIndent).append(indent).append("<artifactId>").append(a[1]).append("</artifactId>").append(nl)
                 .append(entryIndent).append(indent).append("<version>").append(a[2]).append("</version>").append(nl)
                 .append(entryIndent).append("</dependency>").append(nl);
            var managedDeps = pom.first("project/dependencyManagement/dependencies");
            var management = pom.first("project/dependencyManagement");
            if (managedDeps.isPresent() && !managedDeps.get().selfClosing()) {
                int at = lineStart(pom.text, managedDeps.get().contentEnd());
                edits.add(new Edit(at, at, b.toString()));
            } else if (management.isPresent() && !management.get().selfClosing() && managedDeps.isEmpty()) {
                int at = lineStart(pom.text, management.get().contentEnd());
                edits.add(new Edit(at, at, indent + indent + "<dependencies>" + nl + b + indent + indent + "</dependencies>" + nl));
            } else if (management.isEmpty()) {
                int at = pom.first("project/dependencies").map(d -> lineStart(pom.text, d.start())).orElse(insertionPoint(pom));
                edits.add(new Edit(at, at, indent + "<dependencyManagement>" + nl + indent + indent + "<dependencies>" + nl + b
                        + indent + indent + "</dependencies>" + nl + indent + "</dependencyManagement>" + nl));
            } else {
                throw new IllegalArgumentException(m.path + " : section <dependencyManagement> vide non modifiable automatiquement");
            }
        }
        edits.sort(Comparator.comparingInt(Edit::start).thenComparingInt(Edit::end));
        for (int i = 1; i < edits.size(); i++)
            if (edits.get(i).start() < edits.get(i - 1).end()) throw new IllegalStateException("Modifications en conflit dans " + m.path);
        StringBuilder result = new StringBuilder(pom.text);
        for (int i = edits.size() - 1; i >= 0; i--) result.replace(edits.get(i).start(), edits.get(i).end(), edits.get(i).text());
        String patched = result.toString();
        PomModel.parse(patched);   // the output must still be a well-formed pom
        return patched;
    }

    /** Indentation unit of the file (tab, 2 or 4 spaces). */
    private static String indentUnit(PomModel pom) {
        int best = Integer.MAX_VALUE;
        for (String line : pom.text.split("\n")) {
            if (line.startsWith("\t")) return "\t";
            int n = 0;
            while (n < line.length() && line.charAt(n) == ' ') n++;
            if (n > 0 && n < line.length() && line.charAt(n) == '<') best = Math.min(best, n);
        }
        return best == Integer.MAX_VALUE || best > 8 ? "    " : " ".repeat(best);
    }

    private static int lineStart(String text, int offset) {
        int nl = text.lastIndexOf('\n', offset - 1);
        int start = nl + 1;
        return text.substring(start, offset).isBlank() ? start : offset;
    }

    /** Where a new top-level section goes: before <dependencyManagement>, <dependencies>, <build> or </project>. */
    private static int insertionPoint(PomModel pom) {
        var target = pom.first("project/dependencyManagement").or(() -> pom.first("project/dependencies"))
                .or(() -> pom.first("project/build"));
        if (target.isPresent()) return lineStart(pom.text, target.get().start());
        Element project = pom.first("project").orElseThrow();
        return lineStart(pom.text, project.contentEnd());
    }

    // ---------------------------------------------------------------- reporting

    /** Lowest Java release declared by a module (properties resolved through local parents), "" when none. */
    private static String javaVersion(List<Module> modules) {
        String lowest = "";
        for (Module m : modules) {
            for (String key : List.of("java.version", "maven.compiler.release", "maven.compiler.target", "maven.compiler.source")) {
                String value = m.effectiveProperty(key);
                if (value == null) continue;
                String name = m.pom.propertyName(value);
                if (name != null) value = m.effectiveProperty(name);
                if (value == null || !value.matches("[0-9.]{1,6}")) continue;
                if (value.startsWith("1.")) value = value.substring(2);
                if (value.isEmpty() || !Character.isDigit(value.charAt(0))) continue;
                if (lowest.isEmpty() || Integer.parseInt(value.split("\\.")[0]) < Integer.parseInt(lowest.split("\\.")[0])) lowest = value;
                break;
            }
        }
        return lowest;
    }

    private static Map<String,Object> describe(Module m) {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("path", m.path);
        out.put("coordinate", m.coordinate());
        out.put("parent", m.parent != null ? m.parent.path : m.pom.parentCoordinate());
        out.put("localParent", m.parent != null);
        out.put("modules", m.children.size());
        out.put("springBoot", m.inheritsBoot());
        return out;
    }
}
