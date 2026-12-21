package com.legacyguard;

import com.legacyguard.ProjectPatcher.PomFile;
import com.legacyguard.ScanModel.Scan;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Applies a copy-ready block to a Gradle build (Groovy or Kotlin DSL, single or multi-project), changing each version
 * where it is written, without running Gradle:
 * <ul>
 *   <li>the Spring Boot plugin version (plugins block, settings pluginManagement, version catalog, buildscript classpath,
 *       imported spring-boot-dependencies BOM);</li>
 *   <li>a declared version ("group:artifact:version", map notation, catalog library): literal → replaced; a property
 *       ($name, ${property("name")}, catalog version.ref) → changed where it is defined (ext/extra, gradle.properties,
 *       [versions] of the catalog);</li>
 *   <li>a transitive artifact, in each module that does not declare it: the Spring Boot property (with the
 *       io.spring.dependency-management plugin), else a dependencyManagement entry (same plugin), else a Gradle
 *       dependency constraint.</li>
 * </ul>
 * Comments are skipped, strings are matched exactly, nothing else is reformatted, and every build script must keep
 * balanced braces and parentheses after the change. No version is ever lowered.
 */
public final class GradlePatcher {
    private GradlePatcher() {}

    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_.\\-]{1,120}");
    private static final Set<String> BUILD = Set.of("build.gradle", "build.gradle.kts");
    private static final Set<String> SETTINGS = Set.of("settings.gradle", "settings.gradle.kts");
    private static final String BOOT_PLUGIN = "org.springframework.boot";
    private static final String DEP_MGMT_PLUGIN = "io.spring.dependency-management";
    private static final Set<String> BOOT_VERSIONED = Set.of("org.springframework.boot:spring-boot-gradle-plugin",
            "org.springframework.boot:spring-boot-dependencies");
    /** Version text of a dependency string: a template ${...} or plain characters. */
    private static final Pattern DEP_STRING = Pattern.compile(
            "([\"'])([A-Za-z0-9_.\\-]+):([A-Za-z0-9_.\\-]+):(\\$\\{[^}\\n]{1,160}\\}|\\$[A-Za-z_][A-Za-z0-9_]*|[^\"':@\\s$]+)((?::[^\"'@\\s]*)?(?:@[^\"'\\s]*)?)\\1");
    private static final Pattern PLUGIN_VERSION = Pattern.compile(
            "\\bid\\s*\\(?\\s*([\"'])" + Pattern.quote(BOOT_PLUGIN) + "\\1\\s*\\)?\\s*version\\s*\\(?\\s*(?:([\"'])([^\"'\\n]{1,160})\\2|([A-Za-z_][A-Za-z0-9_.]*))");

    static boolean isGradleFile(String path) {
        String name = path.substring(path.lastIndexOf('/') + 1);
        return BUILD.contains(name) || SETTINGS.contains(name) || name.equals("gradle.properties") || isCatalog(path);
    }
    static boolean isCatalog(String path) {
        return path.endsWith(".versions.toml") && (path.equals("gradle/" + path.substring(path.lastIndexOf('/') + 1))
                || path.endsWith("/gradle/" + path.substring(path.lastIndexOf('/') + 1)));
    }
    private static String name(String path) { return path.substring(path.lastIndexOf('/') + 1); }
    private static String dir(String path) { return path.contains("/") ? path.substring(0, path.lastIndexOf('/')) : ""; }

    private record Edit(int start, int end, String text) {}

    /** A build file with two masks of the same length: comments blanked; comments and string contents blanked. */
    private static final class Source {
        final String path, text, code, structure, newline, indent;
        final boolean kotlin;
        final List<Edit> edits = new ArrayList<>();
        final Map<String,String> addedProperties = new LinkedHashMap<>();   // property → value, to add in this file
        final Map<String,String[]> managedAdds = new LinkedHashMap<>();       // coordinate → {version, comment}
        final Map<String,String[]> constraintAdds = new LinkedHashMap<>();    // coordinate → {version, comment}
        Source(String path, String text) {
            this.path = path;
            this.text = text;
            this.kotlin = path.endsWith(".kts");
            String[] masks = BUILD.contains(name(path)) || SETTINGS.contains(name(path)) ? mask(text) : new String[] {text, text};
            this.code = masks[0];
            this.structure = masks[1];
            this.newline = text.contains("\r\n") ? "\r\n" : "\n";
            this.indent = indentUnit(text);
        }
        boolean build() { return BUILD.contains(name(path)); }
        String q(String s) { return kotlin ? "\"" + s + "\"" : "'" + s + "'"; }
    }

    /** {comments blanked, comments and string contents blanked}; offsets and newlines are kept. */
    static String[] mask(String text) {
        char[] code = text.toCharArray(), structure = text.toCharArray();
        int i = 0, n = text.length();
        while (i < n) {
            char c = text.charAt(i);
            if (c == '/' && i + 1 < n && text.charAt(i + 1) == '/') {
                while (i < n && text.charAt(i) != '\n') { code[i] = ' '; structure[i] = ' '; i++; }
            } else if (c == '/' && i + 1 < n && text.charAt(i + 1) == '*') {
                int end = text.indexOf("*/", i + 2);
                end = end < 0 ? n : end + 2;
                for (; i < end; i++) if (text.charAt(i) != '\n') { code[i] = ' '; structure[i] = ' '; }
            } else if (c == '"' || c == '\'') {
                boolean triple = i + 2 < n && text.charAt(i + 1) == c && text.charAt(i + 2) == c;
                int start = i + (triple ? 3 : 1), j = start;
                while (j < n) {
                    char d = text.charAt(j);
                    if (!triple && d == '\\') { j += 2; continue; }
                    if (!triple && d == '\n') break;
                    if (d == c && (!triple || (j + 2 < n && text.charAt(j + 1) == c && text.charAt(j + 2) == c))) break;
                    j++;
                }
                for (int k = start; k < Math.min(j, n); k++) if (text.charAt(k) != '\n') structure[k] = ' ';
                i = Math.min(n, j + (triple ? 3 : 1));
            } else i++;
        }
        return new String[] {new String(code), new String(structure)};
    }

    private static String indentUnit(String text) {
        int best = Integer.MAX_VALUE;
        for (String line : text.split("\n")) {
            if (line.startsWith("\t")) return "\t";
            int k = 0;
            while (k < line.length() && line.charAt(k) == ' ') k++;
            if (k > 0 && k < line.length()) best = Math.min(best, k);
        }
        return best == Integer.MAX_VALUE || best > 8 ? "    " : " ".repeat(best);
    }

    /** Brace depth at an offset, from the structure mask. */
    private static int depthAt(String structure, int offset) {
        int depth = 0;
        for (int i = 0; i < offset; i++) {
            char c = structure.charAt(i);
            if (c == '{') depth++; else if (c == '}') depth--;
        }
        return depth;
    }

    /** [open brace, close brace] of a block "name {" at the given depth (searching between from and to), or null. */
    private static int[] block(String structure, String name, int depth, int from, int to) {
        Matcher m = Pattern.compile("(?<![A-Za-z0-9_.])" + Pattern.quote(name) + "\\s*\\{").matcher(structure);
        m.region(from, to);
        while (m.find()) {
            int open = m.end() - 1;
            if (depthAt(structure, m.start()) != depth) continue;
            int level = 0;
            for (int i = open; i < structure.length(); i++) {
                char c = structure.charAt(i);
                if (c == '{') level++;
                else if (c == '}' && --level == 0) return new int[] {open, i};
            }
            return null;
        }
        return null;
    }

    /** Braces, brackets and parentheses balanced outside comments and strings (a script LegacyGuard may edit). */
    static boolean wellFormed(String script) {
        return balanced(mask(script)[1]);
    }

    private static boolean balanced(String structure) {
        int braces = 0, parens = 0;
        for (int i = 0; i < structure.length(); i++) {
            char c = structure.charAt(i);
            if (c == '{') braces++; else if (c == '}') braces--;
            else if (c == '(') parens++; else if (c == ')') parens--;
            if (braces < 0 || parens < 0) return false;
        }
        return braces == 0 && parens == 0;
    }

    /**
     * Inserts whole lines as the last statements of a block [open, close], whatever its layout: before the line of the
     * closing brace when the block spans several lines, otherwise just before the closing brace of a one-line block.
     */
    private static Edit appendInBlock(String text, int[] block, String lines, String nl) {
        int start = lineStart(text, block[1]);
        if (start > block[0]) return new Edit(start, start, lines);
        int from = block[1];
        while (from > block[0] + 1 && (text.charAt(from - 1) == ' ' || text.charAt(from - 1) == '\t')) from--;
        return new Edit(from, block[1], nl + lines);
    }

    private static int lineStart(String text, int offset) { return text.lastIndexOf('\n', offset - 1) + 1; }
    private static int lineEnd(String text, int offset) { int e = text.indexOf('\n', offset); return e < 0 ? text.length() : e + 1; }
    private static String leading(String text, int offset) {
        int s = lineStart(text, offset), e = s;
        while (e < text.length() && (text.charAt(e) == ' ' || text.charAt(e) == '\t')) e++;
        return text.substring(s, e);
    }

    // ------------------------------------------------------------------ version catalog

    private record CatalogEntry(String alias, String coordinate, String version, int versionStart, int versionEnd, String ref) {}

    private static final class Catalog {
        final Source source;
        final String accessorRoot;                                     // "libs" for gradle/libs.versions.toml
        final Map<String, int[]> versions = new LinkedHashMap<>();     // key → value span
        final List<CatalogEntry> libraries = new ArrayList<>(), plugins = new ArrayList<>();
        Catalog(Source source) {
            this.source = source;
            this.accessorRoot = name(source.path).replace(".versions.toml", "");
            String section = "";
            int offset = 0;
            for (String line : source.text.split("\n", -1)) {
                int lineOffset = offset;
                offset += line.length() + 1;
                String trimmed = line.strip();
                if (trimmed.startsWith("#") || trimmed.isEmpty()) continue;
                Matcher header = Pattern.compile("^\\[([A-Za-z]+)]").matcher(trimmed);
                if (header.find()) { section = header.group(1); continue; }
                Matcher kv = Pattern.compile("^\\s*([A-Za-z0-9_.\\-]+)\\s*=\\s*(.*?)\\s*$").matcher(line.replace("\r", ""));
                if (!kv.find()) continue;
                String key = kv.group(1), value = kv.group(2);
                int valueStart = lineOffset + kv.start(2);
                if (section.equals("versions")) {
                    Matcher s = Pattern.compile("^\"([^\"]*)\"").matcher(value);
                    if (s.find()) versions.put(key, new int[] {valueStart + 1, valueStart + 1 + s.group(1).length()});
                } else if (section.equals("libraries") || section.equals("plugins")) {
                    CatalogEntry e = entry(key, value, valueStart, section.equals("plugins"));
                    if (e != null) (section.equals("plugins") ? plugins : libraries).add(e);
                }
            }
        }
        private static CatalogEntry entry(String alias, String value, int valueStart, boolean plugin) {
            Matcher simple = Pattern.compile("^\"([^\"]+)\"").matcher(value);
            if (simple.find() && !plugin) {
                String[] parts = simple.group(1).split(":");
                if (parts.length == 3) {
                    int vs = valueStart + 1 + parts[0].length() + parts[1].length() + 2;
                    return new CatalogEntry(alias, parts[0] + ":" + parts[1], parts[2], vs, vs + parts[2].length(), "");
                }
                return parts.length == 2 ? new CatalogEntry(alias, simple.group(1), "", -1, -1, "") : null;
            }
            if (simple.find(0) && plugin) {   // "id:version"
                String[] parts = simple.group(1).split(":");
                if (parts.length == 2) {
                    int vs = valueStart + 1 + parts[0].length() + 1;
                    return new CatalogEntry(alias, parts[0], parts[1], vs, vs + parts[1].length(), "");
                }
            }
            if (!value.startsWith("{")) return null;
            String coordinate = attr(value, "module");
            if (coordinate.isEmpty() && !attr(value, "group").isEmpty()) coordinate = attr(value, "group") + ":" + attr(value, "name");
            if (plugin) coordinate = attr(value, "id");
            String ref = attr(value, "version.ref");
            if (ref.isEmpty()) {
                Matcher r = Pattern.compile("version\\s*=\\s*\\{\\s*ref\\s*=\\s*\"([^\"]+)\"").matcher(value);
                if (r.find()) ref = r.group(1);
            }
            Matcher v = Pattern.compile("(?<![.\\w])version\\s*=\\s*\"([^\"]+)\"").matcher(value);
            if (v.find())
                return new CatalogEntry(alias, coordinate, v.group(1), valueStart + v.start(1), valueStart + v.end(1), ref);
            return new CatalogEntry(alias, coordinate, "", -1, -1, ref);
        }
        private static String attr(String table, String key) {
            Matcher m = Pattern.compile("(?<![.\\w])" + Pattern.quote(key) + "\\s*=\\s*\"([^\"]+)\"").matcher(table);
            return m.find() ? m.group(1) : "";
        }
        String accessor(CatalogEntry e, boolean plugin) {
            return accessorRoot + "." + (plugin ? "plugins." : "") + e.alias().replaceAll("[-_.]", ".");
        }
    }

    // ------------------------------------------------------------------ patching

    public static Map<String,Object> patch(List<PomFile> files, Scan scan, String mode) {
        var overrides = OverrideSnippets.forScan(scan);
        if (!Boolean.TRUE.equals(overrides.get("available"))) throw new IllegalArgumentException("Aucun correctif disponible pour cette analyse");
        boolean compatible = "compatible".equals(mode);
        var block = Json.objectOrEmpty(overrides.get(compatible ? "compatible" : "extended"));
        String bootParent = Json.string(overrides.get("springBootParent"));

        Map<String, Source> sources = new LinkedHashMap<>();
        for (PomFile f : files) {
            if (f.text() == null || f.text().length() > 2 * 1024 * 1024) throw new IllegalArgumentException(f.path() + " : fichier vide ou trop volumineux (2 Mo maximum)");
            if (f.text().contains("\u0000")) throw new IllegalArgumentException(f.path() + " : fichier binaire refusé");
            sources.put(f.path(), new Source(f.path(), f.text()));
        }
        List<Source> scripts = sources.values().stream().filter(s -> s.build() || SETTINGS.contains(name(s.path))).toList();
        for (Source s : scripts)
            if (!balanced(s.structure)) throw new IllegalArgumentException(s.path + " : accolades ou parenthèses non équilibrées, fichier non modifiable automatiquement");
        List<Catalog> catalogs = sources.values().stream().filter(s -> isCatalog(s.path)).map(Catalog::new).toList();
        Source root = sources.getOrDefault("build.gradle.kts", sources.get("build.gradle"));
        Source rootProperties = sources.get("gradle.properties");
        List<String> notes = new ArrayList<>();
        List<Map<String,Object>> changes = new ArrayList<>();
        Map<String,String> propertyValues = new LinkedHashMap<>();   // "file\0property" → new value (edits deduplicated)

        // Modules: build scripts outside buildSrc / build-logic (their dependencies are the build's own tooling).
        List<Source> modules = new ArrayList<>();
        for (Source s : sources.values()) {
            if (!s.build()) continue;
            if (s.path.startsWith("buildSrc/") || s.path.startsWith("build-logic/")) {
                notes.add(s.path + " : plugin de convention, ses versions ne sont pas modifiées ; vérifiez-le à la main si des versions y sont écrites.");
                continue;
            }
            modules.add(s);
        }
        if (modules.isEmpty()) throw new IllegalArgumentException("Aucun build.gradle ou build.gradle.kts dans les fichiers fournis");
        // Centralised configuration: a subprojects/allprojects block that applies plugins or declares dependencies.
        boolean centralised = false;
        if (root != null)
            for (String shared : List.of("subprojects", "allprojects")) {
                int[] b = block(root.structure, shared, 0, 0, root.structure.length());
                if (b != null && Pattern.compile("\\b(dependencies|dependencyManagement|apply|plugins)\\b").matcher(root.code.substring(b[0], b[1])).find())
                    centralised = true;
            }
        boolean depMgmtEverywhere = root != null && centralised && applies(root, DEP_MGMT_PLUGIN, catalogs);

        // 1. Spring Boot: plugin version, buildscript classpath, imported BOM.
        if (!bootParent.isEmpty() && SAFE.matcher(bootParent).matches()) {
            for (Source s : scripts) {
                Matcher m = PLUGIN_VERSION.matcher(s.code);
                while (m.find()) {
                    if (m.group(3) != null) {
                        setVersion(s, m.group(3), m.start(3), m.end(3), BOOT_PLUGIN, "", bootParent, "version du plugin Spring Boot",
                                "PARENT", sources, catalogs, root, changes, notes, propertyValues);
                    } else if (m.group(4) != null) {
                        setVersion(s, "$" + m.group(4), -1, -1, BOOT_PLUGIN, "", bootParent, "version du plugin Spring Boot",
                                "PARENT", sources, catalogs, root, changes, notes, propertyValues);
                    }
                }
                Matcher d = DEP_STRING.matcher(s.code);
                while (d.find())
                    if (BOOT_VERSIONED.contains(d.group(2) + ":" + d.group(3)))
                        setVersion(s, d.group(4), d.start(4), d.end(4), d.group(2) + ":" + d.group(3), "", bootParent,
                                "version de Spring Boot (" + d.group(3) + ")", "PARENT", sources, catalogs, root, changes, notes, propertyValues);
            }
            for (Catalog c : catalogs)
                for (CatalogEntry e : c.plugins)
                    if (BOOT_PLUGIN.equals(e.coordinate())) catalogVersion(c, e, BOOT_PLUGIN, "", bootParent, "plugin Spring Boot du catalogue", "PARENT", changes, notes, propertyValues);
        }

        // 1b. Spring Boot 2.7.8+ manages the MySQL driver as com.mysql:mysql-connector-j only. Only a dependency declaration
        // without version ("runtimeOnly 'mysql:mysql-connector-java'"), in a dependencies block of a script whose versions
        // come from the Spring Boot this patch upgrades, is relocated. Explicit versions, catalogs and any other mention
        // (assignment, map notation, script without that management) keep their text and are reported.
        List<String> relocated = new ArrayList<>(), explicitMysql = new ArrayList<>(), catalogMysql = new ArrayList<>(), reviewMysql = new ArrayList<>();
        String[] boot = ProjectPatcher.bootUpgrade(changes);
        if (Compatibility.crosses(boot[0], boot[1], Compatibility.MYSQL_RELOCATED_IN)) {
            boolean rootBoot = root != null && applies(root, BOOT_PLUGIN, catalogs);
            for (Source s : scripts) {
                if (!s.build()) continue;
                boolean managed = (applies(s, BOOT_PLUGIN, catalogs) || (centralised && rootBoot))
                        && (depMgmtEverywhere || applies(s, DEP_MGMT_PLUGIN, catalogs))
                        || s.code.contains("spring-boot-dependencies") || s.code.contains("SpringBootPlugin.BOM_COORDINATES");
                List<int[]> blocks = dependencyBlocks(s);
                Set<Integer> handled = new java.util.HashSet<>();
                Matcher d = MYSQL_DECLARATION.matcher(s.code);
                while (d.find()) {
                    int at = d.start(3);
                    if (blocks.stream().noneMatch(b -> at > b[0] && at < b[1]) || NOT_CONFIGURATIONS.contains(d.group(1))) continue;
                    handled.add(at);
                    String where = s.path + ":" + line(s.text, at);
                    if (d.group(5) != null) explicitMysql.add(where);
                    else if (!managed) reviewMysql.add(where);
                    else {
                        s.edits.add(new Edit(d.start(3) + 1, d.end(3) - 1, Compatibility.MYSQL_NEW));
                        relocated.add(s.path);
                    }
                }
                Matcher any = Pattern.compile("mysql-connector-java").matcher(s.code);
                while (any.find()) {
                    int at = any.start();
                    if (handled.stream().anyMatch(h -> at > h && at < h + 40)) continue;
                    reviewMysql.add(s.path + ":" + line(s.text, at));
                }
            }
            for (Catalog c : catalogs)
                if (c.source.text.contains("mysql-connector-java")) catalogMysql.add(c.source.path + ":" + line(c.source.text, c.source.text.indexOf("mysql-connector-java")));
        }

        // 2. Each block entry.
        boolean bootPresent = !bootParent.isEmpty() || scripts.stream().anyMatch(s -> applies(s, BOOT_PLUGIN, catalogs));
        for (Object raw : Json.arrayOrEmpty(block.get("entries"))) {
            var e = Json.objectOrEmpty(raw);
            String coordinate = Json.string(e.get("coordinate")), from = Json.string(e.get("from")), to = Json.string(e.get("to"));
            String property = Json.string(e.get("bootProperty"));
            if (!MavenCentralClient.valid(coordinate) || !SAFE.matcher(to).matches()) continue;
            String[] ga = coordinate.split(":");
            Set<String> declaredIn = new LinkedHashSet<>();
            for (Source s : scripts) {
                Matcher d = DEP_STRING.matcher(s.code);
                while (d.find())
                    if (coordinate.equals(d.group(2) + ":" + d.group(3))) {
                        declaredIn.add(s.path);
                        setVersion(s, d.group(4), d.start(4), d.end(4), coordinate, from, to, "version déclarée", "DECLARED_VERSION",
                                sources, catalogs, root, changes, notes, propertyValues);
                    }
                Matcher map = Pattern.compile("group\\s*[:=]\\s*([\"'])" + Pattern.quote(ga[0]) + "\\1\\s*,\\s*name\\s*[:=]\\s*([\"'])"
                        + Pattern.quote(ga[1]) + "\\2\\s*,\\s*version\\s*[:=]\\s*([\"'])([^\"'\\n]{1,160})\\3").matcher(s.code);
                while (map.find()) {
                    declaredIn.add(s.path);
                    setVersion(s, map.group(4), map.start(4), map.end(4), coordinate, from, to, "version déclarée", "DECLARED_VERSION",
                            sources, catalogs, root, changes, notes, propertyValues);
                }
            }
            Set<String> accessors = new LinkedHashSet<>();
            for (Catalog c : catalogs)
                for (CatalogEntry entry : c.libraries)
                    if (coordinate.equals(entry.coordinate())) {
                        accessors.add(c.accessor(entry, false));
                        catalogVersion(c, entry, coordinate, from, to, "bibliothèque « " + entry.alias() + " » du catalogue", "DECLARED_VERSION",
                                changes, notes, propertyValues);
                    }
            // Transitive use: every module with dependencies that does not declare the artifact itself.
            for (Source m : modules) {
                int[] deps = block(m.structure, "dependencies", 0, 0, m.structure.length());
                if (deps == null || !Pattern.compile("\\b(implementation|api|runtimeOnly|compileOnly)\\b").matcher(m.structure.substring(deps[0], deps[1])).find())
                    continue;
                boolean covered = declaredIn.contains(m.path) || accessors.stream().anyMatch(a -> m.code.contains(a + ")") || m.code.contains(a + "\n")
                        || m.code.contains(a + " ") || m.code.contains(a + "\r") || m.code.endsWith(a));
                if (covered) continue;
                boolean depMgmt = depMgmtEverywhere || applies(m, DEP_MGMT_PLUGIN, catalogs);
                String comment = "LegacyGuard : " + coordinate + " " + from + " → " + to;
                if (!property.isEmpty() && depMgmt && bootPresent) {
                    bootProperty(m, property, to, coordinate, from, sources, root, rootProperties, changes, propertyValues);
                } else if (depMgmt) {
                    m.managedAdds.merge(coordinate, new String[] {to, comment}, (a, b) -> MavenVersion.compare(b[0], a[0]) > 0 ? b : a);
                    changes.add(change(coordinate, from, to, "DEPENDENCY_MANAGEMENT_ADDED", "dependencyManagement (plugin io.spring.dependency-management)", m.path));
                } else {
                    m.constraintAdds.merge(coordinate, new String[] {to, comment}, (a, b) -> MavenVersion.compare(b[0], a[0]) > 0 ? b : a);
                    changes.add(change(coordinate, from, to, "CONSTRAINT_ADDED", "contrainte Gradle dans dependencies { constraints }", m.path));
                }
            }
        }

        // 3. Apply, file by file.
        List<Map<String,Object>> results = new ArrayList<>();
        StringBuilder patch = new StringBuilder();
        for (Source s : sources.values()) {
            String patched = apply(s);
            String diff = UnifiedDiff.of(s.path, s.text, patched);
            Map<String,Object> f = new LinkedHashMap<>();
            f.put("path", s.path);
            f.put("changed", !diff.isEmpty());
            if (!diff.isEmpty()) {
                f.put("patchedPom", patched);
                f.put("diff", diff);
                patch.append("diff --git a/").append(s.path).append(" b/").append(s.path).append('\n').append(diff);
            }
            results.add(f);
        }
        if (centralised)
            notes.add("Configuration centralisée (subprojects/allprojects) dans le build racine : vérifiez que les versions ajoutées dans les modules ne doublonnent pas une règle commune.");

        // Project identity: rootProject.name or an included module must match the analysed SBOM.
        Set<String> names = new LinkedHashSet<>();
        for (Source s : sources.values())
            if (SETTINGS.contains(name(s.path))) {
                Matcher n = Pattern.compile("rootProject\\.name\\s*=\\s*[\"']([^\"']+)[\"']").matcher(s.code);
                if (n.find()) names.add(n.group(1));
                Matcher inc = Pattern.compile("[\"']:?([A-Za-z0-9_.\\-]+)[\"']").matcher(s.code);
                while (inc.find()) names.add(inc.group(1));
            }
        for (Source m : modules) if (!m.path.contains("/")) continue; else names.add(dir(m.path).substring(dir(m.path).lastIndexOf('/') + 1));
        String analysed = scan.project() == null ? "" : scan.project().trim();
        Boolean projectMatch = analysed.isEmpty() || analysed.equals("Imported SBOM") || names.isEmpty() ? null : names.contains(analysed);
        if (Boolean.FALSE.equals(projectMatch))
            notes.add("Aucun projet Gradle fourni ne s'appelle « " + analysed + " » (nom du projet analysé) : vérifiez que ces fichiers correspondent bien à l'analyse.");

        String java = javaVersion(modules);
        if (!java.isBlank() && !bootParent.isEmpty() && Integer.parseInt(java) < 17)
            notes.add("Java " + java + " déclaré : le bloc reste sur Spring Boot " + MavenVersion.segment(bootParent, 0)
                    + ".x ; une migration vers Spring Boot 3+ demandera Java 17.");

        Map<String,Object> out = new LinkedHashMap<>();
        out.put("buildSystem", "gradle");
        out.put("mode", compatible ? "compatible" : "extended");
        out.put("files", results);
        out.put("patch", patch.toString());
        out.put("changes", dedupe(changes));
        out.put("notes", List.copyOf(new LinkedHashSet<>(notes)));
        out.put("mysqlRelocated", List.copyOf(new LinkedHashSet<>(relocated)));
        out.put("mysqlExplicit", List.copyOf(new LinkedHashSet<>(explicitMysql)));
        out.put("mysqlCatalog", List.copyOf(new LinkedHashSet<>(catalogMysql)));
        out.put("mysqlReview", List.copyOf(new LinkedHashSet<>(reviewMysql)));
        out.put("javaVersion", java);
        out.put("modules", modules.stream().map(m -> {
            Map<String,Object> d = new LinkedHashMap<>();
            d.put("path", m.path);
            d.put("coordinate", m.path.contains("/") ? ":" + dir(m.path).replace('/', ':') : "(racine)");
            d.put("parent", m.path.contains("/") && root != null ? root.path : "");
            d.put("localParent", m.path.contains("/") && root != null);
            d.put("modules", 0);
            d.put("springBoot", applies(m, BOOT_PLUGIN, catalogs));
            return d;
        }).toList());
        out.put("predictedAdvisoriesAfter", block.get("predictedAdvisoriesAfter"));
        out.put("distinctAdvisories", overrides.get("distinctAdvisories"));
        out.put("projectMatch", projectMatch);
        out.put("beyondThisBlock", block.get("beyondThisBlock"));
        for (String key : List.of("incoming", "shifted", "incomingChecked", "incomingComplete", "predictedAdvisoryIds"))
            if (block.containsKey(key)) out.put(key, block.get(key));
        return out;
    }

    /** Whether a script applies a plugin, by id or through a catalog alias of that id. */
    /**
     * A dependency declaration of the old MySQL driver: a configuration name, then the coordinates as the only argument,
     * with or without version, at the start of a statement: runtimeOnly 'mysql:mysql-connector-java',
     * runtimeOnly("mysql:mysql-connector-java:8.0.28"). Group 3: the literal with its quotes; group 4: ":version".
     */
    private static final Pattern MYSQL_DECLARATION = Pattern.compile(
            "(?m)(?:^|[{;])[ \\t]*([A-Za-z_][A-Za-z0-9_]*)[ \\t]*(\\(?)[ \\t]*(([\"'])mysql:mysql-connector-java(:[^\"'\\s]+)?\\4)[ \\t]*\\)?[ \\t]*(?=$|[;}{]|//)");
    /** Identifiers that open a statement but are no dependency configuration. */
    private static final Set<String> NOT_CONFIGURATIONS = Set.of("def", "val", "var", "final", "String", "classpath", "println",
            "print", "return", "ext", "extra", "assert", "throw");

    /** [open, close] of every dependencies { } block outside buildscript { } (the build's own classpath). */
    private static List<int[]> dependencyBlocks(Source s) {
        List<int[]> out = new ArrayList<>();
        int[] buildscript = block(s.structure, "buildscript", 0, 0, s.structure.length());
        Matcher m = Pattern.compile("(?<![A-Za-z0-9_.])dependencies\\s*\\{").matcher(s.structure);
        while (m.find()) {
            int open = m.end() - 1, level = 0;
            if (buildscript != null && open > buildscript[0] && open < buildscript[1]) continue;
            for (int i = open; i < s.structure.length(); i++) {
                char c = s.structure.charAt(i);
                if (c == '{') level++;
                else if (c == '}' && --level == 0) { out.add(new int[] {open, i}); break; }
            }
        }
        return out;
    }

    private static int line(String text, int offset) {
        int n = 1;
        for (int i = 0; i < offset && i < text.length(); i++) if (text.charAt(i) == '\n') n++;
        return n;
    }

    private static boolean applies(Source s, String pluginId, List<Catalog> catalogs) {
        if (s.code.contains("\"" + pluginId + "\"") || s.code.contains("'" + pluginId + "'")) return true;
        for (Catalog c : catalogs)
            for (CatalogEntry e : c.plugins)
                if (pluginId.equals(e.coordinate()) && s.code.contains(c.accessor(e, true))) return true;
        return false;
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

    // ------------------------------------------------------------------ versions and properties

    /** Name of the property a version text refers to ($x, ${x}, ${property("x")}, ${project.x}...), or null. */
    static String propertyName(String raw) {
        String v = raw.strip();
        Matcher m = Pattern.compile("^\\$\\{?\\s*(?:project\\.|rootProject\\.)?(?:ext\\.|extra\\.)?([A-Za-z_][A-Za-z0-9_.]*)\\s*\\}?$").matcher(v);
        if (m.find()) return m.group(1);
        m = Pattern.compile("^\\$\\{\\s*(?:project\\.|rootProject\\.)?(?:property|findProperty|extra\\.get)\\s*\\(\\s*[\"']([^\"']+)[\"']\\s*\\)\\s*(?:as\\s+String|!!)?\\s*\\}$").matcher(v);
        if (m.find()) return m.group(1);
        m = Pattern.compile("^\\$\\{\\s*(?:project\\.|rootProject\\.)?(?:ext|extra)\\s*\\[\\s*[\"']([^\"']+)[\"']\\s*\\]\\s*(?:as\\s+String)?\\s*\\}$").matcher(v);
        return m.find() ? m.group(1) : null;
    }

    /** Catalog version reference written in a script: ${libs.versions.x.get()} → "x" (accessor form). */
    private static String catalogVersionAccessor(String raw) {
        Matcher m = Pattern.compile("^\\$\\{\\s*([A-Za-z]+)\\.versions\\.([A-Za-z0-9_.]+?)(?:\\.get\\(\\))?\\s*\\}$").matcher(raw.strip());
        return m.find() ? m.group(1) + "\u0000" + m.group(2) : null;
    }

    private static void setVersion(Source s, String raw, int start, int end, String coordinate, String from, String to, String where,
                                   String how, Map<String, Source> sources, List<Catalog> catalogs, Source root,
                                   List<Map<String,Object>> changes, List<String> notes, Map<String,String> propertyValues) {
        if (SAFE.matcher(raw).matches()) {
            if (MavenVersion.compare(to, raw) <= 0) return;   // already at or above: never downgrade
            s.edits.add(new Edit(start, end, to));
            changes.add(change(coordinate, raw, to, how, where, s.path));
            return;
        }
        String catalogRef = catalogVersionAccessor(raw);
        if (catalogRef != null) {
            String[] parts = catalogRef.split("\u0000");
            for (Catalog c : catalogs)
                if (c.accessorRoot.equals(parts[0]))
                    for (String key : c.versions.keySet())
                        if (key.replaceAll("[-_.]", ".").equals(parts[1])) {
                            catalogKey(c, key, coordinate, from, to, where, how, changes, propertyValues);
                            return;
                        }
        }
        String property = propertyName(raw);
        if (property == null) {
            notes.add(s.path + " : " + coordinate + " utilise la version « " + raw + " », non modifiable automatiquement : à passer en " + to + ".");
            return;
        }
        if (!definedProperty(s, property, coordinate, from, to, where, how, sources, root, changes, propertyValues))
            notes.add(s.path + " : propriété « " + property + " » de " + coordinate + " introuvable dans les fichiers fournis : à passer en " + to + ".");
    }

    /** Patterns defining a property in a build script (ext/extra/val/def/set) or in gradle.properties. */
    private static List<Pattern> definitions(String property, boolean properties) {
        String p = Pattern.quote(property);
        if (properties) return List.of(Pattern.compile("(?m)^[ \\t]*" + p + "[ \\t]*[=:][ \\t]*([^\\r\\n]*?)[ \\t]*\\r?$"));
        return List.of(
                Pattern.compile("\\bext\\s*\\.\\s*" + p + "\\s*=\\s*([\"'])([^\"'\\n]+)\\1"),
                Pattern.compile("\\b(?:ext|extra)\\s*\\[\\s*([\"'])" + p + "\\1\\s*\\]\\s*=\\s*([\"'])([^\"'\\n]+)\\2"),
                Pattern.compile("\\b(?:ext|extra)\\s*\\.\\s*set\\s*\\(\\s*([\"'])" + p + "\\1\\s*,\\s*([\"'])([^\"'\\n]+)\\2\\s*\\)"),
                Pattern.compile("(?<![\\w.])set\\s*\\(\\s*([\"'])" + p + "\\1\\s*,\\s*([\"'])([^\"'\\n]+)\\2\\s*\\)"),
                Pattern.compile("\\bval\\s+" + p + "\\s+by\\s+extra\\s*\\(\\s*([\"'])([^\"'\\n]+)\\1\\s*\\)"),
                Pattern.compile("\\b(?:val|var|def)\\s+" + p + "\\s*(?::\\s*String)?\\s*=\\s*([\"'])([^\"'\\n]+)\\1"),
                Pattern.compile("(?<![\\w.$])" + p + "\\s*=\\s*([\"'])([^\"'\\n]+)\\1"));
    }

    /** [start, end] of the value of a definition of {@code property} in a file, or null. */
    private static int[] definitionSpan(Source s, String property) {
        boolean properties = name(s.path).equals("gradle.properties");
        for (Pattern pattern : definitions(property, properties)) {
            Matcher m = pattern.matcher(s.code);
            if (m.find()) {
                int group = m.groupCount();
                return new int[] {m.start(group), m.end(group)};
            }
        }
        return null;
    }

    /** Looks for the definition visible from {@code s}: itself, its parent folders' scripts, then gradle.properties. */
    private static boolean definedProperty(Source s, String property, String coordinate, String from, String to, String where, String how,
                                           Map<String, Source> sources, Source root, List<Map<String,Object>> changes, Map<String,String> propertyValues) {
        List<Source> candidates = new ArrayList<>();
        candidates.add(s);
        for (String d = dir(s.path); ; d = dir(d)) {
            for (String n : List.of("build.gradle.kts", "build.gradle", "gradle.properties")) {
                Source c = sources.get(d.isEmpty() ? n : d + "/" + n);
                if (c != null && !candidates.contains(c)) candidates.add(c);
            }
            if (d.isEmpty()) break;
        }
        for (Source c : candidates) {
            int[] span = definitionSpan(c, property);
            if (span == null) continue;
            String current = c.text.substring(span[0], span[1]).strip();
            if (!SAFE.matcher(current).matches()) return false;
            String key = c.path + "\u0000" + property;
            String previous = propertyValues.get(key);
            if (MavenVersion.compare(to, current) <= 0 || (previous != null && MavenVersion.compare(to, previous) <= 0)) return true;
            if (previous != null) c.edits.removeIf(e -> e.start() == span[0]);
            c.edits.add(new Edit(span[0], span[1], to));
            propertyValues.put(key, to);
            changes.add(change(coordinate, current, to, "PROJECT_PROPERTY".equals(how) ? how : how.equals("PARENT") ? "PARENT" : "PROJECT_PROPERTY",
                    "propriété « " + property + " » (" + where + ")", c.path));
            return true;
        }
        return false;
    }

    /** Spring Boot property for a module: its own override first, then gradle.properties, then the root script. */
    private static void bootProperty(Source m, String property, String to, String coordinate, String from, Map<String, Source> sources,
                                     Source root, Source rootProperties, List<Map<String,Object>> changes, Map<String,String> propertyValues) {
        String where = "propriété Spring Boot « " + property + " »";
        boolean inModule = false;
        for (Source c : new Source[] {m, rootProperties, root}) {
            if (c == null || (c == root && c == m && inModule)) continue;
            int[] span = definitionSpan(c, property);
            if (span == null) continue;
            String current = c.text.substring(span[0], span[1]).strip();
            String key = c.path + "\u0000" + property;
            if (SAFE.matcher(current).matches() && MavenVersion.compare(to, current) > 0
                    && (propertyValues.get(key) == null || MavenVersion.compare(to, propertyValues.get(key)) > 0)) {
                c.edits.removeIf(e -> e.start() == span[0]);
                c.edits.add(new Edit(span[0], span[1], to));
                propertyValues.put(key, to);
                changes.add(change(coordinate, current, to, "BOOT_PROPERTY", where + (c == m ? " redéfinie dans ce module" : ""), c.path));
            }
            if (c == m) { inModule = true; continue; }   // the module's own override wins for it; shared values are checked too
            return;
        }
        if (inModule) return;
        Source target = rootProperties != null ? rootProperties : m;
        String previous = target.addedProperties.get(property);
        if (previous == null || MavenVersion.compare(to, previous) > 0) target.addedProperties.put(property, to);
        changes.add(change(coordinate, from, to, "BOOT_PROPERTY", where, target.path));
    }

    private static void catalogVersion(Catalog c, CatalogEntry e, String coordinate, String from, String to, String where, String how,
                                       List<Map<String,Object>> changes, List<String> notes, Map<String,String> propertyValues) {
        if (!e.ref().isEmpty()) { catalogKey(c, e.ref(), coordinate, from, to, where, how, changes, propertyValues); return; }
        if (e.versionStart() < 0) return;   // no version in the catalog: managed elsewhere (BOM, constraint)
        if (!SAFE.matcher(e.version()).matches()) { notes.add(c.source.path + " : version « " + e.version() + " » de " + e.alias() + " à passer en " + to + "."); return; }
        if (MavenVersion.compare(to, e.version()) <= 0) return;
        c.source.edits.add(new Edit(e.versionStart(), e.versionEnd(), to));
        changes.add(change(coordinate, e.version(), to, how, where, c.source.path));
    }

    private static void catalogKey(Catalog c, String key, String coordinate, String from, String to, String where, String how,
                                   List<Map<String,Object>> changes, Map<String,String> propertyValues) {
        int[] span = c.versions.get(key);
        if (span == null) return;
        String current = c.source.text.substring(span[0], span[1]);
        String id = c.source.path + "\u0000" + key;
        if (!SAFE.matcher(current).matches() || MavenVersion.compare(to, current) <= 0
                || (propertyValues.get(id) != null && MavenVersion.compare(to, propertyValues.get(id)) <= 0)) return;
        c.source.edits.removeIf(e -> e.start() == span[0]);
        c.source.edits.add(new Edit(span[0], span[1], to));
        propertyValues.put(id, to);
        changes.add(change(coordinate, current, to, how.equals("PARENT") ? "PARENT" : "CATALOG_VERSION", "[versions] « " + key + " » (" + where + ")", c.source.path));
    }

    // ------------------------------------------------------------------ writing

    private static String apply(Source s) {
        List<Edit> edits = new ArrayList<>(s.edits);
        String nl = s.newline, in = s.indent;
        if (name(s.path).equals("gradle.properties") && !s.addedProperties.isEmpty()) {
            StringBuilder b = new StringBuilder(s.text.isEmpty() || s.text.endsWith("\n") ? "" : nl).append("# LegacyGuard : surcharges des versions gérées par Spring Boot").append(nl);
            s.addedProperties.forEach((k, v) -> b.append(k).append('=').append(v).append(nl));
            edits.add(new Edit(s.text.length(), s.text.length(), b.toString()));
        } else if (!s.addedProperties.isEmpty()) {
            StringBuilder b = new StringBuilder(nl).append("// LegacyGuard : surcharges des versions gérées par Spring Boot").append(nl);
            s.addedProperties.forEach((k, v) -> b.append(s.kotlin ? "extra[\"" + k + "\"] = \"" + v + "\"" : "ext['" + k + "'] = '" + v + "'").append(nl));
            int[] plugins = block(s.structure, "plugins", 0, 0, s.structure.length());
            int at = plugins == null ? 0 : lineEnd(s.text, plugins[1]);
            edits.add(new Edit(at, at, plugins == null ? b.substring(nl.length()) + nl : b.toString()));
        }
        int[] deps = s.build() ? block(s.structure, "dependencies", 0, 0, s.structure.length()) : null;
        if (!s.managedAdds.isEmpty() && deps != null) {
            StringBuilder lines = new StringBuilder();
            s.managedAdds.forEach((coordinate, v) -> lines.append(in).append(in).append(s.kotlin ? "dependency(\"" : "dependency '").append(coordinate)
                    .append(':').append(v[0]).append(s.kotlin ? "\")" : "'").append(" // ").append(v[1]).append(nl));
            int[] management = block(s.structure, "dependencyManagement", 0, 0, s.structure.length());
            int[] inner = management == null ? null : block(s.structure, "dependencies", 1, management[0], management[1]);
            if (inner != null) {
                edits.add(appendInBlock(s.text, inner, lines.toString(), nl));
            } else if (management != null) {
                edits.add(appendInBlock(s.text, management, in + "dependencies {" + nl + lines + in + "}" + nl, nl));
            } else {
                int at = lineStart(s.text, deps[0]);
                edits.add(new Edit(at, at, "dependencyManagement {" + nl + in + "dependencies {" + nl + lines + in + "}" + nl + "}" + nl + nl));
            }
        }
        if (!s.constraintAdds.isEmpty() && deps != null) {
            StringBuilder lines = new StringBuilder();
            s.constraintAdds.forEach((coordinate, v) -> lines.append(in).append(in)
                    .append("implementation(").append(s.q(coordinate + ":" + v[0])).append(") { because")
                    .append(s.kotlin ? "(\"" + v[1] + "\")" : " '" + v[1].replace("'", "’") + "'").append(" }").append(nl));
            int[] constraints = block(s.structure, "constraints", 1, deps[0], deps[1]);
            if (constraints != null) {
                edits.add(appendInBlock(s.text, constraints, lines.toString(), nl));
            } else {
                int at = lineEnd(s.text, deps[0]);
                String block = in + "constraints {" + nl + lines + in + "}" + nl;
                edits.add(at <= deps[1] ? new Edit(at, at, block) : appendInBlock(s.text, deps, block, nl));
            }
        }
        edits.sort(Comparator.comparingInt(Edit::start).thenComparingInt(Edit::end));
        for (int i = 1; i < edits.size(); i++)
            if (edits.get(i).start() < edits.get(i - 1).end()) throw new IllegalStateException("Modifications en conflit dans " + s.path);
        StringBuilder result = new StringBuilder(s.text);
        for (int i = edits.size() - 1; i >= 0; i--) result.replace(edits.get(i).start(), edits.get(i).end(), edits.get(i).text());
        String patched = result.toString();
        if ((s.build() || SETTINGS.contains(name(s.path))) && !balanced(mask(patched)[1]))
            throw new IllegalStateException(s.path + " : la modification déséquilibrerait le script, rien n'est écrit");
        return patched;
    }

    /** Lowest Java release declared by a module (sourceCompatibility, JavaVersion, toolchain), "" when none. */
    static String javaVersion(List<Source> modules) {
        String lowest = "";
        Pattern p = Pattern.compile("(?:sourceCompatibility\\s*=\\s*[\"']?(?:1\\.)?|JavaVersion\\.VERSION_(?:1_)?|JavaLanguageVersion\\.of\\(\\s*)(\\d{1,2})");
        for (Source m : modules) {
            Matcher matcher = p.matcher(m.code);
            while (matcher.find()) if (lowest.isEmpty() || Integer.parseInt(matcher.group(1)) < Integer.parseInt(lowest)) lowest = matcher.group(1);
        }
        return lowest;
    }
}
