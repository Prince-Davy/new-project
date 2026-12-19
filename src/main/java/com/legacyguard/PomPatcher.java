package com.legacyguard;

import com.legacyguard.PomModel.Dependency;
import com.legacyguard.PomModel.Element;
import com.legacyguard.ScanModel.Scan;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Applies a copy-ready block to the client's own pom.xml, changing each version where it is actually written:
 * Spring Boot parent (or imported spring-boot-dependencies), the property a version refers to, the version of a
 * dependency declared in &lt;dependencies&gt; or &lt;dependencyManagement&gt;, a Spring Boot property when the
 * project inherits spring-boot-starter-parent, else a new &lt;dependencyManagement&gt; entry.
 * Everything else in the file (formatting, comments, order) is left untouched; a unified diff is returned.
 */
public final class PomPatcher {
    private PomPatcher() {}

    private static final String BOOT_PARENT = "org.springframework.boot:spring-boot-starter-parent";
    private static final String BOOT_BOM = "org.springframework.boot:spring-boot-dependencies";
    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_.\\-]{1,120}");

    private record Edit(int start, int end, String text) {}

    /** Mode "compatible" or "extended" (see {@link OverrideSnippets}). */
    @SuppressWarnings("unchecked")
    public static Map<String,Object> patch(String pomText, Scan scan, String mode) {
        PomModel pom = PomModel.parse(pomText);
        var overrides = OverrideSnippets.forScan(scan);
        if (!Boolean.TRUE.equals(overrides.get("available"))) throw new IllegalArgumentException("Aucun correctif disponible pour cette analyse");
        var block = Json.objectOrEmpty(overrides.get("compatible".equals(mode) ? "compatible" : "extended"));
        String bootParent = Json.string(overrides.get("springBootParent"));

        List<Edit> edits = new ArrayList<>();
        List<Map<String,Object>> changes = new ArrayList<>();
        List<String> notes = new ArrayList<>();
        Map<String,String> propertyValues = new LinkedHashMap<>();   // property -> new value
        Map<String,String> propertyReasons = new LinkedHashMap<>();
        List<String[]> additions = new ArrayList<>();               // {groupId, artifactId, version, comment}

        // 1. Spring Boot parent or imported spring-boot-dependencies BOM.
        boolean inheritsBoot = BOOT_PARENT.equals(pom.parentCoordinate());
        if (!bootParent.isEmpty()) {
            if (inheritsBoot) {
                var version = pom.parentVersion().orElse(null);
                String current = pom.content(version);
                if (version != null && SAFE.matcher(current).matches() && MavenVersion.compare(bootParent, current) > 0) {
                    edits.add(new Edit(version.contentStart(), version.contentEnd(), bootParent));
                    changes.add(change(BOOT_PARENT, current, bootParent, "PARENT", "version du parent Spring Boot"));
                }
            } else {
                for (Dependency d : pom.managed())
                    if (BOOT_BOM.equals(d.coordinate()) && "import".equals(d.scope()))
                        setVersion(pom, d, bootParent, edits, changes, propertyValues, propertyReasons, notes, "BOM Spring Boot importé");
            }
        }

        // 2. Each block entry, where its version is written.
        for (Object raw : Json.arrayOrEmpty(block.get("entries"))) {
            var e = Json.objectOrEmpty(raw);
            String coordinate = Json.string(e.get("coordinate")), from = Json.string(e.get("from")), to = Json.string(e.get("to"));
            if (!MavenCentralClient.valid(coordinate) || !SAFE.matcher(to).matches()) continue;
            boolean handled = false;
            for (Dependency d : pom.dependencies())
                if (coordinate.equals(d.coordinate()) && d.version() != null) {
                    setVersion(pom, d, to, edits, changes, propertyValues, propertyReasons, notes, "version déclarée dans <dependencies>");
                    handled = true;
                }
            if (!handled)
                for (Dependency d : pom.managed())
                    if (coordinate.equals(d.coordinate()) && !"import".equals(d.scope()) && d.version() != null) {
                        setVersion(pom, d, to, edits, changes, propertyValues, propertyReasons, notes, "entrée existante de <dependencyManagement>");
                        handled = true;
                    }
            if (handled) continue;
            String property = Json.string(e.get("bootProperty"));
            if (!property.isEmpty() && inheritsBoot) {
                String previous = propertyValues.get(property);
                if (previous == null || MavenVersion.compare(to, previous) > 0) propertyValues.put(property, to);
                propertyReasons.merge(property, coordinate, (a, b) -> a + ", " + b);
                changes.add(change(coordinate, from, to, "BOOT_PROPERTY", "propriété Spring Boot <" + property + ">"));
                continue;
            }
            String[] c = coordinate.split(":");
            additions.add(new String[] {c[0], c[1], to, coordinate + " " + from + " → " + to});
            changes.add(change(coordinate, from, to, "DEPENDENCY_MANAGEMENT_ADDED", "nouvelle entrée de <dependencyManagement>"));
        }

        // 3. Properties: change in place, or add them to <properties>.
        String indent = indentUnit(pom);
        StringBuilder newProperties = new StringBuilder();
        for (var p : propertyValues.entrySet()) {
            var existing = pom.property(p.getKey());
            if (existing.isPresent()) edits.add(new Edit(existing.get().contentStart(), existing.get().contentEnd(), p.getValue()));
            else newProperties.append(indent).append(indent).append('<').append(p.getKey()).append('>').append(p.getValue())
                    .append("</").append(p.getKey()).append(">\n");
        }
        if (newProperties.length() > 0) {
            var props = pom.first("project/properties");
            if (props.isPresent()) edits.add(new Edit(lineStart(pom.text, props.get().contentEnd()), lineStart(pom.text, props.get().contentEnd()),
                    newProperties.toString()));
            else {
                int at = insertionPoint(pom);
                edits.add(new Edit(at, at, indent + "<properties>\n" + newProperties + indent + "</properties>\n"));
            }
        }

        // 4. New <dependencyManagement> entries.
        if (!additions.isEmpty()) {
            String entryIndent = indent + indent + indent;
            StringBuilder b = new StringBuilder();
            for (String[] a : additions)
                b.append(entryIndent).append("<!-- LegacyGuard : ").append(a[3].replace("--", "-")).append(" -->\n")
                 .append(entryIndent).append("<dependency>\n")
                 .append(entryIndent).append(indent).append("<groupId>").append(a[0]).append("</groupId>\n")
                 .append(entryIndent).append(indent).append("<artifactId>").append(a[1]).append("</artifactId>\n")
                 .append(entryIndent).append(indent).append("<version>").append(a[2]).append("</version>\n")
                 .append(entryIndent).append("</dependency>\n");
            var managedDeps = pom.first("project/dependencyManagement/dependencies");
            var management = pom.first("project/dependencyManagement");
            if (managedDeps.isPresent()) {
                int at = lineStart(pom.text, managedDeps.get().contentEnd());
                edits.add(new Edit(at, at, b.toString()));
            } else if (management.isPresent()) {
                int at = lineStart(pom.text, management.get().contentEnd());
                edits.add(new Edit(at, at, indent + indent + "<dependencies>\n" + b + indent + indent + "</dependencies>\n"));
            } else {
                int at = pom.first("project/dependencies").map(d -> lineStart(pom.text, d.start())).orElse(insertionPoint(pom));
                edits.add(new Edit(at, at, indent + "<dependencyManagement>\n" + indent + indent + "<dependencies>\n" + b
                        + indent + indent + "</dependencies>\n" + indent + "</dependencyManagement>\n"));
            }
        }

        // 5. Apply from the end so offsets stay valid; overlapping edits are a bug, never silently merged.
        edits.sort(Comparator.comparingInt(Edit::start).thenComparingInt(Edit::end));
        for (int i = 1; i < edits.size(); i++)
            if (edits.get(i).start() < edits.get(i - 1).end()) throw new IllegalStateException("Modifications du pom.xml en conflit");
        StringBuilder result = new StringBuilder(pom.text);
        for (int i = edits.size() - 1; i >= 0; i--) result.replace(edits.get(i).start(), edits.get(i).end(), edits.get(i).text());
        String patched = result.toString();
        PomModel.parse(patched); // the output must still be a well-formed pom

        for (var p : propertyReasons.entrySet())
            if (pom.property(p.getKey()).isPresent())
                notes.add("Propriété <" + p.getKey() + "> modifiée : elle s'applique à toutes les dépendances qui l'utilisent.");
        if (pom.multiModule())
            notes.add("Projet multi-module : ce pom est le parent ; les versions écrites dans les modules ne sont pas modifiées ici.");
        String java = pom.javaVersion();
        if (!java.isBlank() && !bootParent.isEmpty() && Integer.parseInt(java.split("\\.")[0]) < 17)
            notes.add("Java " + java + " déclaré : le bloc reste sur Spring Boot " + MavenVersion.segment(bootParent, 0)
                    + ".x ; une migration vers Spring Boot 3+ demandera Java 17.");

        Map<String,Object> out = new LinkedHashMap<>();
        out.put("mode", "compatible".equals(mode) ? "compatible" : "extended");
        out.put("patchedPom", patched);
        out.put("diff", UnifiedDiff.of("pom.xml", pom.text, patched));
        out.put("changes", changes);
        out.put("notes", notes);
        out.put("javaVersion", java);
        out.put("predictedAdvisoriesAfter", block.get("predictedAdvisoriesAfter"));
        out.put("beyondThisBlock", block.get("beyondThisBlock"));
        return out;
    }

    private static Map<String,Object> change(String coordinate, String from, String to, String how, String where) {
        Map<String,Object> m = new LinkedHashMap<>();
        m.put("coordinate", coordinate); m.put("from", from); m.put("to", to); m.put("how", how); m.put("where", where);
        return m;
    }

    /** Literal version: replaced. ${property} defined in this pom: the property is changed instead. */
    private static void setVersion(PomModel pom, Dependency d, String to, List<Edit> edits, List<Map<String,Object>> changes,
                                   Map<String,String> propertyValues, Map<String,String> propertyReasons, List<String> notes, String where) {
        String raw = d.rawVersion();
        String property = pom.propertyName(raw);
        if (property != null && pom.property(property).isPresent()) {
            String previous = propertyValues.get(property);
            if (previous == null || MavenVersion.compare(to, previous) > 0) propertyValues.put(property, to);
            propertyReasons.merge(property, d.coordinate(), (a, b) -> a + ", " + b);
            changes.add(change(d.coordinate(), pom.properties().get(property), to, "PROJECT_PROPERTY",
                    "propriété <" + property + "> du projet (" + where + ")"));
        } else if (property == null && SAFE.matcher(raw).matches()) {
            if (MavenVersion.compare(to, raw) <= 0) return; // already at or above: never downgrade
            edits.add(new Edit(d.version().contentStart(), d.version().contentEnd(), to));
            changes.add(change(d.coordinate(), raw, to, "DECLARED_VERSION", where));
        } else {
            notes.add(d.coordinate() + " : version « " + raw + " » définie hors de ce pom.xml (parent ou propriété héritée) : à modifier à sa source.");
        }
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
        // Only move to the line start when the line holds nothing but indentation before the offset.
        return text.substring(start, offset).isBlank() ? start : offset;
    }

    /** Where a new top-level section goes: before <dependencyManagement>, <dependencies> or </project>. */
    private static int insertionPoint(PomModel pom) {
        var target = pom.first("project/dependencyManagement").or(() -> pom.first("project/dependencies"))
                .or(() -> pom.first("project/build"));
        if (target.isPresent()) return lineStart(pom.text, target.get().start());
        Element project = pom.first("project").orElseThrow();
        return lineStart(pom.text, project.contentEnd());
    }
}
