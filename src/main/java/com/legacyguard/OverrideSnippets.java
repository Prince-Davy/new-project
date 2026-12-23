package com.legacyguard;

import static com.legacyguard.ReportText.t;

import com.legacyguard.ScanModel.BootOption;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Copy-ready overrides meant to compile on the application's current stack (the safe set to apply first).
 *
 * Rules, per family (same groupId and installed version) or single artifact:
 * - never a major upgrade;
 * - an artifact managed by the best Spring Boot line of the installed major (e.g. 2.7.18) stays on the
 *   minor line that Spring Boot line manages (micrometer 1.9.x, logback 1.2.x...), latest patch first;
 * - known breaking lines are not crossed (logback 1.3+ and SLF4J 2 need a newer stack);
 * - Spring Boot's own modules are never overridden: the parent/plugin version is raised instead;
 * - among allowed published versions, the one leaving the fewest known advisories, latest on a tie.
 * Everything beyond is listed with the full target, never written into the block.
 */
public final class OverrideSnippets {
    private OverrideSnippets() {}

    private static final Pattern SAFE = Pattern.compile("[A-Za-z0-9_.\\-]{1,120}");
    private static final String BOOT_GROUP = "org.springframework.boot";

    /** Version lines known to break older stacks although their major number does not change. */
    private static final Map<String, String[]> BREAKING_LINES = Map.of(
            "ch.qos.logback", new String[] {"1.3", "logback 1.3+ exige SLF4J 2 et Java 11 (incompatible avec Spring Boot 2.x)"},
            "org.slf4j", new String[] {"2.0", "SLF4J 2 change le mécanisme de liaison (incompatible avec Spring Boot 2.x)"});

    /** {@code explicitVersion}: direct dependency not managed by Spring Boot, so its version is most likely written in
     * &lt;dependencies&gt;, where it wins over &lt;dependencyManagement&gt;: the block then says to change it there. */
    record Entry(String coordinate, String from, String to, String change, List<String> remaining,
                 boolean published, boolean sibling, boolean explicitVersion, boolean checkedOnOsv) {}

    private record Unit(String group, String current, List<Map<String,Object>> plans, List<String> siblings) {}

    private static String nextMinor(String version) {
        return MavenVersion.segment(version, 0) + "." + (Long.parseLong(MavenVersion.segment(version, 1)) + 1);
    }

    private static String nextMajor(String version) {
        return (Long.parseLong(MavenVersion.segment(version, 0)) + 1) + ".0";
    }

    @SuppressWarnings("unchecked")
    public static Map<String,Object> forScan(Scan scan) {
        if (!"CHECKED".equals(scan.status()) && !"PARTIAL".equals(scan.status())) return Map.of("available", false);
        List<Map<String,Object>> plans = (List<Map<String,Object>>) RemediationPlanner.baseForScan(scan).get("plans");
        Map<String, List<Vulnerability>> active = new LinkedHashMap<>();
        for (Vulnerability v : scan.vulnerabilities())
            if (!v.withdrawn()) active.computeIfAbsent(v.component() + "@" + v.version(), k -> new ArrayList<>()).add(v);
        active.replaceAll((key, list) -> RemediationPlanner.known(scan, list.get(0).component(), list));

        var boot = SpringBootPlan.forScan(scan);
        String bootStay = Boolean.TRUE.equals(boot.get("available")) ? Json.string(boot.get("bestSameMajor")) : "";
        BootOption reference = bootStay.isEmpty() ? null
                : scan.bootEvidence().options().stream().filter(o -> o.version().equals(bootStay)).findFirst().orElse(null);

        // Group plans by family (groupId + installed version); single artifacts are families of one.
        Map<String, Unit> units = new LinkedHashMap<>();
        for (var p : plans) {
            if (!"RANGES_CLEAR_FOR_KNOWN_ADVISORIES".equals(p.get("minimumCommonCandidateStatus"))
                    && !"NO_FIX_DOCUMENTED".equals(p.get("minimumCommonCandidateStatus"))) continue; // no range data
            String component = Json.string(p.get("component")), current = Json.string(p.get("currentVersion"));
            int colon = component.indexOf(':');
            String group = colon > 0 ? component.substring(0, colon) : component;
            // Siblings: every SBOM module of the same groupId and installed version (released together).
            units.computeIfAbsent(group + "\u0000" + current, k -> new Unit(group, current, new ArrayList<>(),
                    scan.components().stream().filter(c -> group.equals(c.group()) && current.equals(c.version()))
                            .map(c -> c.group() + ":" + c.name()).distinct().sorted().toList())).plans().add(p);
        }

        var compatible = block(scan, units, active, reference, bootStay, false);
        var extended = block(scan, units, active, reference, bootStay, true);
        if (!Boolean.TRUE.equals(compatible.get("hasContent")) && bootStay.isEmpty()) return Map.of("available", false);
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("available", true);
        out.put("springBootParent", bootStay);
        out.put("compatible", compatible);
        out.put("extended", extended);
        out.put("distinctAdvisories", scan.vulnerabilities().stream().filter(v -> !v.withdrawn()).map(Vulnerability::id).distinct().count());
        return out;
    }

    /** One block: compatible (Spring Boot-managed lines kept) or extended (any non-major, non-breaking version). */
    private static Map<String,Object> block(Scan scan, Map<String, Unit> units, Map<String, List<Vulnerability>> active,
                                            BootOption reference, String bootStay, boolean extended) {
        Map<String, Entry> entries = new TreeMap<>();
        List<Map<String,Object>> beyond = new ArrayList<>();
        for (Unit unit : units.values()) {
            List<String> members = unit.plans().stream().map(p -> Json.string(p.get("component"))).toList();
            String fullTarget = unit.plans().stream().map(p -> {
                String f = Json.string(Json.objectOrEmpty(p.get("family")).get("familyTarget"));
                return f.isEmpty() ? Json.string(p.get("minimumCommonCandidate")) : f;
            }).filter(v -> !v.isEmpty()).max(MavenVersion::compare).orElse("");

            if (BOOT_GROUP.equals(unit.group())) {
                beyond.add(beyond(unit, members, fullTarget, bootStay.isEmpty()
                        ? t("snippets.boot.parent", "Modules Spring Boot : monter la version du parent (voir le plan Spring Boot), pas chaque module.")
                        : t("snippets.boot.covered", "Modules Spring Boot : couverts par la montée du parent vers {0}.", bootStay)));
                continue;
            }

            // Ceiling: Spring Boot-managed line, known breaking line, else next major.
            String ceiling = nextMajor(unit.current()), reason = t("snippets.reason.major", "montée de version majeure nécessaire");
            if (reference != null && !extended) {
                String managed = members.stream().map(c -> reference.managed().get(c)).filter(v -> v != null).findFirst().orElse(null);
                if (managed != null && MavenVersion.compare(nextMinor(managed), unit.current()) > 0
                        && MavenVersion.compare(nextMinor(managed), ceiling) < 0) {
                    ceiling = nextMinor(managed);
                    reason = t("snippets.reason.bootLine", "au-delà de la ligne {0}.x gérée par Spring Boot {1}", MavenVersion.branch(managed), bootStay);
                }
            }
            String[] breaking = BREAKING_LINES.get(unit.group());
            if (breaking != null && MavenVersion.compare(unit.current(), breaking[0]) < 0
                    && MavenVersion.compare(breaking[0], ceiling) <= 0) { // same limit: the breaking reason is more precise
                ceiling = breaking[0];
                reason = t("snippets.breaking." + unit.group(), breaking[1]);
            }

            // Allowed candidates: published for every member that has a known list.
            Set<String> candidates = null;
            for (var p : unit.plans()) {
                String component = Json.string(p.get("component"));
                List<String> options = RemediationPlanner.rangeCandidates(unit.current(),
                        active.getOrDefault(component + "@" + unit.current(), List.of()),
                        scan.releaseEvidence().versions().get(component));
                if (scan.releaseEvidence().versions().get(component) == null && candidates != null) continue;
                if (candidates == null) candidates = new LinkedHashSet<>(options);
                else candidates.retainAll(options);
            }
            if (candidates == null) candidates = Set.of();
            int currentScore = score(unit, unit.current(), active);
            String best = "";
            int bestScore = currentScore;
            for (String c : candidates) {
                if (MavenVersion.compare(c, ceiling) >= 0) continue;
                int s = score(unit, c, active);
                // Fewest advisories; on a tie the closest release line (smallest change), then its latest patch.
                boolean tieBetter = s == bestScore && !best.isEmpty()
                        && (MavenVersion.compare(MavenVersion.branch(c), MavenVersion.branch(best)) < 0
                            || (MavenVersion.branch(c).equals(MavenVersion.branch(best)) && MavenVersion.compare(c, best) > 0));
                if (s < bestScore || tieBetter) {
                    best = c; bestScore = s;
                }
            }
            if (!best.isEmpty() && SAFE.matcher(best).matches()) {
                for (var p : unit.plans()) {
                    String component = Json.string(p.get("component"));
                    List<String> left = RemediationPlanner.stillAffecting(best, active.getOrDefault(component + "@" + unit.current(), List.of()));
                    boolean direct = Json.arrayOrEmpty(Json.objectOrEmpty(p.get("dependencyImpact")).get("classifications"))
                            .contains("DIRECT_DECLARED");
                    boolean bootManaged = reference != null && reference.managed().containsKey(component);
                    entries.put(component, new Entry(component, unit.current(), best, MavenVersion.changeKind(unit.current(), best),
                            left, published(scan, component, best), false, direct && !bootManaged,
                            scan.targetEvidence().probed(component, best)));
                }
                for (String sibling : unit.siblings()) {
                    if (!Coordinates.valid(sibling) || entries.containsKey(sibling)) continue;
                    List<String> known = scan.releaseEvidence().versions().get(sibling);
                    if (known != null && !known.contains(best)) continue; // sibling not released in that version
                    entries.put(sibling, new Entry(sibling, unit.current(), best, MavenVersion.changeKind(unit.current(), best),
                            List.of(), known != null, true, false, scan.targetEvidence().probed(sibling, best)));
                }
            }
            if (best.isEmpty() || bestScore > 0)
                beyond.add(beyond(unit, members, fullTarget, best.isEmpty()
                            ? t("snippets.beyond.none", "Aucune version compatible ne réduit les avis connus : {0}.", reason)
                            : t("snippets.beyond.partial", "{0} avis resteraient ouverts avec {1} ; correction complète : {2}.", bestScore, best, reason)));
        }
        Map<String,String> properties = bootProperties(scan, reference, entries);
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("hasContent", !entries.isEmpty());
        out.put("mode", extended ? "EXTENDED_TO_TEST" : "COMPATIBLE_WITH_CURRENT_STACK");
        final Map<String,String> verifiedProperties = properties;
        out.put("bootProperties", properties);
        out.put("entries", entries.values().stream().map(e -> {
            Map<String,Object> m = new LinkedHashMap<>();
            m.put("coordinate", e.coordinate()); m.put("from", e.from()); m.put("to", e.to()); m.put("change", e.change());
            m.put("remainingAdvisories", e.remaining()); m.put("publishedOnMavenCentral", e.published()); m.put("familySibling", e.sibling());
            m.put("explicitVersionInDependencies", e.explicitVersion());
            m.put("checkedOnOsv", e.checkedOnOsv());
            String property = reference == null ? null : reference.properties().get(e.coordinate());
            m.put("bootProperty", property != null && verifiedProperties.containsKey(property) ? property : "");
            return m;
        }).toList());
        out.put("beyondThisBlock", beyond);
        out.put("maven", maven(entries.values(), scan, bootStay, extended));
        out.put("mavenProperties", properties.isEmpty() ? "" : mavenProperties(properties));
        out.put("gradle", gradle(entries.values(), bootStay, extended));
        out.put("gradleProperties", properties.isEmpty() ? "" : gradleProperties(properties));
        out.put("remainingAfterOverrides", entries.values().stream().flatMap(e -> e.remaining().stream()).distinct().count());
        Map<String,String> shifted = scan.targetEvidence().shiftedIn(extended ? "extended" : "compatible");
        Set<String> remainingIds = predicted(scan, entries, reference, active, shifted);
        out.put("predictedAdvisoriesAfter", (long) remainingIds.size());
        out.put("predictedAdvisoryIds", List.copyOf(remainingIds));
        out.put("incoming", incoming(scan, movedPairs(scan, entries, reference, shifted)).stream().map(ScanModel.Incoming::toMap).toList());
        out.put("shifted", shifted.entrySet().stream().map(e -> {
            Map<String,Object> m = new LinkedHashMap<>();
            m.put("coordinate", e.getKey());
            m.put("from", scan.components().stream().filter(c -> (c.group() + ":" + c.name()).equals(e.getKey())).map(ScanModel.Component::version).findFirst().orElse(""));
            m.put("to", e.getValue());
            return m;
        }).toList());
        out.put("incomingChecked", scan.targetEvidence().incomingChecked());
        out.put("incomingComplete", scan.targetEvidence().incomingComplete());
        out.put("notice", extended
                ? t("snippets.notice.extended", "Bloc étendu, à tester : versions mineures au-delà des lignes gérées par Spring Boot (souvent compatibles, "
                  + "sans garantie). Pas de montée majeure ni de seuil incompatible connu ; compiler, tester et relancer l'analyse.")
                : t("snippets.notice.compatible", "Bloc compatible avec la pile actuelle : pas de montée majeure, lignes gérées par Spring Boot "
                  + "{0}conservées, seuils incompatibles connus non franchis. Compiler, tester et relancer l'analyse.", bootStay.isEmpty() ? "" : bootStay + " "));
        return out;
    }

    /**
     * Known advisories still affecting the application once the block is applied: overridden version,
     * else the version managed by the Spring Boot parent of the block (never lower than installed), else installed.
     */
    private static Set<String> predicted(Scan scan, Map<String, Entry> entries, BootOption reference,
                                  Map<String, List<Vulnerability>> active, Map<String,String> shifted) {
        // Every SBOM artifact, vulnerable today or not: its effective version after the block is the override,
        // else the version the block's Spring Boot parent manages (never lower), else the installed one.
        Set<String> ids = new LinkedHashSet<>();
        Set<String> seen = new java.util.HashSet<>();
        Set<String> moved = new java.util.HashSet<>();
        for (var c : scan.components()) {
            String coordinate = c.group() + ":" + c.name();
            if (!seen.add(coordinate + "@" + c.version())) continue;
            String version = c.version();
            Entry override = entries.get(coordinate);
            // A dependencyManagement entry applies to every occurrence of the artifact in the project (all modules).
            if (override != null) version = override.to();
            else if (shifted.containsKey(coordinate)) version = shifted.get(coordinate);
            else if (reference != null && reference.managed().containsKey(coordinate)
                    && MavenVersion.compare(reference.managed().get(coordinate), version) > 0)
                version = reference.managed().get(coordinate);
            List<Vulnerability> known = active.getOrDefault(coordinate + "@" + c.version(),
                    RemediationPlanner.known(scan, coordinate, List.of()));
            ids.addAll(RemediationPlanner.stillAffecting(version, known));
            if (!version.equals(c.version())) moved.add(coordinate + "@" + version);
        }
        // Dependencies the moved versions bring in, with their own advisories.
        for (var incoming : incoming(scan, moved)) ids.addAll(incoming.advisoryIds());
        return ids;
    }

    /** New dependencies brought by the artifact@version pairs this block moves (see {@link IncomingDependencies}). */
    static List<ScanModel.Incoming> incoming(Scan scan, Set<String> moved) {
        return scan.targetEvidence().incoming().stream().filter(i -> moved.contains(i.via())).toList();
    }

    /** artifact@version pairs a block moves: its entries, then the Spring Boot line it keeps (never lower). */
    private static Set<String> movedPairs(Scan scan, Map<String, Entry> entries, BootOption reference, Map<String,String> shifted) {
        Set<String> moved = new LinkedHashSet<>();
        for (var c : scan.components()) {
            String coordinate = c.group() + ":" + c.name(), version = c.version();
            Entry override = entries.get(coordinate);
            // A dependencyManagement entry applies to every occurrence of the artifact in the project (all modules).
            if (override != null) version = override.to();
            else if (shifted.containsKey(coordinate)) version = shifted.get(coordinate);
            else if (reference != null && reference.managed().containsKey(coordinate)
                    && MavenVersion.compare(reference.managed().get(coordinate), version) > 0)
                version = reference.managed().get(coordinate);
            if (!version.equals(c.version())) moved.add(coordinate + "@" + version);
        }
        return moved;
    }

    private static int score(Unit unit, String version, Map<String, List<Vulnerability>> active) {
        Set<String> ids = new LinkedHashSet<>();
        for (var p : unit.plans())
            ids.addAll(RemediationPlanner.stillAffecting(version,
                    active.getOrDefault(Json.string(p.get("component")) + "@" + unit.current(), List.of())));
        return ids.size();
    }

    private static Map<String,Object> beyond(Unit unit, List<String> members, String fullTarget, String note) {
        Map<String,Object> m = new LinkedHashMap<>();
        m.put("family", unit.group() + " " + unit.current());
        m.put("modules", members);
        m.put("fullTarget", fullTarget);
        m.put("note", note);
        return m;
    }

    private static boolean published(Scan scan, String coordinate, String version) {
        List<String> list = scan.releaseEvidence().versions().get(coordinate);
        return list != null && list.contains(version);
    }

    /** Spring Boot properties covering every overridden coordinate they govern with one verified value. */
    private static Map<String,String> bootProperties(Scan scan, BootOption reference, Map<String, Entry> entries) {
        if (reference == null) return Map.of();
        Map<String, List<Entry>> byProperty = new TreeMap<>();
        for (Entry e : entries.values()) {
            String property = reference.properties().get(e.coordinate());
            if (property != null) byProperty.computeIfAbsent(property, k -> new ArrayList<>()).add(e);
        }
        Map<String,String> out = new TreeMap<>();
        for (var entry : byProperty.entrySet()) {
            var list = entry.getValue();
            String value = list.get(0).to();
            if (list.stream().anyMatch(e -> !e.to().equals(value))) continue; // one property, several versions: ambiguous
            List<String> bomReleases = scan.bootEvidence().importedBomReleases().get(entry.getKey());
            boolean verified = bomReleases != null ? bomReleases.contains(value) : list.stream().allMatch(Entry::published);
            if (verified && SAFE.matcher(entry.getKey()).matches()) out.put(entry.getKey(), value);
        }
        return out;
    }

    private static String comment(Entry e) {
        String text = e.coordinate() + " " + e.from() + " → " + e.to() + " (" + e.change()
                + (e.sibling() ? ", module de la même famille" : ", " + e.remaining().size() + " avis connu(s) restant(s)")
                + (e.published() ? "" : ", publication non vérifiée")
                + (e.checkedOnOsv() ? ", contrôlée sur OSV" : "") + ")";
        return text.replace("--", "-");
    }

    private static String maven(Iterable<Entry> entries, Scan scan, String bootParent, boolean extended) {
        StringBuilder b = new StringBuilder();
        b.append("<!-- LegacyGuard : ").append(extended ? "bloc étendu, à tester" : "correctifs compatibles avec la pile actuelle")
         .append(" (analyse ").append(scan.id(), 0, Math.min(8, scan.id().length())).append(") -->\n");
        if (!bootParent.isEmpty())
            b.append("<!-- 1. Monter Spring Boot dans la même version majeure : -->\n<parent>\n  <groupId>org.springframework.boot</groupId>\n")
             .append("  <artifactId>spring-boot-starter-parent</artifactId>\n  <version>").append(bootParent)
             .append("</version>\n</parent>\n<!-- (ou la version de spring-boot-dependencies si vous l'importez en BOM) -->\n\n")
             .append("<!-- 2. Surcharges : -->\n");
        b.append("<!-- Les entrées déclarées ici priment sur le parent et les BOM importés. -->\n")
         .append("<dependencyManagement>\n  <dependencies>\n");
        for (Entry e : entries) {
            String[] c = e.coordinate().split(":");
            b.append("    <!-- ").append(comment(e)).append(" -->\n")
             .append("    <dependency>\n      <groupId>").append(c[0]).append("</groupId>\n      <artifactId>").append(c[1])
             .append("</artifactId>\n      <version>").append(e.to()).append("</version>\n    </dependency>\n");
        }
        b.append("  </dependencies>\n</dependencyManagement>\n");
        StringBuilder direct = new StringBuilder();
        for (Entry e : entries) {
            if (!e.explicitVersion()) continue;
            String[] c = e.coordinate().split(":");
            direct.append("<!-- ").append(e.coordinate()).append(" : <version>").append(e.from()).append("</version> → <version>")
                  .append(e.to()).append("</version> -->\n<dependency>\n  <groupId>").append(c[0]).append("</groupId>\n  <artifactId>")
                  .append(c[1]).append("</artifactId>\n  <version>").append(e.to()).append("</version>\n</dependency>\n");
        }
        if (direct.length() > 0)
            b.append("\n<!-- ").append(bootParent.isEmpty() ? "2" : "3").append(". Dépendances directes déclarées avec une version : ")
             .append("changer leur version dans <dependencies> (dependencyManagement ne la remplace pas) -->\n").append(direct);
        return b.toString();
    }

    private static String mavenProperties(Map<String,String> properties) {
        StringBuilder b = new StringBuilder("<!-- Alternative si le projet hérite de spring-boot-starter-parent : surcharger les propriétés -->\n<properties>\n");
        properties.forEach((k, v) -> b.append("  <").append(k).append('>').append(v).append("</").append(k).append(">\n"));
        return b.append("</properties>\n").toString();
    }

    private static String gradle(Iterable<Entry> entries, String bootParent, boolean extended) {
        StringBuilder spring = new StringBuilder("// LegacyGuard : " + (extended ? "bloc étendu, à tester" : "correctifs compatibles avec la pile actuelle") + "\n");
        if (!bootParent.isEmpty())
            spring.append("// 1. Monter le plugin Spring Boot dans la même version majeure :\n")
                  .append("//    id 'org.springframework.boot' version '").append(bootParent).append("'\n// 2. Surcharges :\n");
        spring.append("// Avec le plugin io.spring.dependency-management (projets Spring Boot) :\n"
                + "dependencyManagement {\n    dependencies {\n");
        StringBuilder constraints = new StringBuilder("\n// Sans ce plugin (contraintes Gradle) :\ndependencies {\n    constraints {\n");
        for (Entry e : entries) {
            spring.append("        dependency '").append(e.coordinate()).append(':').append(e.to()).append("' // ").append(comment(e)).append('\n');
            constraints.append("        implementation('").append(e.coordinate()).append(':').append(e.to())
                    .append("') { because 'LegacyGuard : correctif de sécurité' }\n");
        }
        spring.append("    }\n}\n").append(constraints).append("    }\n}\n");
        StringBuilder direct = new StringBuilder();
        for (Entry e : entries)
            if (e.explicitVersion())
                direct.append("//   implementation '").append(e.coordinate()).append(':').append(e.from()).append("'  →  implementation '")
                      .append(e.coordinate()).append(':').append(e.to()).append("'\n");
        if (direct.length() > 0)
            spring.append("\n// Dépendances directes déclarées avec une version : remplacer la version déclarée\n").append(direct);
        return spring.toString();
    }

    private static String gradleProperties(Map<String,String> properties) {
        StringBuilder b = new StringBuilder("// Alternative avec le plugin Spring Boot : surcharger les propriétés du BOM\n");
        properties.forEach((k, v) -> b.append("ext['").append(k).append("'] = '").append(v).append("'\n"));
        return b.toString();
    }
}
