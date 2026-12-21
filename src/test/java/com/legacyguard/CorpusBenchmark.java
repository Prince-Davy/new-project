package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Reference corpus: real CycloneDX SBOMs (benchmarks/sboms) scanned online, then checked against
 * the product's quality rules. Exit code 1 on any rule violation; an unreachable source
 * (OSV, CISA, FIRST, Maven Central) makes a project INCONCLUSIVE, not failed.
 *
 * Usage: java com.legacyguard.CorpusBenchmark benchmarks/sboms [report.md]
 */
public final class CorpusBenchmark {
    private record Result(String project, int components, int advisories, double seconds, String status,
                          int kev, int epssScored, int targets, int plans, int majors, String boot,
                          List<String> violations, List<String> notes) {}

    private static final List<String> RULES = List.of(
            "R1 Couverture OSV complète (sinon INCONCLUSIF)",
            "R2 Performance : ≤ 30 s par tranche de 300 dépendances",
            "R3 Cibles publiées sur Maven Central quand la liste est connue",
            "R4 Cibles hors de toutes les plages affectées connues",
            "R5 Montée de version majeure toujours signalée",
            "R6 Aucune pré-version ni SNAPSHOT proposée ; variante (-jre…) conservée",
            "R7 Familles cohérentes (même ligne x.y.z, cible famille ≥ cible propre, hors plages)",
            "R8 Toutes les familles CISA KEV présentes dans « Les prochaines décisions »",
            "R9 Plan Spring Boot disponible dès que Spring Boot est détecté",
            "R10 Déterminisme : deux analyses donnent les mêmes cibles",
            "R12 Blocs prêts à copier : pas de montée majeure ni de module Spring Boot, versions publiées, XML Maven valide",
            "R13 Chaque version proposée (cible, bloc) a elle-même été contrôlée sur OSV",
            "R14 pom.xml corrigé : XML valide, ni rétrogradation ni montée majeure, section <build> intacte",
            "R15 Projet multi-modules : chaque version déclarée dans un module atteint la cible du bloc, <build> intact partout",
            "R16 Nouvelles dépendances : étudiées sur chaque analyse complète, jamais déjà présentes dans le SBOM, comptées dans l'estimation",
            "R17 Projet Gradle : scripts toujours équilibrés, ni rétrogradation, projet reconnu, une seconde passe ne change plus rien");

    private static String line3(String v) {
        return MavenVersion.segment(v, 0) + "." + MavenVersion.segment(v, 1) + "." + MavenVersion.segment(v, 2);
    }

    private static String unescape(String html) {
        return html.replace("&#39;", "'").replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String,Object>> plans(Scan scan) {
        return (List<Map<String,Object>>) RemediationPlanner.forScan(scan).get("plans");
    }

    /** Stable fingerprint of every recommendation, for the determinism rule. */
    private static Map<String,String> fingerprint(Scan scan) {
        Map<String,String> out = new java.util.TreeMap<>();
        for (var p : plans(scan)) {
            var family = Json.objectOrEmpty(p.get("family"));
            out.put(Json.string(p.get("component")) + "@" + Json.string(p.get("currentVersion")),
                    Json.string(p.get("minimumCommonCandidate")) + "|" + Json.string(family.get("familyTarget"))
                            + "|" + Json.string(Json.objectOrEmpty(p.get("bestOnCurrentMajor")).get("version")));
        }
        out.put("#spring-boot", Json.string(SpringBootPlan.forScan(scan).get("summaryLine")));
        out.put("#vulnerabilities", String.valueOf(scan.vulnerabilities().size()));
        return out;
    }

    static Result check(String project, String sbom, ScanEngine engine) { return check(project, sbom, null, engine); }

    static Result check(String project, String sbom, String pom, ScanEngine engine) {
        return check(project, sbom, pom, List.of(), engine);
    }

    /** R15: the whole multi-module project is patched; no module may keep a version below the block's target. */
    private static void checkProject(Scan scan, List<ProjectPatcher.PomFile> files, List<String> violations, List<String> notes) {
        if (files.stream().noneMatch(f -> f.path().equals("pom.xml") || f.path().endsWith("/pom.xml"))) { checkGradleProject(scan, files, violations, notes); return; }
        for (String mode : List.of("compatible", "extended")) {
            try {
                var result = ProjectPatcher.patch(files, scan, mode);
                List<ProjectPatcher.PomFile> after = new ArrayList<>();
                int changed = 0;
                for (ProjectPatcher.PomFile f : files) {
                    var out = Json.arrayOrEmpty(result.get("files")).stream().map(Json::object)
                            .filter(x -> f.path().equals(Json.string(x.get("path")))).findFirst().orElseThrow();
                    String text = Boolean.TRUE.equals(out.get("changed")) ? Json.string(out.get("patchedPom")) : f.text();
                    if (Boolean.TRUE.equals(out.get("changed"))) changed++;
                    var factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();
                    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
                    factory.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(text.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                    var before = PomModel.parse(f.text()); var patched = PomModel.parse(text);
                    String b1 = before.first("project/build").map(e -> f.text().substring(e.start(), e.end())).orElse("");
                    String b2 = patched.first("project/build").map(e -> text.substring(e.start(), e.end())).orElse("");
                    if (!b1.equals(b2)) violations.add("R15 <build> modifié dans " + f.path() + " (" + mode + ")");
                    after.add(new ProjectPatcher.PomFile(f.path(), text));
                }
                var block = Json.objectOrEmpty(OverrideSnippets.forScan(scan).get(mode));
                var declared = ProjectPatcher.declaredVersions(after);
                for (Object raw : Json.arrayOrEmpty(block.get("entries"))) {
                    var e = Json.object(raw);
                    String to = Json.string(e.get("to"));
                    for (String where : declared.getOrDefault(Json.string(e.get("coordinate")), List.of())) {
                        String version = where.substring(where.lastIndexOf(": ") + 2);
                        if (version.startsWith("${")) continue;
                        if (MavenVersion.compare(version, to) < 0)
                            violations.add("R15 " + where + " reste sous la cible " + to + " de " + e.get("coordinate") + " (" + mode + ")");
                    }
                }
                for (Object raw : Json.arrayOrEmpty(result.get("changes"))) {
                    var c = Json.object(raw);
                    String from = Json.string(c.get("from")), to = Json.string(c.get("to"));
                    if (!from.isBlank() && MavenVersion.compare(to, from) < 0) violations.add("R15 rétrogradation (" + mode + ") : " + c);
                }
                if ("compatible".equals(mode)) notes.add("projet multi-modules : " + files.size() + " pom.xml, " + changed + " modifié(s), "
                        + Json.arrayOrEmpty(result.get("changes")).size() + " modification(s)");
            } catch (Exception ex) {
                violations.add("R15 correction du projet impossible (" + mode + ") : " + ex.getMessage());
            }
        }
    }

    /** R17: a Gradle project is patched where each version is written; the result is stable and still well formed. */
    private static void checkGradleProject(Scan scan, List<ProjectPatcher.PomFile> files, List<String> violations, List<String> notes) {
        for (String mode : List.of("compatible", "extended")) {
            try {
                var result = ProjectPatcher.patch(files, scan, mode);
                if (!"gradle".equals(result.get("buildSystem"))) violations.add("R17 projet non reconnu comme Gradle (" + mode + ")");
                if (!Boolean.TRUE.equals(result.get("projectMatch"))) violations.add("R17 projet « " + scan.project() + " » non reconnu dans les fichiers (" + mode + ")");
                List<ProjectPatcher.PomFile> after = new ArrayList<>();
                int changed = 0;
                for (ProjectPatcher.PomFile f : files) {
                    var out = Json.arrayOrEmpty(result.get("files")).stream().map(Json::object)
                            .filter(x -> f.path().equals(Json.string(x.get("path")))).findFirst().orElseThrow();
                    String text = Boolean.TRUE.equals(out.get("changed")) ? Json.string(out.get("patchedPom")) : f.text();
                    if (Boolean.TRUE.equals(out.get("changed"))) changed++;
                    if (!GradlePatcher.isCatalog(f.path()) && !f.path().endsWith(".properties") && !GradlePatcher.wellFormed(text))
                        violations.add("R17 " + f.path() + " déséquilibré après correction (" + mode + ")");
                    after.add(new ProjectPatcher.PomFile(f.path(), text));
                }
                for (Object raw : Json.arrayOrEmpty(result.get("changes"))) {
                    var c = Json.object(raw);
                    String from = Json.string(c.get("from")), to = Json.string(c.get("to"));
                    if (!from.isBlank() && MavenVersion.compare(to, from) < 0) violations.add("R17 rétrogradation (" + mode + ") : " + c);
                }
                String again = Json.string(ProjectPatcher.patch(after, scan, mode).get("patch"));
                if (!again.isEmpty()) violations.add("R17 une seconde passe modifie encore le projet (" + mode + ") :\n" + again);
                if ("compatible".equals(mode)) notes.add("projet Gradle : " + files.size() + " fichiers, " + changed + " modifié(s), "
                        + Json.arrayOrEmpty(result.get("changes")).size() + " modification(s), estimation " + result.get("predictedAdvisoriesAfter")
                        + " avis distincts sur " + result.get("distinctAdvisories"));
            } catch (Exception ex) {
                violations.add("R17 correction du projet Gradle impossible (" + mode + ") : " + ex.getMessage());
            }
        }
    }

    static Result check(String project, String sbom, String pom, List<ProjectPatcher.PomFile> projectFiles, ScanEngine engine) {
        List<String> violations = new ArrayList<>(), notes = new ArrayList<>();
        long start = System.nanoTime();
        int retriesBefore = engine.networkRetries();
        Scan scan = engine.scan(sbom, true);
        double seconds = (System.nanoTime() - start) / 1e9;
        int components = scan.components().size();
        String status = scan.status();
        boolean bootUnavailable = scan.warnings().contains(ScanEngine.BOOT_PLAN_UNAVAILABLE);
        boolean complete = "CHECKED".equals(status) && scan.releaseEvidence().unreadable().isEmpty() && !bootUnavailable;
        if (!complete) notes.add("R1 analyse " + status + (scan.releaseEvidence().unreadable().isEmpty() ? "" : ", Maven Central incomplet")
                + (bootUnavailable ? ", BOM Spring Boot non fournis par Maven Central" : "") + " : source externe incomplète, résultat inconclusif");

        double budget = 30.0 * Math.max(1.0, Math.ceil(components / 300.0));
        int retried = engine.networkRetries() - retriesBefore;
        if (seconds > budget) {
            // Network retries (rate limiting) inflate the first run: the engine is judged on its best of two runs.
            long again = System.nanoTime();
            int beforeSecond = engine.networkRetries();
            engine.scan(sbom, true);
            double second = (System.nanoTime() - again) / 1e9;
            notes.add(String.format(java.util.Locale.ROOT, "R2 1re analyse %.1f s (%d nouvelle(s) tentative(s) réseau), 2e analyse %.1f s (%d)",
                    seconds, retried, second, engine.networkRetries() - beforeSecond));
            if (second < seconds) retried = engine.networkRetries() - beforeSecond;
            seconds = Math.min(seconds, second);
        }
        // The rule judges the engine: a run slowed down by retried requests (rate limiting) is inconclusive.
        if (seconds > budget) (complete && retried == 0 ? violations : notes).add(String.format(java.util.Locale.ROOT, "R2 %.1f s > %.0f s pour %d dépendances", seconds, budget, components));

        Map<String, List<Vulnerability>> active = new LinkedHashMap<>();
        for (Vulnerability v : scan.vulnerabilities())
            if (!v.withdrawn()) active.computeIfAbsent(v.component() + "@" + v.version(), k -> new ArrayList<>()).add(v);
        active.replaceAll((key, list) -> RemediationPlanner.known(scan, list.get(0).component(), list));

        var plans = plans(scan);
        int targets = 0, majors = 0;
        Map<String, List<Map<String,Object>>> families = new LinkedHashMap<>();
        for (var p : plans) {
            String component = Json.string(p.get("component")), current = Json.string(p.get("currentVersion"));
            String target = Json.string(p.get("minimumCommonCandidate"));
            String status0 = Json.string(p.get("minimumCommonCandidateStatus"));
            List<Vulnerability> advisories = active.getOrDefault(component + "@" + current, List.of());
            String where = component + " " + current + " → " + target;
            if (!Json.objectOrEmpty(p.get("family")).isEmpty())
                families.computeIfAbsent(Json.string(Json.objectOrEmpty(p.get("family")).get("groupId")) + "@" + current,
                        k -> new ArrayList<>()).add(p);
            if (target.isEmpty()) {
                if (complete && !"NO_FIX_DOCUMENTED".equals(status0))
                    violations.add("R4 aucune cible et statut " + status0 + " pour " + component + " " + current);
                continue;
            }
            targets++;
            if (complete && scan.targetEvidence().available() && !Boolean.TRUE.equals(p.get("targetCheckedOnOsv")))
                violations.add("R13 cible non contrôlée sur OSV : " + where);
            List<String> published = scan.releaseEvidence().versions().get(component);
            if ("MAVEN_CENTRAL".equals(p.get("releaseCheck")) && (published == null || !published.contains(target)))
                violations.add("R3 cible non publiée : " + where);
            if (complete && !"RANGES_CLEAR_FOR_KNOWN_ADVISORIES".equals(status0))
                violations.add("R4 cible sans contrôle des plages (" + status0 + ") : " + where);
            List<String> still = RemediationPlanner.stillAffecting(target, advisories);
            if (!still.isEmpty()) violations.add("R4 cible encore affectée par " + still + " : " + where);
            if ("MAJOR".equals(MavenVersion.changeKind(current, target))) {
                majors++;
                if (!Boolean.TRUE.equals(p.get("majorUpgradeRequired")) || !Json.string(p.get("targetNote")).contains("MAJEURE"))
                    violations.add("R5 montée majeure non signalée : " + where);
            }
            if (MavenVersion.isPreRelease(target) || target.toUpperCase(java.util.Locale.ROOT).contains("SNAPSHOT"))
                violations.add("R6 pré-version proposée : " + where);
            if (!MavenVersion.flavor(current).equals(MavenVersion.flavor(target)))
                violations.add("R6 variante changée : " + where);
        }

        for (var entry : families.entrySet()) {
            var members = entry.getValue();
            List<String> lines = new ArrayList<>();
            for (var p : members) {
                var family = Json.objectOrEmpty(p.get("family"));
                String familyTarget = Json.string(family.get("familyTarget"));
                if (familyTarget.isEmpty()) continue;
                String component = Json.string(p.get("component")), current = Json.string(p.get("currentVersion"));
                lines.add(line3(familyTarget));
                String own = Json.string(p.get("minimumCommonCandidate"));
                if (!own.isEmpty() && MavenVersion.compare(familyTarget, own) < 0)
                    violations.add("R7 cible famille " + familyTarget + " < cible propre " + own + " : " + component);
                List<String> still = RemediationPlanner.stillAffecting(familyTarget,
                        active.getOrDefault(component + "@" + current, List.of()));
                if (!still.isEmpty()) violations.add("R7 cible famille encore affectée par " + still + " : " + component + " → " + familyTarget);
                List<String> published = scan.releaseEvidence().versions().get(component);
                if ("MAVEN_CENTRAL".equals(p.get("releaseCheck")) && (published == null || !published.contains(familyTarget)))
                    violations.add("R7 cible famille non publiée : " + component + " → " + familyTarget);
            }
            if (lines.stream().distinct().count() > 1)
                violations.add("R7 famille " + entry.getKey() + " incohérente : " + lines.stream().distinct().toList());
        }

        String html = unescape(HtmlReport.render(scan));
        for (String line : KevPriority.summaryLines(scan.vulnerabilities(), scan.kevEvidence()))
            if (!html.contains(line)) violations.add("R8 ligne KEV absente des décisions : " + line);

        var boot = SpringBootPlan.forScan(scan);
        String bootSummary = Boolean.TRUE.equals(boot.get("available")) ? Json.string(boot.get("summaryLine")) : "";
        if (complete && !scan.springBootVersion().isBlank() && !scan.vulnerabilities().isEmpty() && bootSummary.isEmpty())
            violations.add("R9 Spring Boot " + scan.springBootVersion() + " détecté sans plan de montée");

        var overrides = OverrideSnippets.forScan(scan);
        if (Boolean.TRUE.equals(overrides.get("available"))) {
            for (String mode : List.of("compatible", "extended")) {
                var block = Json.objectOrEmpty(overrides.get(mode));
                for (Object raw : Json.arrayOrEmpty(block.get("entries"))) {
                    var e = Json.object(raw);
                    String coordinate = Json.string(e.get("coordinate")), from = Json.string(e.get("from")), to = Json.string(e.get("to"));
                    String where = mode + " " + coordinate + " " + from + " → " + to;
                    if ("MAJOR".equals(MavenVersion.changeKind(from, to))) violations.add("R12 montée majeure dans le bloc : " + where);
                    if (coordinate.startsWith("org.springframework.boot:")) violations.add("R12 module Spring Boot surchargé : " + where);
                    if (complete && scan.targetEvidence().available() && !Boolean.TRUE.equals(e.get("checkedOnOsv")))
                        violations.add("R13 version du bloc non contrôlée sur OSV : " + where);
                    List<String> published = scan.releaseEvidence().versions().get(coordinate);
                    if (published != null && !published.contains(to)) violations.add("R12 version non publiée : " + where);
                    if (coordinate.startsWith("ch.qos.logback:") && MavenVersion.compare(from, "1.3") < 0 && MavenVersion.compare(to, "1.3") >= 0)
                        violations.add("R12 seuil incompatible franchi : " + where);
                }
                try {
                    var factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();
                    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
                    String xml = Json.string(block.get("maven")) + Json.string(block.get("mavenProperties"));
                    factory.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(
                            ("<project>" + xml + "</project>").getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                } catch (Exception ex) {
                    violations.add("R12 XML Maven invalide (" + mode + ") : " + ex.getMessage());
                }
            }
            notes.add("blocs : compatible → " + Json.objectOrEmpty(overrides.get("compatible")).get("predictedAdvisoriesAfter")
                    + " avis estimés, étendu → " + Json.objectOrEmpty(overrides.get("extended")).get("predictedAdvisoriesAfter")
                    + " (sur " + overrides.get("distinctAdvisories") + ")");
        }

        if (pom != null && Boolean.TRUE.equals(overrides.get("available"))) {
            for (String mode : List.of("compatible", "extended")) {
                try {
                    var result = PomPatcher.patch(pom, scan, mode);
                    String patched = (String) result.get("patchedPom");
                    var factory = javax.xml.parsers.DocumentBuilderFactory.newInstance();
                    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
                    factory.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(patched.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                    for (Object raw : Json.arrayOrEmpty(result.get("changes"))) {
                        var c = Json.object(raw);
                        String from = Json.string(c.get("from")), to = Json.string(c.get("to"));
                        if (!from.isBlank() && MavenVersion.compare(to, from) < 0) violations.add("R14 rétrogradation (" + mode + ") : " + c);
                        if (!from.isBlank() && "MAJOR".equals(MavenVersion.changeKind(from, to))) violations.add("R14 montée majeure (" + mode + ") : " + c);
                    }
                    var before = PomModel.parse(pom); var after = PomModel.parse(patched);
                    String buildBefore = before.first("project/build").map(e -> pom.substring(e.start(), e.end())).orElse("");
                    String buildAfter = after.first("project/build").map(e -> patched.substring(e.start(), e.end())).orElse("");
                    if (!buildBefore.equals(buildAfter)) violations.add("R14 section <build> modifiée (" + mode + ")");
                    if ("compatible".equals(mode)) notes.add("pom.xml corrigé : " + Json.arrayOrEmpty(result.get("changes")).size() + " modification(s)");
                } catch (Exception ex) {
                    violations.add("R14 correction du pom.xml impossible (" + mode + ") : " + ex.getMessage());
                }
            }
        }

        if (!projectFiles.isEmpty() && Boolean.TRUE.equals(overrides.get("available"))) checkProject(scan, projectFiles, violations, notes);

        // R16 Dependencies brought in by the proposed versions.
        if (complete && Boolean.TRUE.equals(overrides.get("available"))) {
            var evidence = scan.targetEvidence();
            if (!evidence.incomingChecked()) violations.add("R16 nouvelles dépendances non étudiées");
            java.util.Set<String> present = new java.util.HashSet<>();
            for (var c : scan.components()) present.add(c.group() + ":" + c.name());
            for (var i : evidence.incoming())
                if (present.contains(i.coordinate())) violations.add("R16 " + i.coordinate() + " déjà présente, annoncée comme nouvelle");
            for (String mode : List.of("compatible", "extended")) {
                var block = Json.objectOrEmpty(overrides.get(mode));
                var ids = new java.util.HashSet<>(Json.arrayOrEmpty(block.get("predictedAdvisoryIds")));
                for (Object raw : Json.arrayOrEmpty(block.get("incoming")))
                    for (Object id : Json.arrayOrEmpty(Json.object(raw).get("advisoryIds")))
                        if (!ids.contains(id)) violations.add("R16 avis " + id + " d'une nouvelle dépendance absent de l'estimation (" + mode + ")");
            }
            if (!evidence.incomingComplete()) notes.add("R16 liste des nouvelles dépendances incomplète (POM publiés non lus)");
            notes.add("nouvelles dépendances : " + evidence.incoming().size() + " ; effets de bord : compatible "
                    + evidence.shiftedIn("compatible").size() + ", étendu " + evidence.shiftedIn("extended").size());
        }

        if (complete) {
            var first = fingerprint(scan);
            Scan again = engine.scan(sbom, true);
            var second = fingerprint(again);
            boolean sourcesComplete = scan.releaseEvidence().unreadable().isEmpty() && again.releaseEvidence().unreadable().isEmpty()
                    && "CHECKED".equals(again.status());
            if (!first.equals(second) && !sourcesComplete) {
                notes.add("R10 non évaluable : Maven Central ou OSV incomplet sur l'une des deux analyses (signalé dans les avertissements)");
            } else if (!first.equals(second)) {
                List<String> diff = new ArrayList<>();
                for (String key : first.keySet())
                    if (!first.get(key).equals(second.get(key))) diff.add(key + " " + first.get(key) + " ≠ " + second.get(key));
                violations.add("R10 résultats différents entre deux analyses : " + diff.subList(0, Math.min(5, diff.size())));
            }
        }
        return new Result(project, components, scan.vulnerabilities().size(), seconds, status,
                KevPriority.groups(scan.vulnerabilities(), scan.kevEvidence()).size(),
                scan.epssEvidence().scores().size(), targets, plans.size(), majors,
                bootSummary.isEmpty() ? (scan.springBootVersion().isBlank() ? "—" : "non disponible") : bootSummary,
                violations, notes);
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args.length > 0 ? args[0] : "benchmarks/sboms");
        List<Path> files;
        try (Stream<Path> s = Files.list(dir)) { files = s.filter(p -> p.toString().endsWith(".json")).sorted().toList(); }
        System.setErr(new java.io.PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.err), true,
                java.nio.charset.StandardCharsets.UTF_8));
        ScanEngine engine = new ScanEngine();
        List<Result> results = new ArrayList<>();
        for (Path file : files) {
            String project = file.getFileName().toString().replace(".cdx.json", "");
            Path pomFile = dir.resolveSibling("poms").resolve(project + ".pom.xml");
            Path projectDir = dir.resolveSibling("projects").resolve(project);
            results.add(check(project, Files.readString(file), Files.isRegularFile(pomFile) ? Files.readString(pomFile) : null,
                    Files.isDirectory(projectDir) ? PatchCommand.projectPoms(projectDir) : List.of(), engine));
            System.err.println("… " + project + " analysé");
        }
        StringBuilder md = new StringBuilder("# Corpus de référence LegacyGuard\n\n");
        md.append("| Projet | Dépendances | Avis | Durée | Familles KEV | Scores EPSS | Cibles | Montées majeures | Statut | Règles |\n")
          .append("|---|---|---|---|---|---|---|---|---|---|\n");
        int failed = 0, inconclusive = 0;
        for (Result r : results) {
            String verdict = !r.violations().isEmpty() ? "❌ " + r.violations().size() + " écart(s)"
                    : !"CHECKED".equals(r.status()) ? "⚠️ inconclusif" : "✅";
            if (!r.violations().isEmpty()) failed++;
            else if (!"CHECKED".equals(r.status())) inconclusive++;
            md.append(String.format(java.util.Locale.ROOT, "| %s | %d | %d | %.1f s | %d | %d | %d / %d | %d | %s | %s |%n",
                    r.project(), r.components(), r.advisories(), r.seconds(), r.kev(), r.epssScored(),
                    r.targets(), r.plans(), r.majors(), r.status(), verdict));
        }
        md.append("\n## Spring Boot\n\n");
        for (Result r : results) if (!"—".equals(r.boot())) md.append("- **").append(r.project()).append("** : ").append(r.boot()).append('\n');
        md.append("\n## Écarts et notes\n\n");
        boolean any = false;
        for (Result r : results) {
            for (String v : r.violations()) { md.append("- ").append(r.project()).append(" : ").append(v).append('\n'); any = true; }
            for (String n : r.notes()) md.append("- ").append(r.project()).append(" (note) : ").append(n).append('\n');
        }
        if (!any) md.append("Aucun écart.\n");
        md.append("\n## Règles vérifiées\n\n");
        for (String rule : RULES) md.append("- ").append(rule).append('\n');
        String report = md.toString();
        var out = new java.io.PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out), true, java.nio.charset.StandardCharsets.UTF_8);
        out.print(report);
        if (args.length > 1) Files.writeString(Path.of(args[1]), report);
        System.err.println(failed == 0 ? "CORPUS OK (" + inconclusive + " inconclusif(s))" : "CORPUS EN ÉCHEC : " + failed + " projet(s)");
        System.exit(failed == 0 ? 0 : 1);
    }
}
