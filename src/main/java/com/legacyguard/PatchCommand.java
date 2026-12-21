package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/**
 * Module java-patch (3.0, lot 1B): the patches, for the interface (in memory, never stored) and for the command line
 * (a patched copy or a patch file next to the project, never the project itself). Moved out of Main and ApiServer so
 * that the core holds no reference to the patch generators.
 */
public final class PatchCommand implements Modules.Patches {
    public PatchCommand() {}

    @Override public Map<String,Object> pom(String pom, Scan scan, String mode) { return PomPatcher.patch(pom, scan, mode); }

    /** Every entry is passed on: the patcher checks build files (explicit refusal past its limits) and reads resources by its own rule. */
    @Override public Map<String,Object> project(Map<String,Object> body, Scan scan, String mode) {
        // A resource without content was listed but not sent.
        List<ProjectPatcher.PomFile> files = new java.util.ArrayList<>();
        for (Object raw : Json.array(body.get("files"))) {
            var f = Json.object(raw);
            Object content = f.get("content");
            files.add(new ProjectPatcher.PomFile(Json.string(f.get("path")), content == null ? null : Json.string(content)));
            if (files.size() > ProjectPatcher.MAX_ENTRIES) throw new IllegalArgumentException("Trop de fichiers listés (" + ProjectPatcher.MAX_ENTRIES + " maximum)");
        }
        var omitted = Json.objectOrEmpty(body.get("omitted"));
        return ProjectPatcher.patch(files, scan, mode, new ProjectPatcher.Omitted(count(omitted.get("application")), count(omitted.get("sql"))));
    }

    /** A count sent by the interface: a whole number, 0 when absent. */
    static int count(Object value) {
        if (value == null) return 0;
        if (!(value instanceof Number n) || n.doubleValue() != Math.rint(n.doubleValue()) || n.doubleValue() < 0 || n.doubleValue() > ProjectPatcher.MAX_ENTRIES)
            throw new IllegalArgumentException("Omissions invalides");
        return n.intValue();
    }

    /** --patch-pom: a project folder (every build file, one patch file) or a single pom.xml (patched copy next to it). */
    @Override public int write(Path target, Scan scan, String mode, Path out, boolean force) throws Exception {
        if (Files.isDirectory(target)) return patchProject(target, scan, mode, out, force);
        if (!target.getFileName().toString().equals("pom.xml") && GradlePatcher.isGradleFile(target.getFileName().toString()))
            throw new IllegalArgumentException("Projet Gradle : passez le dossier du projet à --patch-pom (scripts, gradle.properties et catalogue sont lus ensemble)");
        return patchPom(target, scan, mode, out, force);
    }

    private static final java.util.Set<String> SKIPPED_DIRECTORIES =
            java.util.Set.of("target", "build", "node_modules", ".git", ".idea", ".mvn", "out", ".gradle");

    /**
     * Every Maven or Gradle build file of the project (build output and tool folders skipped, symbolic links not
     * followed), all read or refused explicitly; and its application properties and SQL scripts, read only by the
     * patcher's rule (order and limits decided from their sizes, before reading). The others stay listed without text,
     * so that the patch reports them as not read.
     */
    static List<ProjectPatcher.PomFile> projectPoms(Path root) throws java.io.IOException {
        List<ProjectPatcher.PomFile> files = new java.util.ArrayList<>();
        Map<String,Long> resourceSizes = new java.util.LinkedHashMap<>();
        Path base = root.toAbsolutePath().normalize();
        long[] buildBytes = {0};
        Files.walkFileTree(base, java.util.EnumSet.noneOf(java.nio.file.FileVisitOption.class), 30, new java.nio.file.SimpleFileVisitor<>() {
            @Override public java.nio.file.FileVisitResult preVisitDirectory(Path dir, java.nio.file.attribute.BasicFileAttributes attrs) {
                return !dir.equals(base) && SKIPPED_DIRECTORIES.contains(dir.getFileName().toString())
                        ? java.nio.file.FileVisitResult.SKIP_SUBTREE : java.nio.file.FileVisitResult.CONTINUE;
            }
            @Override public java.nio.file.FileVisitResult visitFile(Path file, java.nio.file.attribute.BasicFileAttributes attrs) throws java.io.IOException {
                String rel = base.relativize(file).toString().replace('\\', '/');
                if (!attrs.isRegularFile() || !ProjectPatcher.isProjectFile(rel)) return java.nio.file.FileVisitResult.CONTINUE;
                if (!ProjectPatcher.isBuildFile(rel)) { resourceSizes.put(rel, attrs.size()); return java.nio.file.FileVisitResult.CONTINUE; }
                if (files.size() >= ProjectPatcher.MAX_FILES)
                    throw new IllegalArgumentException("Trop de fichiers de build (" + ProjectPatcher.MAX_FILES + " maximum)");
                if (attrs.size() > ProjectPatcher.MAX_BUILD_FILE_BYTES) throw new IllegalArgumentException(rel + " dépasse 2 Mo");
                buildBytes[0] += attrs.size();
                if (buildBytes[0] > ProjectPatcher.MAX_BUILD_BYTES)
                    throw new IllegalArgumentException("Projet trop volumineux (16 Mo de fichiers de build maximum)");
                try { files.add(new ProjectPatcher.PomFile(rel, Files.readString(file, StandardCharsets.UTF_8))); }
                catch (java.nio.charset.CharacterCodingException ex) { throw new IllegalArgumentException(rel + " n'est pas encodé en UTF-8"); }
                return java.nio.file.FileVisitResult.CONTINUE;
            }
        });
        if (files.isEmpty()) throw new IllegalArgumentException("Aucun pom.xml ni script Gradle trouvé dans " + root);
        var read = new java.util.HashSet<>(ProjectPatcher.resourcesToRead(resourceSizes));
        for (String rel : resourceSizes.keySet().stream().sorted(ProjectPatcher.RESOURCE_ORDER).toList()) {
            String text = null;
            if (read.contains(rel))
                try { text = Files.readString(base.resolve(rel), StandardCharsets.UTF_8); }
                catch (java.io.IOException unreadable) { text = null; }   // not UTF-8, or gone: counted as not read
            files.add(new ProjectPatcher.PomFile(rel, text));
        }
        return files;
    }

    /** A single pom.xml: patched copy next to it (never overwritten), diff, changes, notes and the patch state. */
    static int patchPom(Path pom, ScanModel.Scan scan, String mode, Path target, boolean force) throws Exception {
        Path out = target != null ? target : pom.toAbsolutePath().resolveSibling("pom.legacyguard.xml");
        if (out.toAbsolutePath().normalize().equals(pom.toAbsolutePath().normalize()))
            throw new IllegalArgumentException("--out must not overwrite the original pom.xml");
        var result = PomPatcher.patch(Files.readString(pom, StandardCharsets.UTF_8), scan, mode);
        requireSameProject(result, scan, force);
        if (((List<?>) result.get("changes")).isEmpty() && String.valueOf(result.get("diff")).isEmpty()) {
            for (Object note : (List<?>) result.get("notes")) System.out.println(note);
            if (Boolean.FALSE.equals(result.get("analysisComplete"))) {
                System.out.println("Aucun fichier écrit. Analyse incomplète : code de sortie 3.");
                return 3;
            }
            System.out.println("Aucun fichier écrit : le pom.xml n'a pas besoin d'être modifié.");
            return 0;
        }
        Files.writeString(out, (String) result.get("patchedPom"), StandardCharsets.UTF_8);
        System.out.println(result.get("diff"));
        for (Object change : (List<?>) result.get("changes")) {
            var c = (java.util.Map<?,?>) change;
            System.out.println("- " + c.get("coordinate") + " " + c.get("from") + " → " + c.get("to") + " (" + c.get("where") + ")");
        }
        for (Object note : (List<?>) result.get("notes")) System.out.println("! " + note);
        printIncoming(result);
        System.out.println("Estimation après application : " + result.get("predictedAdvisoriesAfter")
                + " avis connus. pom corrigé écrit dans " + out);
        for (String line : verificationLines(result, false, Launch.windows(), Launch.command("init", pom.toAbsolutePath().normalize().getParent().toString())))
            System.out.println(line);
        return 0;
    }

    /** New dependencies and side-effect versions of the applied block. */
    static void printIncoming(java.util.Map<?,?> result) {
        if (!Boolean.TRUE.equals(result.get("incomingChecked"))) return;
        for (Object raw : (List<?>) result.get("incoming")) {
            var i = (java.util.Map<?,?>) raw;
            List<?> ids = (List<?>) i.get("advisoryIds");
            System.out.println("+ nouvelle dépendance " + i.get("coordinate") + " " + i.get("version") + ", apportée par "
                    + String.valueOf(i.get("via")).replace('@', ' ') + (ids.isEmpty() ? " (aucun avis connu)" : " (" + ids.size() + " avis : " + ids + ")"));
        }
        for (Object raw : (List<?>) result.get("shifted")) {
            var x = (java.util.Map<?,?>) raw;
            System.out.println("~ effet de bord " + x.get("coordinate") + " " + x.get("from") + " → " + x.get("to"));
        }
        if (!Boolean.TRUE.equals(result.get("incomingComplete")))
            System.out.println("! Liste des nouvelles dépendances possiblement incomplète (POM publiés non lus).");
    }

    /** A patch computed from another project's analysis would change the wrong versions: refused unless --force. */
    static void requireSameProject(Map<?,?> result, ScanModel.Scan scan, boolean force) {
        if (!Boolean.FALSE.equals(result.get("projectMatch")) || force) return;
        throw new IllegalArgumentException("Ces fichiers ne contiennent pas le projet analysé « " + scan.project() + " » : aucun patch écrit. "
                + "Vérifiez le dossier ou le SBOM ; pour passer outre en connaissance de cause : --force.");
    }

    static int patchProject(Path root, ScanModel.Scan scan, String mode, Path out, boolean force) throws Exception {
        var files = projectPoms(root);
        Path target = out != null ? out : root.toAbsolutePath().normalize().resolve("legacyguard.patch");
        if (ProjectPatcher.isBuildFile(target.getFileName().toString()) || target.getFileName().toString().endsWith(".gradle")
                || target.getFileName().toString().endsWith(".gradle.kts"))
            throw new IllegalArgumentException("--out must not overwrite a build file");
        var result = ProjectPatcher.patch(files, scan, mode);
        requireSameProject(result, scan, force);
        if (Boolean.TRUE.equals(result.get("nothingToFix"))) {
            for (Object note : (List<?>) result.get("notes")) System.out.println(note);
            if (Boolean.FALSE.equals(result.get("analysisComplete"))) {
                System.out.println("Aucun patch écrit. Analyse incomplète : code de sortie 3.");
                return 3;
            }
            System.out.println("Aucun patch écrit : le projet n'a pas besoin d'être modifié.");
            return 0;
        }
        Files.writeString(target, (String) result.get("patch"), StandardCharsets.UTF_8);
        System.out.println(result.get("patch"));
        boolean gradle = "gradle".equals(result.get("buildSystem"));
        long read = files.stream().filter(f -> ProjectPatcher.isBuildFile(f.path())).count();
        System.out.println(read + (gradle ? " fichiers Gradle lus" : " pom.xml lus") + " :");
        for (Object raw : (List<?>) result.get("modules")) {
            var m = (java.util.Map<?,?>) raw;
            System.out.println("  " + m.get("path") + "  (" + m.get("coordinate") + ", parent " + m.get("parent") + ")");
        }
        for (Object change : (List<?>) result.get("changes")) {
            var c = (java.util.Map<?,?>) change;
            System.out.println("- " + c.get("file") + " : " + c.get("coordinate") + " " + c.get("from") + " → " + c.get("to") + " (" + c.get("where") + ")");
        }
        for (Object note : (List<?>) result.get("notes")) System.out.println("! " + note);
        printIncoming(result);
        long changed = ((List<?>) result.get("files")).stream().filter(f -> Boolean.TRUE.equals(((java.util.Map<?,?>) f).get("changed"))).count();
        System.out.println("Estimation après application : " + result.get("predictedAdvisoriesAfter") + " avis distincts sur "
                + result.get("distinctAdvisories") + ". " + changed + " fichier(s) modifié(s). Patch écrit dans " + target);
        System.out.println("Pour l'appliquer : cd " + root + " && git apply " + target);
        boolean windows = Launch.windows();
        for (String line : verificationLines(result, gradle, windows, Launch.command("init", root.toAbsolutePath().normalize().toString())))
            System.out.println(line);
        return 0;
    }

    /**
     * The patch's verification state, said plainly: generated, and nothing else shown yet (compilation, tests, a new
     * analysis), with the commands that would show it. Compatibility is never presented as demonstrated.
     */
    static List<String> verificationLines(java.util.Map<?,?> result, boolean gradle, boolean windows, String reanalyse) {
        String compile = gradle ? (windows ? ".\\gradlew.bat build -x test" : "./gradlew build -x test") : (windows ? "mvn -DskipTests package (ou .\\mvnw.cmd -DskipTests package)" : "mvn -DskipTests package");
        String test = gradle ? (windows ? ".\\gradlew.bat build" : "./gradlew build") : (windows ? "mvn verify (ou .\\mvnw.cmd verify)" : "mvn verify");
        List<String> out = new java.util.ArrayList<>();
        out.add("État du patch : généré. Compilation : non vérifiée. Tests : non vérifiés. Nouvelle analyse : non faite.");
        Object compat = result.get("compatibility");
        long toCheck = (compat instanceof List<?> l ? l : List.of()).stream()
                .filter(n -> !Boolean.TRUE.equals(((java.util.Map<?,?>) n).get("applied"))).count();
        if (toCheck > 0)
            out.add("! " + toCheck + " point(s) de compatibilité à traiter avant d'appliquer (voir « [à vérifier] » ci-dessus) : la compatibilité n'est pas démontrée.");
        out.add("Appliquer : git apply legacyguard.patch   puis vérifier : " + compile + " ; puis " + test + " ; puis mesurer : " + reanalyse);
        return out;
    }

}
