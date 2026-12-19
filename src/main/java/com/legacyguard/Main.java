package com.legacyguard;

import java.util.List;
import java.util.Map;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class Main {
    private Main() {}
    private static final java.util.Set<String> SKIPPED_DIRECTORIES =
            java.util.Set.of("target", "build", "node_modules", ".git", ".idea", ".mvn", "out", ".gradle");

    /** Every Maven or Gradle build file of the project (build output and tool folders skipped, symbolic links not followed). */
    static List<ProjectPatcher.PomFile> projectPoms(Path root) throws java.io.IOException {
        List<ProjectPatcher.PomFile> files = new java.util.ArrayList<>();
        Path base = root.toAbsolutePath().normalize();
        Files.walkFileTree(base, java.util.EnumSet.noneOf(java.nio.file.FileVisitOption.class), 30, new java.nio.file.SimpleFileVisitor<>() {
            @Override public java.nio.file.FileVisitResult preVisitDirectory(Path dir, java.nio.file.attribute.BasicFileAttributes attrs) {
                return !dir.equals(base) && SKIPPED_DIRECTORIES.contains(dir.getFileName().toString())
                        ? java.nio.file.FileVisitResult.SKIP_SUBTREE : java.nio.file.FileVisitResult.CONTINUE;
            }
            @Override public java.nio.file.FileVisitResult visitFile(Path file, java.nio.file.attribute.BasicFileAttributes attrs) throws java.io.IOException {
                String rel = base.relativize(file).toString().replace('\\', '/');
                if (attrs.isRegularFile() && ProjectPatcher.isBuildFile(rel)) {
                    if (files.size() >= ProjectPatcher.MAX_FILES) throw new IllegalArgumentException("Trop de fichiers de build (" + ProjectPatcher.MAX_FILES + " maximum)");
                    if (attrs.size() > 2 * 1024 * 1024) throw new IllegalArgumentException(base.relativize(file) + " dépasse 2 Mo");
                    files.add(new ProjectPatcher.PomFile(rel, Files.readString(file, StandardCharsets.UTF_8)));
                }
                return java.nio.file.FileVisitResult.CONTINUE;
            }
        });
        if (files.isEmpty()) throw new IllegalArgumentException("Aucun pom.xml ni script Gradle trouvé dans " + root);
        return files;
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

    private static void patchProject(Path root, ScanModel.Scan scan, String mode, Path out) throws Exception {
        patchProject(root, scan, mode, out, false);
    }

    private static void patchProject(Path root, ScanModel.Scan scan, String mode, Path out, boolean force) throws Exception {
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
                System.exit(3);
            }
            System.out.println("Aucun patch écrit : le projet n'a pas besoin d'être modifié.");
            return;
        }
        Files.writeString(target, (String) result.get("patch"), StandardCharsets.UTF_8);
        System.out.println(result.get("patch"));
        boolean gradle = "gradle".equals(result.get("buildSystem"));
        System.out.println(files.size() + (gradle ? " fichiers Gradle lus" : " pom.xml lus") + " :");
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
    }

    /**
     * UTF-8 whenever the output is redirected (JSON, files, CI: whatever the locale), but the terminal's own encoding
     * when a person reads it in a console (Windows code page 850 or 1252, for example), so that accents stay readable.
     */
    static java.nio.charset.Charset outputCharset() {
        var console = System.console();
        if (console == null) return StandardCharsets.UTF_8;
        try {
            // Java 22+: a Console also exists when output is redirected; isTerminal() tells the difference.
            var isTerminal = java.io.Console.class.getMethod("isTerminal");
            if (!Boolean.TRUE.equals(isTerminal.invoke(console))) return StandardCharsets.UTF_8;
        } catch (ReflectiveOperationException olderJava) { /* Java 21: a non-null console is a terminal */ }
        try {
            String name = System.getProperty("stdout.encoding", "");
            return name.isBlank() ? StandardCharsets.UTF_8 : java.nio.charset.Charset.forName(name);
        } catch (RuntimeException ex) {
            return StandardCharsets.UTF_8;
        }
    }

    /**
     * Command line entry point: an expected problem (missing file, invalid option or file, network refusal) is reported
     * in one readable sentence with what to do next, exit code 1, instead of a Java stack trace.
     */
    public static void main(String[] args) throws Exception {
        try {
            run(args);
        } catch (java.nio.file.NoSuchFileException ex) {
            System.err.println("Erreur : fichier ou dossier introuvable : " + ex.getFile());
            if (String.valueOf(ex.getFile()).toLowerCase(java.util.Locale.ROOT).endsWith(".json")) {
                var found = findSbom(Path.of("."));
                System.err.println(found.isPresent() ? "SBOM trouvé dans ce dossier : " + found.get() + " (ou passez --scan .)" : SBOM_HINT);
            }
            System.exit(1);
        } catch (java.nio.file.AccessDeniedException ex) {
            System.err.println("Erreur : accès refusé : " + ex.getFile());
            System.exit(1);
        } catch (java.nio.charset.MalformedInputException ex) {
            System.err.println("Erreur : fichier illisible, il doit être encodé en UTF-8.");
            System.exit(1);
        } catch (IllegalArgumentException | IllegalStateException | GitHubPullRequest.GitHubException ex) {
            System.err.println("Erreur : " + ex.getMessage());
            System.exit(1);
        }
    }

    /** Where Maven, Gradle and Spring Boot builds write their CycloneDX SBOM, relative to the project folder. */
    static final List<String> SBOM_LOCATIONS = List.of(
            "build/reports/cyclonedx/application.cdx.json", "build/reports/cyclonedx/bom.json", "build/reports/application.cdx.json",
            "build/reports/bom.json", "build/reports/cyclonedx-direct/bom.json",
            "target/classes/META-INF/sbom/application.cdx.json", "target/application.cdx.json", "target/bom.json",
            "bom.json", "sbom.json", "bom.cdx.json", "sbom.cdx.json");

    /** The most recently written SBOM among the usual build locations of a project folder. */
    static java.util.Optional<Path> findSbom(Path project) {
        return SBOM_LOCATIONS.stream().map(project::resolve).filter(Files::isRegularFile)
                .max(java.util.Comparator.comparingLong(p -> {
                    try { return Files.getLastModifiedTime(p).toMillis(); } catch (java.io.IOException ex) { return 0L; }
                }))
                .map(Path::normalize);
    }

    static final String SBOM_HINT = """
            Générez d'abord le SBOM CycloneDX du projet, puis passez son chemin à --scan :
              Maven  : mvn org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom -DoutputFormat=json   → target/bom.json
              Gradle : ajoutez id("org.cyclonedx.bom") version "3.6.1" dans plugins { }, puis ./gradlew cyclonedxBom
                       → build/reports/cyclonedx/bom.json (application.cdx.json avec Spring Boot)
            Ou passez simplement le dossier du projet : --scan . (le SBOM le plus récent est retrouvé)""";

    static void run(String[] args) throws Exception {
        // JSON and messages are always UTF-8, whatever the terminal or CI locale (no "vuln?rabilit?s").
        System.setOut(new java.io.PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out), true, outputCharset()));
        System.setErr(new java.io.PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.err), true, outputCharset()));
        if (args.length > 0 && "--version".equals(args[0])) {
            System.out.println("LegacyGuard " + AppInfo.version());
            return;
        }
        if (args.length > 0 && "init".equals(args[0])) {
            List<String> list = java.util.Arrays.asList(args);
            String dir = args.length > 1 && !args[1].startsWith("--") ? args[1] : ".";
            int modeAt = list.indexOf("--mode");
            String mode = modeAt >= 0 && modeAt + 1 < args.length ? args[modeAt + 1] : "compatible";
            if (!List.of("compatible", "extended").contains(mode)) throw new IllegalArgumentException("--mode : compatible ou extended");
            int code = ProjectInit.execute(Path.of(dir), mode, !list.contains("--offline"), list.contains("--force"), System.out::println);
            if (code != 0) System.exit(code);
            return;
        }
        if (args.length > 0 && "--help".equals(args[0])) {
            System.out.println("Usage: java -jar legacyguard.jar init [PROJECT_DIR] [--mode compatible|extended] [--offline] [--force]");
            System.out.println("  init : generates the CycloneDX SBOM of a Maven or Gradle project (no project file edited), analyses it"
                    + " online, saves it for the web interface and writes PROJECT_DIR/legacyguard.patch.");
            System.out.println("Usage: java ... com.legacyguard.Main [--server PORT] | --scan SBOM|PROJECT_DIR [--online]"
                    + " [--patch-pom pom.xml|PROJECT_DIR [--mode compatible|extended] [--out FILE]]");
            System.out.println("  --patch-pom pom.xml : writes pom.legacyguard.xml next to it.");
            System.out.println("  --patch-pom PROJECT_DIR : reads every build file of a Maven (pom.xml) or Gradle (build.gradle(.kts),"
                    + " settings, gradle.properties, gradle/libs.versions.toml) project and writes PROJECT_DIR/legacyguard.patch,"
                    + " to apply with: git apply legacyguard.patch");
            System.out.println("  --github-pr owner/repo [--branch BASE] [--mode compatible|extended] [--ready] : opens a pull request"
                    + " in the repository (token in LEGACYGUARD_GITHUB_TOKEN; draft unless --ready).");
            return;
        }
        ScanEngine engine = new ScanEngine();
        if (args.length > 0 && "--scan".equals(args[0])) {
            if (args.length < 2) throw new IllegalArgumentException("Missing CycloneDX SBOM file path");
            Path sbom = Path.of(args[1]);
            if (Files.isDirectory(sbom)) {
                // A project folder: the most recent CycloneDX SBOM its build wrote (Maven, Gradle, Spring Boot).
                sbom = findSbom(sbom).orElseThrow(() -> new IllegalArgumentException("Aucun SBOM CycloneDX trouvé dans " + args[1] + "\n" + SBOM_HINT));
                System.err.println("SBOM utilisé : " + sbom);
            }
            String body = Files.readString(sbom, StandardCharsets.UTF_8);
            if (body.getBytes(StandardCharsets.UTF_8).length > 2 * 1024 * 1024) throw new IllegalArgumentException("SBOM exceeds 2 MiB");
            boolean online = java.util.Arrays.asList(args).contains("--online");
            var scan = engine.scan(body, online);
            List<String> list = java.util.Arrays.asList(args);
            int prAt = list.indexOf("--github-pr");
            if (prAt >= 0) {
                // Token only from the environment: never on the command line (shell history, process list).
                if (prAt + 1 >= args.length) throw new IllegalArgumentException("Missing owner/repository after --github-pr");
                String token = System.getenv().getOrDefault("LEGACYGUARD_GITHUB_TOKEN", "");
                if (token.isBlank()) throw new IllegalArgumentException("Set LEGACYGUARD_GITHUB_TOKEN (fine-grained token: Contents and Pull requests, read and write)");
                int branchAt = list.indexOf("--branch"), modeAt = list.indexOf("--mode");
                Map<String,Object> result;
                try {
                    result = new GitHubPullRequest().open(scan, new GitHubPullRequest.Request(args[prAt + 1],
                            branchAt >= 0 && branchAt + 1 < args.length ? args[branchAt + 1] : "",
                            modeAt >= 0 && modeAt + 1 < args.length ? args[modeAt + 1] : "compatible", token, !list.contains("--ready")));
                } catch (GitHubPullRequest.GitHubException ex) {
                    System.err.println("Pull request non créée : " + ex.getMessage());
                    System.exit(2);
                    return;
                }
                for (Object note : (List<?>) result.get("notes")) System.out.println("! " + note);
                if ("ALREADY_OPEN".equals(result.get("status")))
                    System.out.println("La pull request #" + result.get("number") + " (" + result.get("url") + ") propose déjà exactement ces modifications : aucune nouvelle branche créée.");
                else if ("NOTHING_TO_DO".equals(result.get("status")) && Boolean.FALSE.equals(result.get("analysisComplete"))) {
                    System.out.println("Aucune modification automatique sur " + result.get("repository") + " (" + result.get("baseBranch")
                            + ") : aucune branche créée. Analyse incomplète (code de sortie 3) : ce résultat ne vaut pas validation.");
                    System.exit(3);
                }
                else if ("NOTHING_TO_DO".equals(result.get("status")))
                    System.out.println("Rien à corriger sur " + result.get("repository") + " (" + result.get("baseBranch") + ") : aucune branche créée.");
                else System.out.println("Pull request #" + result.get("number") + " ouverte : " + result.get("url") + "\nBranche "
                        + result.get("branch") + " → " + result.get("baseBranch") + ", " + result.get("filesChanged") + " fichier(s) de build modifié(s), "
                        + result.get("changes") + " modification(s). Estimation après fusion : " + result.get("predictedAdvisoriesAfter")
                        + " avis distincts sur " + result.get("distinctAdvisories") + ".");
                return;
            }
            int pomAt = list.indexOf("--patch-pom");
            if (pomAt < 0) {
                System.out.println(Json.stringify(scan.toMap(true)));
                return;
            }
            // Patched copy next to the original pom.xml (never overwritten), diff and changes on stdout.
            if (pomAt + 1 >= args.length) throw new IllegalArgumentException("Missing pom.xml path after --patch-pom");
            Path pom = Path.of(args[pomAt + 1]);
            int modeAt = list.indexOf("--mode"), outAt = list.indexOf("--out");
            String mode = modeAt >= 0 && modeAt + 1 < args.length ? args[modeAt + 1] : "compatible";
            boolean force = list.contains("--force");
            if (Files.isDirectory(pom)) { patchProject(pom, scan, mode, outAt >= 0 && outAt + 1 < args.length ? Path.of(args[outAt + 1]) : null, force); return; }
            if (!pom.getFileName().toString().equals("pom.xml") && GradlePatcher.isGradleFile(pom.getFileName().toString()))
                throw new IllegalArgumentException("Projet Gradle : passez le dossier du projet à --patch-pom (scripts, gradle.properties et catalogue sont lus ensemble)");
            Path out = outAt >= 0 && outAt + 1 < args.length ? Path.of(args[outAt + 1])
                    : pom.toAbsolutePath().resolveSibling("pom.legacyguard.xml");
            if (out.toAbsolutePath().normalize().equals(pom.toAbsolutePath().normalize()))
                throw new IllegalArgumentException("--out must not overwrite the original pom.xml");
            var result = PomPatcher.patch(Files.readString(pom, StandardCharsets.UTF_8), scan, mode);
            requireSameProject(result, scan, force);
            if (((List<?>) result.get("changes")).isEmpty() && String.valueOf(result.get("diff")).isEmpty()) {
                for (Object note : (List<?>) result.get("notes")) System.out.println(note);
                if (Boolean.FALSE.equals(result.get("analysisComplete"))) {
                    System.out.println("Aucun fichier écrit. Analyse incomplète : code de sortie 3.");
                    System.exit(3);
                }
                System.out.println("Aucun fichier écrit : le pom.xml n'a pas besoin d'être modifié.");
                return;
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
            return;
        }
        int port = args.length >= 2 && "--server".equals(args[0]) ? Integer.parseInt(args[1]) : 8080;
        if (port < 0 || port > 65535) throw new IllegalArgumentException("Invalid server port");
        Path dir = AppInfo.dataDir();
        ApiServer server = new ApiServer(port, Path.of("."), dir, engine);
        Runtime.getRuntime().addShutdownHook(new Thread(server::close));
        server.start();
        server.printAccessCodes();
        System.out.println("LegacyGuard " + AppInfo.version() + " running on http://127.0.0.1:" + server.port());
        System.out.println("Data: " + dir);
        System.out.println("Local-only mode. Do NOT expose this service to the public Internet.");
        Thread.currentThread().join();
    }
}