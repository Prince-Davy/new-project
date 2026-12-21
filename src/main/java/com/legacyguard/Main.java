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
    static void patchPom(Path pom, ScanModel.Scan scan, String mode, Path target, boolean force) throws Exception {
        Path out = target != null ? target : pom.toAbsolutePath().resolveSibling("pom.legacyguard.xml");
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
        for (String line : verificationLines(result, false, Launch.windows(), Launch.command("init", pom.toAbsolutePath().normalize().getParent().toString())))
            System.out.println(line);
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
        } catch (Capabilities.Refused ex) {
            // Absent from this distribution or mission: refused before any side effect, with its own exit code.
            System.err.println("Refusé : " + ex.getMessage());
            System.exit(4);
        } catch (IllegalArgumentException | IllegalStateException | PullRequestConnector.ConnectorException ex) {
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

    static void run(String[] raw) throws Exception {
        // JSON and messages are always UTF-8, whatever the terminal or CI locale (no "vuln?rabilit?s").
        System.setOut(ConsoleText.stream(new java.io.FileOutputStream(java.io.FileDescriptor.out), outputCharset()));
        System.setErr(ConsoleText.stream(new java.io.FileOutputStream(java.io.FileDescriptor.err), outputCharset()));
        // Distribution and mission (--profile, LEGACYGUARD_PROFILE): decided once, before anything is read or run,
        // whatever the order of the arguments (a profile selection is never ignored, even with --version).
        final String[] args = Capabilities.select(raw);
        Capabilities capabilities = Capabilities.current();
        if (args.length > 0 && "--version".equals(args[0])) {
            System.out.println("LegacyGuard " + AppInfo.version());
            return;
        }
        if (args.length > 0 && "--capabilities".equals(args[0])) {
            System.out.println(Json.stringify(capabilities.summary()));
            return;
        }
        if (args.length > 0 && "init".equals(args[0])) {
            InitArgs a = InitArgs.parse(args);
            capabilities.require(a.offline() ? Capabilities.Operation.INIT : Capabilities.Operation.INIT_ONLINE);
            if (a.open()) capabilities.require(Capabilities.Operation.SERVE);
            var outcome = ProjectInit.run(a.dir(), a.mode(), !a.offline(), a.force(), a.open(), System.out::println);
            int code = outcome.code();
            // --open: the report this run saved (complete, or incomplete with exit code 3) is the one opened, never another.
            if (a.open() && (code == 0 || code == 3)) {
                if (outcome.scanId() == null)
                    throw new IllegalStateException("le rapport de cette analyse n'a pas pu être enregistré : l'interface n'est pas ouverte, "
                            + "pour ne pas présenter un autre rapport. Vérifiez le dossier des données (" + AppInfo.dataDir() + "), puis relancez init.");
                serveAfterInit(code, outcome.scanId(), System.out::println, Launch::openBrowser);
                Thread.currentThread().join();
            }
            if (code != 0) System.exit(code);
            return;
        }
        if (args.length > 0 && "--help".equals(args[0])) {
            System.out.println(help());
            return;
        }
        ScanEngine engine = new ScanEngine();
        if (args.length > 0 && "--scan".equals(args[0])) {
            // Every operation this command line combines, refused before the SBOM is read, the network used or a file written.
            List<String> requested = java.util.Arrays.asList(args);
            List<Capabilities.Operation> ops = new java.util.ArrayList<>();
            ops.add(requested.contains("--online") ? Capabilities.Operation.SBOM_ANALYSE_ONLINE : Capabilities.Operation.SBOM_INVENTORY);
            if (requested.contains("--github-pr")) ops.add(Capabilities.Operation.GITHUB_PR);
            if (requested.contains("--patch-pom")) ops.add(Capabilities.Operation.PATCH_POM);
            capabilities.require(ops.toArray(Capabilities.Operation[]::new));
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
                    result = Capabilities.current().pullRequestConnector().open(scan, args[prAt + 1],
                            branchAt >= 0 && branchAt + 1 < args.length ? args[branchAt + 1] : "",
                            modeAt >= 0 && modeAt + 1 < args.length ? args[modeAt + 1] : "compatible", token, !list.contains("--ready"));
                } catch (PullRequestConnector.ConnectorException ex) {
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
            patchPom(pom, scan, mode, outAt >= 0 && outAt + 1 < args.length ? Path.of(args[outAt + 1]) : null, force);
            return;
        }
        if (args.length > 0 && "--server".equals(args[0]) && args.length < 2)
            throw new IllegalArgumentException("--server attend un port, par exemple : " + Launch.command("--server", "0"));
        int port = args.length >= 2 && "--server".equals(args[0]) ? Launch.parsePort(args[1]) : 8080;
        capabilities.require(Capabilities.Operation.SERVE);
        Path dir = AppInfo.dataDir();
        ApiServer server = Launch.startServer(port, dir);
        Runtime.getRuntime().addShutdownHook(new Thread(server::close));
        server.printAccessCodes();
        System.out.println(Launch.banner(server, dir));
        Thread.currentThread().join();
    }

    /**
     * After init --open (exit code 0 or 3): starts the local server on a free port, prints the access codes and the
     * address, then opens the browser on that address (never with a code in it) when this machine allows it.
     */
    static ApiServer serveAfterInit(int code, String scanId, java.util.function.Consumer<String> out,
                                    java.util.function.Predicate<java.net.URI> browser) throws java.io.IOException {
        Path dir = AppInfo.dataDir();
        ApiServer server = Launch.startServer(0, dir);
        server.focus(scanId);
        Runtime.getRuntime().addShutdownHook(new Thread(server::close));
        out.accept(server.accessCodes());
        out.accept(Launch.banner(server, dir));
        java.net.URI url = Launch.url(server);
        boolean opened = browser.test(url);
        out.accept((opened ? "Ouverture du navigateur demandée. Si aucune fenêtre ne s'ouvre, ouvrez " + url
                        : "Ouvrez " + url + " dans votre navigateur")
                + " : choisissez le rôle VALIDATEUR et saisissez son code ci-dessus. Le rapport de cette analyse s'affiche après la connexion."
                + (code == 3 ? " Analyse incomplète (code 3) : le rapport ne vaut pas validation." : ""));
        return server;
    }

    /** init arguments in any order: one project folder at most, known options only, checked before anything is run. */
    record InitArgs(Path dir, String mode, boolean offline, boolean force, boolean open) {
        static InitArgs parse(String[] args) {
            String dir = null, mode = "compatible";
            boolean offline = false, force = false, open = false;
            for (int i = 1; i < args.length; i++) {
                String arg = args[i];
                switch (arg) {
                    case "--offline" -> offline = true;
                    case "--force" -> force = true;
                    case "--open" -> open = true;
                    case "--mode" -> {
                        if (i + 1 >= args.length || !List.of("compatible", "extended").contains(args[i + 1]))
                            throw new IllegalArgumentException("--mode attend compatible ou extended.");
                        mode = args[++i];
                    }
                    default -> {
                        if (arg.startsWith("--"))
                            throw new IllegalArgumentException("option inconnue pour init : " + arg
                                    + ". Options : --mode compatible|extended, --offline, --force, --open. Rien n'a été lancé.");
                        if (dir != null)
                            throw new IllegalArgumentException("un seul dossier de projet par init : « " + dir + " » et « " + arg
                                    + " ». Rien n'a été lancé. Mettez le chemin entre guillemets s'il contient des espaces.");
                        dir = arg;
                    }
                }
            }
            return new InitArgs(Path.of(dir == null ? "." : dir), mode, offline, force, open);
        }
    }

    static String help() {
        String init = Launch.command("init");
        return String.join("\n",
                "LegacyGuard " + AppInfo.version() + " : quelles dépendances Java corriger en premier, vers quelle version, dans quels fichiers.",
                "",
                "Analyser un projet Maven ou Gradle (à lancer à sa racine) :",
                "  " + init + " [DOSSIER] [--mode compatible|extended] [--offline] [--force] [--open]",
                "    Génère le SBOM CycloneDX sans modifier le projet, l'analyse en ligne, enregistre le rapport et écrit",
                "    DOSSIER/legacyguard.patch. Codes de sortie : 0, 3 si l'analyse est incomplète sans rien à corriger, 1 en cas d'erreur.",
                "    --open : démarre ensuite l'interface sur un port libre et l'ouvre dans le navigateur (reste ouverte, Ctrl+C pour arrêter).",
                "",
                "Interface web locale (127.0.0.1 uniquement) :",
                "  " + Launch.command("--server", "0") + "     port libre choisi automatiquement",
                "  " + Launch.command("--server", "9090") + "  port précis (sans --server : 8080)",
                "",
                "Autres commandes :",
                "  --scan SBOM|DOSSIER [--online] [--patch-pom pom.xml|DOSSIER [--mode compatible|extended] [--out FICHIER]]",
                "    --patch-pom pom.xml : écrit pom.legacyguard.xml à côté ; --patch-pom DOSSIER : lit tous les fichiers de build Maven",
                "    ou Gradle et écrit DOSSIER/legacyguard.patch, à appliquer avec : git apply legacyguard.patch",
                "  --github-pr propriétaire/dépôt [--branch BASE] [--mode compatible|extended] [--ready] : ouvre une pull request",
                "    (jeton dans LEGACYGUARD_GITHUB_TOKEN ; brouillon sauf --ready).",
                "  --version",
                "",
                "Profils (distribution et mission) :",
                "  --capabilities : distribution, profil de la mission, capacités et modules disponibles (JSON).",
                "  --profile standard|consultation|java-patch (ou LEGACYGUARD_PROFILE) : restreint cette exécution ; ne peut jamais élargir",
                "    la distribution. Une opération absente est refusée avant toute action, code de sortie 4.");
    }
}