package com.legacyguard;

import java.util.List;
import java.util.Map;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class Main {
    private Main() {}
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
            Capabilities.Operation op = a.offline() ? Capabilities.Operation.INIT : Capabilities.Operation.INIT_ONLINE;
            capabilities.require(op);
            if (a.open()) capabilities.require(Capabilities.Operation.SERVE);
            // Module java-build, loaded by name only now that init is allowed here (absent from a consultation JAR).
            int code = Modules.init(capabilities, op).run(a.dir(), a.mode(), !a.offline(), a.force(), a.open(), System.out::println);
            if (code != 0) System.exit(code);
            return;
        }
        if (args.length > 0 && "--help".equals(args[0])) {
            System.out.println(help());
            return;
        }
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
            // Offline: the core inventory, whatever the distribution. Online: module java-analysis, loaded by name.
            Modules.Analyzer engine = online ? Modules.analyzer(capabilities) : new SbomInventory();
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
            int code = Modules.patches(capabilities, Capabilities.Operation.PATCH_POM)
                    .write(pom, scan, mode, outAt >= 0 && outAt + 1 < args.length ? Path.of(args[outAt + 1]) : null, force);
            if (code != 0) System.exit(code);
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