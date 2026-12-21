package com.legacyguard;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Predicate;

/**
 * Module java-build (3.0, lot 1B): init, which runs the project's own Maven or Gradle wrapper to produce its SBOM, then
 * analyses it, saves the report and writes the patch; and init --open, which serves that report and asks the browser
 * to open it. Moved out of Main and Launch so that the core never starts a process.
 */
public final class InitCommand implements Modules.Init {
    public InitCommand() {}

    @Override public int run(Path dir, String mode, boolean online, boolean force, boolean open, Consumer<String> out) throws Exception {
        var outcome = ProjectInit.run(dir, mode, online, force, open, out);
        int code = outcome.code();
        // --open: the report this run saved (complete, or incomplete with exit code 3) is the one opened, never another.
        if (open && (code == 0 || code == 3)) {
            if (outcome.scanId() == null)
                throw new IllegalStateException("le rapport de cette analyse n'a pas pu être enregistré : l'interface n'est pas ouverte, "
                        + "pour ne pas présenter un autre rapport. Vérifiez le dossier des données (" + AppInfo.dataDir() + "), puis relancez init.");
            serveAfterInit(code, outcome.scanId(), out, InitCommand::openBrowser);
            Thread.currentThread().join();
        }
        return code;
    }

    /**
     * After init --open (exit code 0 or 3): starts the local server on a free port, prints the access codes and the
     * address, then opens the browser on that address (never with a code in it) when this machine allows it.
     */
    static ApiServer serveAfterInit(int code, String scanId, Consumer<String> out,
                                    Predicate<URI> browser) throws java.io.IOException {
        Path dir = AppInfo.dataDir();
        ApiServer server = Launch.startServer(0, dir);
        server.focus(scanId);
        Runtime.getRuntime().addShutdownHook(new Thread(server::close));
        out.accept(server.accessCodes());
        out.accept(Launch.banner(server, dir));
        URI url = Launch.url(server);
        boolean opened = browser.test(url);
        out.accept((opened ? "Ouverture du navigateur demandée. Si aucune fenêtre ne s'ouvre, ouvrez " + url
                        : "Ouvrez " + url + " dans votre navigateur")
                + " : choisissez le rôle VALIDATEUR et saisissez son code ci-dessus. Le rapport de cette analyse s'affiche après la connexion."
                + (code == 3 ? " Analyse incomplète (code 3) : le rapport ne vaut pas validation." : ""));
        return server;
    }

    /**
     * Asks the default browser to open the address when this machine has one: Windows, macOS, or Linux with a graphical
     * session. LEGACYGUARD_NO_BROWSER=1 turns it off. True means « asked »: the launcher started and did not fail at once;
     * nobody can know whether a window really appeared, so the address is always printed with it.
     */
    static boolean openBrowser(URI uri) {
        return openBrowser(uri, System.getProperty("os.name", ""), System.getenv());
    }

    static boolean openBrowser(URI uri, String osName, java.util.Map<String,String> env) {
        if (!"http".equals(uri.getScheme()) || !Launch.LOOPBACK.equals(uri.getHost()) || uri.getRawQuery() != null || uri.getRawFragment() != null)
            throw new IllegalArgumentException("only the local address, without parameters, is opened");
        if ("1".equals(env.get("LEGACYGUARD_NO_BROWSER"))) return false;
        String os = osName.toLowerCase(Locale.ROOT);
        try {
            if (os.startsWith("windows")) return launched("rundll32", "url.dll,FileProtocolHandler", uri.toString());
            if (os.contains("mac")) return launched("open", uri.toString());
            boolean graphical = !env.getOrDefault("DISPLAY", "").isBlank() || !env.getOrDefault("WAYLAND_DISPLAY", "").isBlank();
            Optional<Path> xdg = onPath("xdg-open", env.getOrDefault("PATH", ""));
            return graphical && xdg.isPresent() && launched(xdg.get().toString(), uri.toString());
        } catch (IOException ex) {
            return false;
        }
    }

    /** Started, and not failed within 2 s (launchers hand the address over and exit 0, or fail at once). */
    private static boolean launched(String... command) throws IOException {
        Process process = new ProcessBuilder(command).redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            return !process.waitFor(2, java.util.concurrent.TimeUnit.SECONDS) || process.exitValue() == 0;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return true;
        }
    }

    private static Optional<Path> onPath(String program, String path) {
        Predicate<Path> runnable = p -> Files.isRegularFile(p) && Files.isExecutable(p);
        for (String dir : path.split(java.io.File.pathSeparator))
            if (!dir.isBlank() && runnable.test(Path.of(dir, program))) return Optional.of(Path.of(dir, program));
        return Optional.empty();
    }
}
