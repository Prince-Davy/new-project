package com.legacyguard;

import java.io.IOException;
import java.net.BindException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Predicate;

/**
 * How the person launches LegacyGuard: the exact command to copy (real jar path, quoted for the current shell), a free
 * local port, and the browser. The server itself always listens on 127.0.0.1 only (ApiServer).
 */
final class Launch {
    private Launch() {}

    static final String LOOPBACK = "127.0.0.1";

    static boolean windows() { return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows"); }

    /** The running jar, or the compiled classes folder when LegacyGuard runs from sources. */
    static Optional<Path> codeLocation() {
        try {
            var source = Launch.class.getProtectionDomain().getCodeSource();
            if (source == null) return Optional.empty();
            // toURI() decodes %20: a folder such as "C:\Program Files" must come back with its spaces.
            return Optional.of(Path.of(source.getLocation().toURI()).toAbsolutePath().normalize());
        } catch (Exception ex) {
            return Optional.empty();
        }
    }

    /** The command that launches this very copy of LegacyGuard with the given arguments, ready to paste. */
    static String command(String... args) { return command(codeLocation().orElse(null), windows(), args); }

    static String command(Path location, boolean windows, String... args) {
        StringBuilder b = new StringBuilder("java ");
        if (location != null && location.getFileName() != null && location.getFileName().toString().endsWith(".jar"))
            b.append("-jar ").append(quote(location.toString(), windows));
        else if (location != null)
            b.append("-cp ").append(quote(location.toString(), windows)).append(" com.legacyguard.Main");
        else
            b.append("-jar legacyguard-").append(AppInfo.version()).append(".jar");
        for (String arg : args) b.append(' ').append(quote(arg, windows));
        return b.toString();
    }

    /**
     * Quotes a word for PowerShell (and cmd) on Windows, or for bash and zsh elsewhere: unquoted when it holds only
     * safe characters, double quotes otherwise, single quotes when double quotes would expand something ($, `, ...).
     */
    static String quote(String word, boolean windows) {
        if (word.matches(windows ? "[A-Za-z0-9_./:=+\\\\-]+" : "[A-Za-z0-9_./:=+-]+")) return word;
        if (windows) {
            return word.matches("[^\"$`]*") ? "\"" + word + "\"" : "'" + word.replace("'", "''") + "'";
        }
        return word.matches("[^\"$`\\\\!]*") ? "\"" + word + "\"" : "'" + word.replace("'", "'\\''") + "'";
    }

    static int parsePort(String raw) {
        try {
            int port = Integer.parseInt(raw.trim());
            if (port >= 0 && port <= 65535) return port;
        } catch (NumberFormatException ignored) { /* reported below */ }
        throw new IllegalArgumentException("port invalide : « " + raw + " ». Indiquez un nombre entre 1 et 65535, ou 0 pour laisser "
                + "LegacyGuard choisir un port libre : " + command("--server", "0"));
    }

    /** A port that was free on 127.0.0.1 a moment ago: a suggestion only, another program may take it meanwhile. */
    static int freePort() throws IOException {
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getByName(LOOPBACK))) {
            return probe.getLocalPort();
        }
    }

    /** Starts the local server; a port already taken (or reserved by the system) becomes one sentence with a free port. */
    static ApiServer startServer(int port, Path data) throws IOException {
        ApiServer server;
        try {
            server = new ApiServer(port, Path.of("."), data, new ScanEngine());
        } catch (BindException ex) {
            int free = freePort();
            throw new IllegalStateException("le port " + port + " n'est pas disponible sur " + LOOPBACK
                    + " (déjà utilisé, par exemple par une autre fenêtre LegacyGuard, ou réservé par le système). Port libre proposé : "
                    + free + ". Relancez :\n  " + command("--server", String.valueOf(free))
                    + "\nou laissez LegacyGuard choisir un port libre :\n  " + command("--server", "0"));
        }
        server.start();
        return server;
    }

    /** The lines printed when the server is ready: codes, address, data folder. Never a code in the address. */
    static String banner(ApiServer server, Path data) {
        return "LegacyGuard " + AppInfo.version() + " démarré : " + url(server) + "\n"
                + "Données : " + data + "\n"
                + "Accès local uniquement (" + LOOPBACK + ") : ne jamais exposer ce service sur le réseau. Ctrl+C pour arrêter.";
    }

    static URI url(ApiServer server) { return URI.create("http://" + LOOPBACK + ":" + server.port() + "/"); }

    /**
     * Opens the address in the default browser when this machine has one: Windows, macOS, or Linux with a graphical
     * session. LEGACYGUARD_NO_BROWSER=1 turns it off. Returns false when nothing was opened (the address is printed).
     */
    static boolean openBrowser(URI uri) {
        if (!"http".equals(uri.getScheme()) || !LOOPBACK.equals(uri.getHost()) || uri.getRawQuery() != null)
            throw new IllegalArgumentException("only the local address, without parameters, is opened");
        if ("1".equals(System.getenv("LEGACYGUARD_NO_BROWSER"))) return false;
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        try {
            if (os.startsWith("windows")) return start("rundll32", "url.dll,FileProtocolHandler", uri.toString());
            if (os.contains("mac")) return start("open", uri.toString());
            boolean graphical = !System.getenv().getOrDefault("DISPLAY", "").isBlank()
                    || !System.getenv().getOrDefault("WAYLAND_DISPLAY", "").isBlank();
            return graphical && onPath("xdg-open") && start("xdg-open", uri.toString());
        } catch (IOException ex) {
            return false;
        }
    }

    private static boolean start(String... command) throws IOException {
        new ProcessBuilder(command).redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD).start();
        return true;
    }

    private static boolean onPath(String program) {
        Predicate<Path> runnable = p -> Files.isRegularFile(p) && Files.isExecutable(p);
        for (String dir : System.getenv().getOrDefault("PATH", "").split(java.io.File.pathSeparator))
            if (!dir.isBlank() && runnable.test(Path.of(dir, program))) return true;
        return false;
    }
}
