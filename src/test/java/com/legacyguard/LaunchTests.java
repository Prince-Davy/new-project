package com.legacyguard;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** 2.3.1: installation and launch — version, copyable commands, busy ports, init --open, no stale version in messages. */
public final class LaunchTests {
    private static void ok(boolean value, String message) { if (!value) throw new AssertionError(message); }

    /** 1. The console codes banner gives the running version, never a hard-coded V1.2. */
    static void accessCodesVersion() {
        String help = new LocalAccess().consoleHelp();
        ok(help.contains("LegacyGuard " + AppInfo.version() + " :") && !help.contains("V1.2"), help);
        ok(help.contains("VALIDATEUR : ") && help.contains("ne pas partager le terminal"), help);
    }

    /** 2. The command to copy names the real jar, quoted for PowerShell or bash/zsh, spaces and special characters included. */
    static void commands() {
        ok(Launch.command(Path.of("C:\\Program Files\\LegacyGuard\\legacyguard-2.3.1.jar"), true, "--server", "0")
                .equals("java -jar \"C:\\Program Files\\LegacyGuard\\legacyguard-2.3.1.jar\" --server 0"), "Windows path with spaces");
        ok(Launch.command(Path.of("C:\\outils\\legacyguard-2.3.1.jar"), true, "init")
                .equals("java -jar C:\\outils\\legacyguard-2.3.1.jar init"), "Windows path without spaces stays unquoted");
        ok(Launch.command(Path.of("C:\\Users\\a$b\\l g.jar"), true).equals("java -jar 'C:\\Users\\a$b\\l g.jar'"),
                "PowerShell: $ would expand inside double quotes");
        ok(Launch.quote("it's $x", true).equals("'it''s $x'"), "PowerShell single quote doubled");
        ok(Launch.command(Path.of("/home/davy/Mes outils/legacyguard-2.3.1.jar"), false, "--server", "0")
                .equals("java -jar \"/home/davy/Mes outils/legacyguard-2.3.1.jar\" --server 0"), "POSIX path with spaces");
        ok(Launch.command(Path.of("/opt/a$b/it's.jar"), false).equals("java -jar '/opt/a$b/it'\\''s.jar'"), "POSIX: $ and ' quoted safely");
        ok(Launch.command(Path.of("/opt/lg/build/classes"), false, "--scan", "target/bom.json")
                .equals("java -cp /opt/lg/build/classes com.legacyguard.Main --scan target/bom.json"), "from sources: -cp + main class");
        ok(Launch.command(null, false, "init").equals("java -jar legacyguard-" + AppInfo.version() + ".jar init"), "unknown location");
        // The running copy: an absolute, existing location, decoded (no %20 in a path with spaces).
        Path here = Launch.codeLocation().orElseThrow();
        ok(here.isAbsolute() && Files.exists(here) && !here.toString().contains("%20"), "code location " + here);
        ok(Launch.command("init").contains(Launch.quote(here.toString(), Launch.windows())), Launch.command("init"));
    }

    /** 3. Ports: invalid value, busy port with a free suggestion, and always 127.0.0.1. */
    static void ports(Path data) throws Exception {
        ok(Launch.parsePort("0") == 0 && Launch.parsePort("65535") == 65535 && Launch.parsePort(" 9090 ") == 9090, "valid ports");
        for (String bad : List.of("abc", "-1", "65536", "")) {
            try {
                Launch.parsePort(bad);
                throw new AssertionError("accepted port " + bad);
            } catch (IllegalArgumentException ex) {
                ok(ex.getMessage().startsWith("port invalide") && ex.getMessage().contains("--server 0"), ex.getMessage());
            }
        }
        try (ServerSocket busy = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            int port = busy.getLocalPort();
            try {
                Launch.startServer(port, data).close();
                throw new AssertionError("started on a busy port");
            } catch (IllegalStateException ex) {
                String m = ex.getMessage();
                Matcher free = Pattern.compile("Port libre proposé : (\\d+)\\.").matcher(m);
                ok(m.startsWith("le port " + port + " n'est pas disponible sur 127.0.0.1") && free.find(), m);
                int suggested = Integer.parseInt(free.group(1));
                ok(suggested != port && suggested > 0, "suggested " + suggested);
                ok(m.contains(Launch.command("--server", String.valueOf(suggested))) && m.contains(Launch.command("--server", "0")), m);
                ok(!m.contains("Exception") && !m.contains("Address already in use"), "no Java jargon: " + m);
                // The suggestion really works.
                ApiServer server = Launch.startServer(suggested, data);
                ok(server.port() == suggested, "suggested port usable");
                server.close();
            }
        }
        ApiServer server = Launch.startServer(0, data);
        try {
            ok(server.port() > 0 && server.address().getAddress().getHostAddress().equals("127.0.0.1"), "bound to " + server.address());
            String banner = Launch.banner(server, data);
            ok(banner.contains("LegacyGuard " + AppInfo.version() + " démarré : http://127.0.0.1:" + server.port() + "/")
                    && banner.contains("Données : " + data) && banner.contains("Accès local uniquement"), banner);
            ok(!banner.contains(server.localCodeForTests(LocalAccess.Role.REVIEWER)), "no code in the banner");
        } finally {
            server.close();
        }
    }

    /** 4. init --open: free port, codes printed, browser opened on the bare local address (never a code in it). */
    static void openAfterInit() throws Exception {
        for (int code : new int[] {0, 3}) {
            List<String> said = new ArrayList<>();
            List<URI> opened = new ArrayList<>();
            ApiServer server = InitCommand.serveAfterInit(code, "scan-" + code, said::add, uri -> opened.add(uri));
            try {
                String text = String.join("\n", said);
                ok(opened.size() == 1, "browser asked once");
                URI uri = opened.get(0);
                ok(uri.equals(URI.create("http://127.0.0.1:" + server.port() + "/")) && uri.getRawQuery() == null
                        && uri.getRawFragment() == null, "bare local address: " + uri);
                for (LocalAccess.Role role : LocalAccess.Role.values())
                    ok(!uri.toString().contains(server.localCodeForTests(role)) && text.contains(server.localCodeForTests(role)),
                            "codes printed in the terminal, never in the address");
                ok(text.contains("Ouverture du navigateur demandée. Si aucune fenêtre ne s'ouvre, ouvrez " + uri) && text.contains("VALIDATEUR")
                        && !text.contains("Navigateur ouvert"), text);
                ok(code == 3 == text.contains("Analyse incomplète (code 3)"), "code " + code + ": " + text);
                var response = HttpClient.newBuilder().proxy(java.net.ProxySelector.of(null)).build()
                        .send(HttpRequest.newBuilder(uri.resolve("/api/v1/health")).build(), HttpResponse.BodyHandlers.ofString());
                ok(response.statusCode() == 200 && response.body().contains("localhost-only"), "server answers: " + response.body());
            } finally {
                server.close();
            }
        }
        List<String> said = new ArrayList<>();
        ApiServer server = InitCommand.serveAfterInit(0, "scan-x", said::add, uri -> false);
        server.close();
        ok(String.join("\n", said).contains("Ouvrez http://127.0.0.1:" + server.port() + "/ dans votre navigateur"), "no browser: address printed");
        for (String refused : List.of("http://127.0.0.1:8080/?code=abc", "http://example.com/", "file:///etc/passwd")) {
            try {
                InitCommand.openBrowser(URI.create(refused));
                throw new AssertionError("opened " + refused);
            } catch (IllegalArgumentException expected) { /* only the bare local address */ }
        }
        String help = Main.help();
        ok(help.contains("--open") && help.contains(Launch.command("--server", "0")) && help.contains("LegacyGuard " + AppInfo.version())
                && !help.contains("Usage:") && !help.contains("legacyguard.jar "), help);
    }

    /** Contre-audit 1: init arguments in any order, one project folder, unknown options refused before anything runs. */
    static void initArguments() {
        record Case(String line, String dir, String mode, boolean offline, boolean force, boolean open) {}
        for (Case c : List.of(
                new Case("init", ".", "compatible", false, false, false),
                new Case("init --open|C:\\Projet B|--offline", "C:\\Projet B", "compatible", true, false, true),
                new Case("init|/tmp/Projet B|--open", "/tmp/Projet B", "compatible", false, false, true),
                new Case("init|--mode|extended|proj|--force", "proj", "extended", false, true, false),
                new Case("init|--offline|--mode|compatible|--open|proj", "proj", "compatible", true, false, true))) {
            Main.InitArgs a = Main.InitArgs.parse(c.line().replace("init --open|", "init|--open|").split("\\|"));
            ok(a.dir().equals(Path.of(c.dir())) && a.mode().equals(c.mode()) && a.offline() == c.offline() && a.force() == c.force()
                    && a.open() == c.open(), c.line() + " -> " + a);
        }
        for (String[] bad : List.of(new String[] {"init", "A", "B"}, new String[] {"init", "--opne"}, new String[] {"init", "--mode"},
                new String[] {"init", "--mode", "fast", "A"}, new String[] {"init", "Projet", "B", "--open"})) {
            try {
                Main.InitArgs.parse(bad);
                throw new AssertionError("accepted " + String.join(" ", bad));
            } catch (IllegalArgumentException ex) {
                ok(!ex.getMessage().isBlank(), String.join(" ", bad));
            }
        }
    }

    /** Contre-audit 3: a launcher that fails at once is not reported as an opened browser. */
    static void browserLauncher() throws Exception {
        URI uri = URI.create("http://127.0.0.1:4321/");
        Path bin = Files.createTempDirectory("lg-xdg");
        Path xdg = bin.resolve("xdg-open");
        Files.writeString(xdg, "#!/bin/sh\nexit 1\n");
        xdg.toFile().setExecutable(true);
        java.util.Map<String,String> env = java.util.Map.of("PATH", bin.toString(), "DISPLAY", ":0");
        if (!Launch.windows()) {
            ok(!InitCommand.openBrowser(uri, "Linux", env), "launcher failing with exit 1: not opened");
            Files.writeString(xdg, "#!/bin/sh\nexit 0\n");
            ok(InitCommand.openBrowser(uri, "Linux", env), "launcher accepted the address: asked");
            Files.writeString(xdg, "#!/bin/sh\nsleep 5\n");
            ok(InitCommand.openBrowser(uri, "Linux", env), "launcher still running after 2 s: asked");
        }
        ok(!InitCommand.openBrowser(uri, "Linux", java.util.Map.of("PATH", bin.toString())), "no graphical session: nothing launched");
        ok(!InitCommand.openBrowser(uri, "Linux", java.util.Map.of("PATH", "/nonexistent", "DISPLAY", ":0")), "no xdg-open: nothing launched");
        ok(!InitCommand.openBrowser(uri, "Windows 11", java.util.Map.of("LEGACYGUARD_NO_BROWSER", "1")), "LEGACYGUARD_NO_BROWSER=1");
        try {
            InitCommand.openBrowser(URI.create("http://127.0.0.1:4321/#scan"), "Linux", env);
            throw new AssertionError("opened an address with a fragment");
        } catch (IllegalArgumentException expected) { /* bare address only */ }
    }

    /** Contre-audit 2: the server hands the report id of the run to the signed-in page only, never in the address. */
    static void launchReport(Path data) throws Exception {
        ApiServer server = InitCommand.serveAfterInit(0, "rapport-B", s -> {}, uri -> false);
        try {
            String base = "http://127.0.0.1:" + server.port();
            HttpClient client = HttpClient.newBuilder().proxy(java.net.ProxySelector.of(null)).build();
            var anonymous = client.send(HttpRequest.newBuilder(URI.create(base + "/api/v1/session")).build(), HttpResponse.BodyHandlers.ofString());
            ok(anonymous.statusCode() == 401 && !anonymous.body().contains("rapport-B"), "not given before sign-in: " + anonymous.body());
            var login = client.send(HttpRequest.newBuilder(URI.create(base + "/api/v1/session"))
                    .header("Content-Type", "application/json").header("Origin", base)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"role\":\"REVIEWER\",\"code\":\""
                            + server.localCodeForTests(LocalAccess.Role.REVIEWER) + "\"}")).build(), HttpResponse.BodyHandlers.ofString());
            ok(login.statusCode() == 200 && login.body().contains("\"launchScan\":\"rapport-B\""), login.body());
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
            var again = client.send(HttpRequest.newBuilder(URI.create(base + "/api/v1/session")).header("Cookie", cookie).build(),
                    HttpResponse.BodyHandlers.ofString());
            ok(again.statusCode() == 200 && again.body().contains("\"launchScan\":\"rapport-B\""), again.body());
        } finally {
            server.close();
        }
        ApiServer plain = Launch.startServer(0, data);
        try {
            String base = "http://127.0.0.1:" + plain.port();
            var login = HttpClient.newBuilder().proxy(java.net.ProxySelector.of(null)).build().send(HttpRequest.newBuilder(URI.create(base + "/api/v1/session"))
                    .header("Content-Type", "application/json").header("Origin", base)
                    .POST(HttpRequest.BodyPublishers.ofString("{\"role\":\"VIEWER\",\"code\":\""
                            + plain.localCodeForTests(LocalAccess.Role.VIEWER) + "\"}")).build(), HttpResponse.BodyHandlers.ofString());
            ok(login.statusCode() == 200 && !login.body().contains("launchScan"), "plain --server: no launch report " + login.body());
        } finally {
            plain.close();
        }
    }

    /** 5. No stale version (« V1.2 », « V1.4 »...), jar name or fixed port in what people read: Java strings and web screens. */
    static void noStaleVersions() throws IOException {
        Pattern stale = Pattern.compile("\\bV\\d+\\.\\d+|legacyguard\\.jar|127\\.0\\.0\\.1:8080|localhost:8080");
        Pattern literal = Pattern.compile("\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*'|`[^`]*`");
        List<String> found = new ArrayList<>();
        List<Path> files = new ArrayList<>();
        try (Stream<Path> java = Files.walk(Path.of("src/main/java"))) { java.filter(p -> p.toString().endsWith(".java")).forEach(files::add); }
        try (Stream<Path> web = Files.list(Path.of("web"))) {
            web.filter(p -> p.toString().matches(".*\\.(js|html)$") && !p.toString().endsWith(".test.cjs")).forEach(files::add);
        }
        for (Path file : files) {
            int n = 0;
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                n++;
                String code = line.strip();
                if (code.startsWith("//") || code.startsWith("*") || code.startsWith("/*")) continue;
                String text = file.toString().endsWith(".html") ? line : "";
                Matcher m = literal.matcher(line);
                while (m.find()) text += " " + m.group();
                if (stale.matcher(text).find()) found.add(file + ":" + n + ": " + code);
            }
        }
        ok(found.isEmpty(), "hard-coded version, jar name or port in user-facing text:\n" + String.join("\n", found));
    }

    public static void main(String[] args) throws Exception {
        Path data = Files.createTempDirectory("lg-launch").resolve("scans");
        accessCodesVersion();
        commands();
        ports(data);
        openAfterInit();
        initArguments();
        browserLauncher();
        launchReport(data);
        noStaleVersions();
        System.out.println("PASS: launch (version, copyable commands with spaces, busy port with free suggestion, 127.0.0.1 only, init --open, no stale version)");
    }
}
