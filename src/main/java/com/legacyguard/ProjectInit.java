package com.legacyguard;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code legacyguard init}: one command from a project folder to a patch. It recognises Maven or Gradle, generates the
 * CycloneDX SBOM without editing the project (Maven: plugin called by its coordinates; Gradle: plugin added by an init
 * script for this run only), analyses it online, saves the analysis for the web interface and writes legacyguard.patch.
 * Every expected blocker (invalid JAVA_HOME, Gradle download too slow or locked by the IDE, missing JDK toolchain,
 * Gradle too old for this Java, Maven absent, unreachable repository) is explained in one sentence with the fix.
 */
final class ProjectInit {
    private ProjectInit() {}

    static final String MAVEN_PLUGIN = "org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom";
    static final Duration BUILD_TIMEOUT = Duration.ofMinutes(30);

    enum Kind { MAVEN, GRADLE }

    /** The build tool to run: the project's wrapper when it has one, otherwise the tool on the PATH. */
    record Tool(Kind kind, Path executable, boolean wrapper, String label) {}

    static Optional<Kind> kind(Path dir) {
        if (Files.isRegularFile(dir.resolve("pom.xml"))) return Optional.of(Kind.MAVEN);
        for (String f : List.of("settings.gradle.kts", "settings.gradle", "build.gradle.kts", "build.gradle"))
            if (Files.isRegularFile(dir.resolve(f))) return Optional.of(Kind.GRADLE);
        return Optional.empty();
    }

    static Tool tool(Path dir, Kind kind, boolean windows, Function<String,Optional<Path>> onPath) {
        String wrapper = kind == Kind.MAVEN ? (windows ? "mvnw.cmd" : "mvnw") : (windows ? "gradlew.bat" : "gradlew");
        Path w = dir.resolve(wrapper);
        if (Files.isRegularFile(w)) return new Tool(kind, w.toAbsolutePath(), true, wrapper);
        String name = kind == Kind.MAVEN ? "mvn" : "gradle";
        for (String candidate : windows ? List.of(name + ".cmd", name + ".bat", name + ".exe") : List.of(name)) {
            var found = onPath.apply(candidate);
            if (found.isPresent()) return new Tool(kind, found.get(), false, name);
        }
        throw new IllegalArgumentException(kind == Kind.MAVEN
                ? "Projet Maven sans script mvnw et Maven introuvable sur ce PC. Installez Maven (https://maven.apache.org/download.cgi) "
                    + "et ajoutez son dossier bin au PATH, ou générez le SBOM depuis l'IDE (panneau Maven, commande « " + MAVEN_PLUGIN
                    + " -DoutputFormat=json », dans " + dir.toAbsolutePath().normalize() + "), puis lancez : "
                    + Launch.command("--scan", dir.toAbsolutePath().normalize().toString(), "--online", "--patch-pom", dir.toAbsolutePath().normalize().toString())
                : "Projet Gradle sans script gradlew et Gradle introuvable sur ce PC. Ajoutez le wrapper (gradle wrapper) ou installez Gradle, "
                    + "puis relancez init.");
    }

    static Optional<Path> onPath(String name) {
        for (String dir : System.getenv().getOrDefault("PATH", "").split(java.io.File.pathSeparator)) {
            if (dir.isBlank()) continue;
            try {
                Path p = Path.of(dir.trim().replace("\"", ""), name);
                if (Files.isRegularFile(p) && Files.isExecutable(p)) return Optional.of(p);
            } catch (RuntimeException ignored) { /* invalid PATH entry */ }
        }
        return Optional.empty();
    }

    // ---------------------------------------------------------------- Gradle: plugin version and init script

    /** Gradle version from the wrapper's distributionUrl (gradle-8.14.3-bin.zip → 8.14.3), empty when unknown. */
    static String gradleVersion(String distributionUrl) {
        Matcher m = Pattern.compile("gradle-(\\d+(?:\\.\\d+){1,2})(?:-[a-z0-9-]+)?-(?:bin|all)\\.zip").matcher(distributionUrl == null ? "" : distributionUrl);
        return m.find() ? m.group(1) : "";
    }

    /** CycloneDX Gradle plugin line that runs on this Gradle: 3.x from 8.4, 2.x for 8.0–8.3, 1.x before 8.0. */
    static String cycloneDxPluginVersion(String gradleVersion) {
        if (gradleVersion.isBlank()) return "3.6.1";
        if (MavenVersion.compare(gradleVersion, "8.4") >= 0) return "3.6.1";
        if (MavenVersion.compare(gradleVersion, "8.0") >= 0) return "2.4.1";
        return "1.10.0";
    }

    /**
     * Init script for one run. It always forces the CycloneDX tasks to run (never « up to date »), so the SBOM analysed
     * is the one this run wrote, never an older file. When the project does not declare the plugin, it also applies it to
     * the root project (the root aggregates subprojects), with placeholder group/version that older plugin lines require.
     */
    static String initScript(String pluginVersion, boolean applyPlugin) {
        String rerun = """
                allprojects {
                    tasks.matching { it.name.startsWith('cyclonedx') }.all { outputs.upToDateWhen { false } }
                }
                """;
        if (!applyPlugin) return "// Added by LegacyGuard for one run: SBOM always regenerated.\n" + rerun;
        String pluginClass = pluginVersion.startsWith("3.") ? "org.cyclonedx.gradle.CyclonedxPlugin" : "org.cyclonedx.gradle.CycloneDxPlugin";
        return """
                // Added by LegacyGuard for one run: generates the CycloneDX SBOM without editing the project.
                initscript {
                    repositories { gradlePluginPortal() }
                    dependencies { classpath "org.cyclonedx:cyclonedx-gradle-plugin:%s" }
                }
                gradle.rootProject {
                    // Older plugin lines refuse a root project without group or version: placeholders for this run only.
                    if (!project.group?.toString()) project.group = 'legacyguard.local'
                    if (!project.version || project.version.toString() == 'unspecified') project.version = '0.0.0-legacyguard'
                    apply plugin: %s
                }
                """.formatted(pluginVersion, pluginClass) + rerun;
    }

    /** The project already applies the plugin itself (adding it again would clash). */
    static boolean declaresCycloneDx(List<ProjectPatcher.PomFile> files) {
        return files.stream().filter(f -> ProjectPatcher.isBuildFile(f.path())).anyMatch(f -> f.text().contains("org.cyclonedx.bom") || f.text().contains("cyclonedx-gradle-plugin")
                || f.text().contains("libs.plugins.cyclonedx"));
    }

    /** Where to read the detailed report: the exact command of this jar on a free port, or nothing to do with --open. */
    static String reportHint(boolean open) {
        return open ? "L'interface web s'ouvre à la fin de l'analyse."
                : "Rapport détaillé dans l'interface web : " + Launch.command("--server", "0")
                  + " puis ouvrez l'adresse affichée (ou relancez init avec --open).";
    }

    static List<String> gradleArgs(String initScript, boolean offline) {
        List<String> args = new ArrayList<>(List.of("--console=plain"));
        if (offline) args.add("--offline");
        if (initScript != null) args.addAll(List.of("--init-script", initScript));
        args.add("cyclonedxBom");
        return args;
    }

    /** The project's own SBOM by absolute path: launched from another folder, a relative path would analyse that folder's. */
    static String offlineMaven(Path project) {
        return "Mode hors ligne impossible pour un projet Maven : le plugin CycloneDX Maven exige le mode en ligne "
            + "(« Goal requires online mode »), et le wrapper Maven pourrait télécharger sa distribution. Rien n'a été lancé. Sans réseau "
            + "pendant l'analyse : générez le SBOM une fois en ligne (mvn " + MAVEN_PLUGIN + " -DoutputFormat=json, dans " + project + "), puis "
            + Launch.command("--scan", project.toAbsolutePath().normalize().resolve("target").resolve("bom.json").toString())
            + " (analyse locale, rien n'est envoyé).";
    }

    static List<String> mavenArgs(boolean offline) {
        List<String> args = new ArrayList<>(List.of("-B"));
        if (offline) args.add("-o");
        args.addAll(List.of(MAVEN_PLUGIN, "-DoutputFormat=json", "-DoutputName=bom"));
        return args;
    }

    /**
     * Command line, through cmd.exe on Windows (wrappers are .bat/.cmd scripts). The wrapper is called by its relative name
     * from the project folder and the init script lives under the project's .gradle folder: no path with spaces reaches
     * cmd.exe, whose quote handling would otherwise break on « C:\Users\Jean Dupont\… ».
     */
    static List<String> command(Tool tool, List<String> args, boolean windows) {
        List<String> cmd = new ArrayList<>();
        if (windows) cmd.addAll(List.of("cmd.exe", "/c"));
        cmd.add(tool.wrapper() ? (windows ? tool.label() : "./" + tool.label()) : tool.executable().toString());
        cmd.addAll(args);
        return cmd;
    }

    // ---------------------------------------------------------------- Gradle wrapper distribution (resumable download)

    /** Where the Gradle wrapper keeps its distribution, as computed by the wrapper itself (md5 of the URL in base 36). */
    record WrapperDistribution(URI url, String sha256, Path zip, Path marker) {}

    static String distributionHash(String url) {
        try {
            return new BigInteger(1, MessageDigest.getInstance("MD5").digest(url.getBytes(StandardCharsets.UTF_8))).toString(36);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    static Optional<WrapperDistribution> wrapperDistribution(Path project, Path gradleUserHome) throws IOException {
        Path props = project.resolve("gradle/wrapper/gradle-wrapper.properties");
        if (!Files.isRegularFile(props)) return Optional.empty();
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(props)) { p.load(in); }
        String url = p.getProperty("distributionUrl", "").trim();
        if (!url.startsWith("https://") && !url.startsWith("http://")) return Optional.empty();
        String zipName = url.substring(url.lastIndexOf('/') + 1);
        if (!zipName.endsWith(".zip")) return Optional.empty();
        String distName = zipName.substring(0, zipName.length() - 4), hash = distributionHash(url);
        Path distBase = "PROJECT".equals(p.getProperty("distributionBase", "GRADLE_USER_HOME")) ? project : gradleUserHome;
        Path zipBase = "PROJECT".equals(p.getProperty("zipStoreBase", "GRADLE_USER_HOME")) ? project : gradleUserHome;
        Path distDir = distBase.resolve(p.getProperty("distributionPath", "wrapper/dists")).resolve(distName).resolve(hash);
        Path zipDir = zipBase.resolve(p.getProperty("zipStorePath", "wrapper/dists")).resolve(distName).resolve(hash);
        return Optional.of(new WrapperDistribution(URI.create(url), p.getProperty("distributionSha256Sum", "").trim().toLowerCase(Locale.ROOT),
                zipDir.resolve(zipName), distDir.resolve(zipName + ".ok")));
    }

    static Path gradleUserHome() {
        String env = System.getenv().getOrDefault("GRADLE_USER_HOME", "");
        return env.isBlank() ? Path.of(System.getProperty("user.home"), ".gradle") : Path.of(env);
    }

    /**
     * Downloads the distribution the wrapper would fetch, with resume and a one-minute stall limit instead of the
     * wrapper's 10 s, then places it where the wrapper looks: the wrapper finds the zip and only unpacks it.
     */
    static void prefetch(WrapperDistribution d, Consumer<String> out) throws IOException {
        if (Files.isRegularFile(d.marker()) || Files.isRegularFile(d.zip())) return;
        Files.createDirectories(d.zip().getParent());
        Path part = d.zip().resolveSibling(d.zip().getFileName() + ".legacyguard.part");
        IOException last = null;
        for (int attempt = 1; attempt <= 6; attempt++) {
            try {
                download(d.url(), part, out);
                last = null;
                break;
            } catch (IOException ex) {
                last = ex;
                out.accept("      téléchargement interrompu (" + ex.getMessage() + "), reprise " + attempt + "/5…");
                try { Thread.sleep(Math.min(2000L * attempt, 10_000L)); } catch (InterruptedException ie) { Thread.currentThread().interrupt(); throw ex; }
            }
        }
        if (last != null) throw new IOException("Téléchargement de Gradle impossible depuis " + d.url() + " : " + last.getMessage(), last);
        if (!d.sha256().isBlank()) {
            String actual = sha256(part);
            if (!actual.equals(d.sha256())) {
                Files.deleteIfExists(part);
                throw new IOException("Empreinte SHA-256 de Gradle différente de distributionSha256Sum : téléchargement rejeté");
            }
        }
        Files.move(part, d.zip(), StandardCopyOption.REPLACE_EXISTING);
    }

    private static void download(URI url, Path part, Consumer<String> out) throws IOException {
        long have = Files.isRegularFile(part) ? Files.size(part) : 0;
        URI current = url;
        HttpURLConnection c = null;
        for (int hop = 0; hop < 5; hop++) {   // redirects, including https → https on another host
            c = (HttpURLConnection) current.toURL().openConnection();
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(30_000);
            c.setReadTimeout(60_000);
            c.setRequestProperty("User-Agent", "LegacyGuard/" + AppInfo.version());
            if (have > 0) c.setRequestProperty("Range", "bytes=" + have + "-");
            int code = c.getResponseCode();
            if (code / 100 != 3) break;
            String location = c.getHeaderField("Location");
            c.disconnect();
            if (location == null) throw new IOException("redirection sans adresse");
            current = current.resolve(location);
            if (!"https".equals(current.getScheme()) && "https".equals(url.getScheme())) throw new IOException("redirection non HTTPS refusée");
        }
        int code = c.getResponseCode();
        if (code == 416) return;   // already complete
        if (code != 200 && code != 206) throw new IOException("HTTP " + code);
        boolean append = code == 206;
        long total = c.getContentLengthLong() < 0 ? -1 : c.getContentLengthLong() + (append ? have : 0);
        long done = append ? have : 0, shown = -1;
        try (InputStream in = c.getInputStream();
             OutputStream o = Files.newOutputStream(part, StandardOpenOption.CREATE, append ? StandardOpenOption.APPEND : StandardOpenOption.TRUNCATE_EXISTING)) {
            byte[] buf = new byte[64 * 1024];
            for (int n; (n = in.read(buf)) > 0; ) {
                o.write(buf, 0, n);
                done += n;
                if (total > 0) {
                    long pct = done * 100 / total / 10 * 10;
                    if (pct != shown) { shown = pct; out.accept("      Gradle : " + pct + " % (" + done / (1024 * 1024) + " / " + total / (1024 * 1024) + " Mo)"); }
                }
            }
        } finally {
            c.disconnect();
        }
        if (total > 0 && done < total) throw new IOException("téléchargement incomplet");
    }

    static String sha256(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            for (int n; (n = in.read(buf)) > 0; ) md.update(buf, 0, n);
            return HexFormat.of().formatHex(md.digest());
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    // ---------------------------------------------------------------- JDK choice for older Gradle versions

    /** Newest Java each Gradle line runs on (Gradle compatibility matrix, running Gradle itself). */
    private static final String[][] GRADLE_JAVA = {
            {"9.1", "25"}, {"8.14", "24"}, {"8.10", "23"}, {"8.8", "22"}, {"8.5", "21"}, {"8.3", "20"}, {"7.6", "19"}, {"7.5", "18"},
            {"7.3", "17"}, {"7.0", "16"}, {"6.7", "15"}, {"6.3", "14"}, {"6.0", "13"}, {"5.4", "12"}, {"5.0", "11"}, {"4.7", "10"},
            {"4.3", "9"}, {"0", "8"}};

    static int maxJavaFor(String gradleVersion) {
        if (gradleVersion.isBlank()) return Integer.MAX_VALUE;
        for (String[] row : GRADLE_JAVA) if (MavenVersion.compare(gradleVersion, row[0]) >= 0) return Integer.parseInt(row[1]);
        return 8;
    }

    /** Major version of a JDK from its release file (JAVA_VERSION="17.0.9" → 17, "1.8.0_402" → 8), 0 when unreadable. */
    static int javaMajor(Path home) {
        try {
            for (String line : Files.readAllLines(home.resolve("release"), StandardCharsets.UTF_8)) {
                if (!line.startsWith("JAVA_VERSION=")) continue;
                String v = line.substring("JAVA_VERSION=".length()).replace("\"", "").trim();
                String[] parts = v.split("[._+-]");
                int first = Integer.parseInt(parts[0]);
                return first == 1 && parts.length > 1 ? Integer.parseInt(parts[1]) : first;
            }
        } catch (IOException | RuntimeException ignored) { /* not a JDK */ }
        return 0;
    }

    /** Folders where JDKs are usually installed (IntelliJ downloads, SDKMAN, Gradle, system and vendor folders). */
    static List<Path> jdkRoots(String userHome, boolean windows, Map<String,String> env) {
        List<Path> roots = new ArrayList<>(List.of(Path.of(userHome, ".jdks"), Path.of(userHome, ".sdkman", "candidates", "java"),
                Path.of(userHome, ".gradle", "jdks"), Path.of(userHome, ".asdf", "installs", "java")));
        if (windows) {
            for (String base : List.of(env.getOrDefault("ProgramFiles", "C:\\Program Files"), env.getOrDefault("ProgramFiles(x86)", "C:\\Program Files (x86)")))
                for (String vendor : List.of("Java", "Eclipse Adoptium", "Eclipse Foundation", "Microsoft", "Zulu", "Amazon Corretto", "BellSoft", "OpenJDK", "Semeru"))
                    roots.add(Path.of(base, vendor));
        } else {
            roots.addAll(List.of(Path.of("/usr/lib/jvm"), Path.of("/opt/java"), Path.of("/opt"), Path.of("/Library/Java/JavaVirtualMachines"),
                    Path.of(userHome, "Library", "Java", "JavaVirtualMachines")));
        }
        return roots;
    }

    /** Highest installed JDK whose major version is at most {@code max}, among the JDKs found under {@code roots}. */
    static Optional<Path> findJdk(int max, List<Path> roots, boolean windows) {
        Path best = null;
        int bestMajor = 0;
        for (Path root : roots) {
            if (!Files.isDirectory(root)) continue;
            try (var dirs = Files.list(root)) {
                for (Path d : dirs.toList()) {
                    for (Path home : List.of(d, d.resolve("Contents").resolve("Home"))) {
                        if (!Files.isRegularFile(home.resolve("bin").resolve(windows ? "java.exe" : "java"))) continue;
                        int major = javaMajor(home);
                        if (major >= 8 && major <= max && major > bestMajor) { best = home; bestMajor = major; }
                    }
                }
            } catch (IOException | RuntimeException ignored) { /* unreadable folder */ }
        }
        return Optional.ofNullable(best);
    }

    // ---------------------------------------------------------------- Environment and diagnosis

    /** JAVA_HOME for the build: kept when valid; replaced by the Java running LegacyGuard when missing or invalid. */
    static Map<String,String> environment(Map<String,String> current, String ownJavaHome, boolean windows, Consumer<String> out) {
        Map<String,String> env = new LinkedHashMap<>(current);
        String javaHome = current.getOrDefault("JAVA_HOME", "");
        Path java = javaHome.isBlank() ? null : Path.of(javaHome, "bin", windows ? "java.exe" : "java");
        if (java == null || !Files.isRegularFile(java)) {
            if (!javaHome.isBlank())
                out.accept("      JAVA_HOME invalide (" + javaHome + ") : la Java de LegacyGuard est utilisée pour cette commande (" + ownJavaHome + ").");
            env.put("JAVA_HOME", ownJavaHome);
        }
        return env;
    }

    /** One sentence saying what blocked the build and how to fix it; empty when the cause is not recognised. */
    static String diagnose(String output, Kind kind, Path project, boolean windows) {
        String o = output == null ? "" : output;
        String gradlew = windows ? ".\\gradlew.bat" : "./gradlew";
        if (o.contains("Goal requires online mode")) return offlineMaven(project);
        if (o.contains("No cached version of") || o.contains("available for offline mode") || o.contains("in offline mode")
                || o.contains("offline mode and the artifact"))
            return "Mode hors ligne : le plugin CycloneDX ou une dépendance du projet n'est pas encore dans le cache local de "
                    + (kind == Kind.GRADLE ? "Gradle" : "Maven") + ". Lancez init une fois en ligne (sans --offline) pour le remplir.";
        if (o.contains("waiting for exclusive access to file"))
            return "Un autre programme télécharge déjà Gradle pour ce projet (souvent IntelliJ pendant sa synchronisation). "
                    + "Fermez l'IDE ou attendez la fin de sa synchronisation, puis relancez init.";
        if (o.contains("services.gradle.org") && (o.contains("timeout") || o.contains("timed out") || o.contains("Read timed out")))
            return "Téléchargement de Gradle trop lent ou bloqué par le réseau (pare-feu, proxy, VPN). Relancez init (le téléchargement reprend "
                    + "où il s'est arrêté) ou téléchargez l'archive indiquée par distributionUrl dans gradle/wrapper/gradle-wrapper.properties.";
        Matcher toolchain = Pattern.compile("matching: \\{languageVersion=(\\d+)").matcher(o);
        if (toolchain.find() || o.contains("No matching toolchains found") || o.contains("Cannot find a Java installation"))
            return "Le projet demande un JDK " + (toolchain.find(0) ? toolchain.group(1) + " " : "") + "(toolchain Java du build) introuvable sur ce PC. "
                    + "Installez-le (IntelliJ : File > Project Structure > SDK > Add SDK > Download JDK), puis relancez init.";
        Matcher major = Pattern.compile("Unsupported class file major version (\\d+)").matcher(o);
        if (major.find() || o.contains("Could not initialize class org.codehaus.groovy"))
            return "La version de Gradle du projet est trop ancienne pour la Java du build" + (major.find(0) ? " (classe Java " + (Integer.parseInt(major.group(1)) - 44) + ")" : "")
                    + ". Installez un JDK 11 ou 17 (IntelliJ : File > Project Structure > SDK > Download JDK) : init le trouvera et l'utilisera ; "
                    + "ou mettez à jour le wrapper (" + gradlew + " wrapper --gradle-version 8.14), puis relancez init.";
        if (o.contains("JAVA_HOME is set to an invalid directory") || o.contains("JAVA_HOME environment variable is not defined correctly"))
            return "JAVA_HOME pointe vers un dossier qui n'existe pas. Corrigez-le (Paramètres Windows > Variables d'environnement) puis relancez init.";
        if (o.contains("PKIX path building failed") || o.contains("unable to find valid certification path"))
            return "Connexion HTTPS refusée par un proxy d'entreprise (certificat inconnu de Java). Importez le certificat du proxy dans Java "
                    + "ou lancez init depuis un réseau sans interception.";
        if (o.contains("UnknownHostException") || o.contains("Could not GET") || o.contains("Could not resolve plugin artifact")
                || o.contains("Plugin [id:") && o.contains("was not found") || o.contains("Could not transfer artifact")
                || o.contains("Connection timed out") || o.contains("Network is unreachable"))
            return "Dépôts de dépendances inaccessibles (Maven Central, " + (kind == Kind.GRADLE ? "portail des plugins Gradle" : "plugins Maven")
                    + ") : vérifiez la connexion ou le proxy" + (kind == Kind.GRADLE ? " (systemProp.https.proxyHost dans ~/.gradle/gradle.properties)" : " (~/.m2/settings.xml)")
                    + ", puis relancez init.";
        if (o.contains("Non-resolvable parent POM") || o.contains("Could not resolve dependencies") || o.contains("Could not resolve all"))
            return "Certaines dépendances du projet ne se résolvent pas (dépôt privé, version disparue ou identifiants manquants). "
                    + "Le projet doit d'abord se construire sur ce PC : vérifiez-le avec " + (kind == Kind.GRADLE ? gradlew + " build" : "mvn verify") + ".";
        if (o.contains("Could not find or load main class org.gradle.wrapper.GradleWrapperMain"))
            return "Le fichier gradle/wrapper/gradle-wrapper.jar manque dans le projet : régénérez le wrapper (gradle wrapper) puis relancez init.";
        return "";
    }

    // ---------------------------------------------------------------- Running the build

    record Run(int exit, String tail, Path log) {}

    static Run run(List<String> command, Path dir, Map<String,String> env, Path log, Duration timeout, Consumer<String> out) throws IOException, InterruptedException {
        Files.createDirectories(log.getParent());
        ProcessBuilder pb = new ProcessBuilder(command).directory(dir.toFile()).redirectErrorStream(true);
        pb.environment().clear();
        pb.environment().putAll(env);
        Process p = pb.start();
        p.getOutputStream().close();
        ArrayDeque<String> tail = new ArrayDeque<>();
        long start = System.nanoTime();
        Thread reader = Thread.ofVirtual().start(() -> {
            try (var lines = new java.io.BufferedReader(new java.io.InputStreamReader(p.getInputStream(), consoleCharset()));
                 var file = Files.newBufferedWriter(log, StandardCharsets.UTF_8)) {
                for (String line; (line = lines.readLine()) != null; ) {
                    file.write(line);
                    file.newLine();
                    synchronized (tail) {
                        tail.addLast(line);
                        if (tail.size() > 400) tail.removeFirst();
                    }
                }
            } catch (IOException ignored) { /* process ended */ }
        });
        long nextNotice = 20;
        while (!p.waitFor(1, java.util.concurrent.TimeUnit.SECONDS)) {
            long elapsed = (System.nanoTime() - start) / 1_000_000_000L;
            if (elapsed >= timeout.toSeconds()) {
                p.descendants().forEach(ProcessHandle::destroyForcibly);
                p.destroyForcibly();
                reader.join(2000);
                return new Run(-1, String.join("\n", tail), log);
            }
            if (elapsed >= nextNotice) { out.accept("      … en cours (" + elapsed + " s)"); nextNotice += 30; }
        }
        reader.join(5000);
        synchronized (tail) { return new Run(p.exitValue(), String.join("\n", tail), log); }
    }

    private static java.nio.charset.Charset consoleCharset() {
        var console = System.console();
        return console != null ? console.charset() : java.nio.charset.Charset.defaultCharset();
    }

    /** Content fingerprint of every SBOM at the usual locations (a CycloneDX run always writes a new serial number). */
    static Map<Path,String> sbomState(Path dir) {
        Map<Path,String> state = new LinkedHashMap<>();
        for (String location : Main.SBOM_LOCATIONS) {
            Path p = dir.resolve(location).normalize();
            if (!Files.isRegularFile(p)) continue;
            try { state.put(p, sha256(p)); } catch (IOException ex) { state.put(p, "unreadable"); }
        }
        return state;
    }

    /**
     * The SBOM this run wrote: a file that did not exist before the build or whose content changed. No time window:
     * a file left by another tool a second before the build is never mistaken for this run's output.
     */
    static Optional<Path> freshSbom(Map<Path,String> before, Map<Path,String> after) {
        Path best = null;
        long bestTime = Long.MIN_VALUE;
        for (var e : after.entrySet()) {
            if (e.getValue().equals(before.get(e.getKey()))) continue;
            long t;
            try { t = Files.getLastModifiedTime(e.getKey()).toMillis(); } catch (IOException ex) { continue; }
            if (t > bestTime) { best = e.getKey(); bestTime = t; }
        }
        return Optional.ofNullable(best);
    }

    // ---------------------------------------------------------------- Whole flow

    /** Runs the whole flow; returns the exit code: 0, or 3 when the analysis is incomplete and nothing could be fixed. */
    static int execute(Path dir, String mode, boolean online, Consumer<String> out) throws Exception {
        return execute(dir, mode, online, false, out);
    }

    static int execute(Path dir, String mode, boolean online, boolean force, Consumer<String> out) throws Exception {
        return execute(dir, mode, online, force, false, out);
    }

    /** open: init --open, the interface is started right after; the closing hint says so instead of giving the command. */
    static int execute(Path dir, String mode, boolean online, boolean force, boolean open, Consumer<String> out) throws Exception {
        return execute(dir, mode, online, force, open, out, (sbom, live) -> new ScanEngine().scan(sbom, live));
    }

    /** Same flow with the analysis step supplied (tests run it without network). */
    static int execute(Path dir, String mode, boolean online, boolean force, Consumer<String> out,
                       java.util.function.BiFunction<String,Boolean,ScanModel.Scan> analyse) throws Exception {
        return execute(dir, mode, online, force, false, out, analyse);
    }

    static int execute(Path dir, String mode, boolean online, boolean force, boolean open, Consumer<String> out,
                       java.util.function.BiFunction<String,Boolean,ScanModel.Scan> analyse) throws Exception {
        return run(dir, mode, online, force, open, out, analyse).code();
    }

    /** Exit code, and the id of the report this run saved (null when saving failed): init --open shows that report only. */
    record Outcome(int code, String scanId) {}

    static Outcome run(Path dir, String mode, boolean online, boolean force, boolean open, Consumer<String> out) throws Exception {
        return run(dir, mode, online, force, open, out, (sbom, live) -> new ScanEngine().scan(sbom, live));
    }

    static Outcome run(Path dir, String mode, boolean online, boolean force, boolean open, Consumer<String> out,
                       java.util.function.BiFunction<String,Boolean,ScanModel.Scan> analyse) throws Exception {
        String[] saved = new String[1];
        int code = flow(dir, mode, online, force, open, out, analyse, saved);
        return new Outcome(code, saved[0]);
    }

    private static int flow(Path dir, String mode, boolean online, boolean force, boolean open, Consumer<String> out,
                            java.util.function.BiFunction<String,Boolean,ScanModel.Scan> analyse, String[] saved) throws Exception {
        // Build, report, patch (and the network when online): refused first when this distribution or mission lacks them.
        Capabilities.current().require(online ? Capabilities.Operation.INIT_ONLINE : Capabilities.Operation.INIT);
        Path project = dir.toAbsolutePath().normalize();
        if (!Files.isDirectory(project)) throw new java.nio.file.NoSuchFileException(dir.toString());
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
        Kind kind = kind(project).orElseThrow(() -> new IllegalArgumentException(
                "Ni pom.xml ni build.gradle(.kts) / settings.gradle(.kts) dans " + project + " : lancez init à la racine du projet Maven ou Gradle."));
        // Maven offline is refused first: whatever Maven or wrapper is (or is not) installed, nothing can run offline.
        if (kind == Kind.MAVEN && !online) throw new IllegalStateException(offlineMaven(project));
        Tool tool = tool(project, kind, windows, ProjectInit::onPath);
        var buildFiles = PatchCommand.projectPoms(project);
        out.accept("LegacyGuard " + AppInfo.version() + " — projet " + (kind == Kind.MAVEN ? "Maven" : "Gradle") + " : " + project);
        Path patchFile = project.resolve("legacyguard.patch");
        if (Files.isRegularFile(patchFile))
            out.accept("      ! Un legacyguard.patch d'une exécution précédente est présent : il sera remplacé si cette analyse produit un patch, sinon ne l'appliquez pas.");

        // 1. SBOM
        Map<String,String> env = environment(System.getenv(), System.getProperty("java.home"), windows, out);
        Path logs = AppInfo.dataDir().resolveSibling("logs");
        String stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
        Path log = logs.resolve("init-" + stamp + ".log");
        Map<Path,String> sbomsBefore = sbomState(project);
        Path initScript = null;
        List<String> args;
        if (kind == Kind.GRADLE) {
            String gradleVersion = "";
            if (tool.wrapper()) {
                var dist = wrapperDistribution(project, gradleUserHome());
                if (dist.isPresent()) {
                    gradleVersion = gradleVersion(dist.get().url().toString());
                    if (!Files.isRegularFile(dist.get().marker()) && !Files.isRegularFile(dist.get().zip())) {
                        if (!online) throw new IllegalStateException("Mode hors ligne : Gradle " + gradleVersion + " n'est pas encore installé sur ce poste "
                                + "(le wrapper devrait le télécharger). Lancez init une fois en ligne (sans --offline).");
                        out.accept("[0/3] Téléchargement de Gradle " + gradleVersion + " pour le wrapper (une seule fois, reprise automatique)…");
                        prefetch(dist.get(), out);
                    }
                }
            }
            int maxJava = maxJavaFor(gradleVersion), buildJava = javaMajor(Path.of(env.get("JAVA_HOME")));
            if (buildJava > maxJava) {
                var jdk = findJdk(maxJava, jdkRoots(System.getProperty("user.home"), windows, System.getenv()), windows);
                if (jdk.isPresent()) {
                    env.put("JAVA_HOME", jdk.get().toString());
                    out.accept("      Gradle " + gradleVersion + " ne fonctionne pas avec Java " + buildJava + " : JDK " + javaMajor(jdk.get())
                            + " trouvé sur ce PC et utilisé pour cette commande (" + jdk.get() + ").");
                } else {
                    out.accept("      ! Gradle " + gradleVersion + " fonctionne jusqu'à Java " + maxJava + " et aucun JDK compatible n'a été trouvé sur ce PC "
                            + "(Java " + buildJava + " utilisée) : la génération risque d'échouer.");
                }
            }
            boolean declared = declaresCycloneDx(buildFiles);
            String pluginVersion = cycloneDxPluginVersion(gradleVersion);
            Files.createDirectories(project.resolve(".gradle"));
            initScript = Files.createTempFile(project.resolve(".gradle"), "legacyguard-init-", ".gradle");
            Files.writeString(initScript, initScript(pluginVersion, !declared), StandardCharsets.UTF_8);
            args = gradleArgs(".gradle/" + initScript.getFileName(), !online);
            out.accept("[1/3] SBOM : " + tool.label() + " cyclonedxBom" + (declared ? " (plugin CycloneDX déjà déclaré par le projet)"
                    : " (plugin CycloneDX " + pluginVersion + " ajouté pour cette commande seulement, aucun fichier du projet modifié)") + "…");
        } else {
            // Online only: the CycloneDX Maven plugin declares requiresOnline, so offline Maven was refused before any lookup.
            args = mavenArgs(false);
            out.accept("[1/3] SBOM : " + tool.label() + " " + MAVEN_PLUGIN + " (aucun fichier du projet modifié)…");
        }
        Run run;
        try {
            run = run(command(tool, args, windows), project, env, log, BUILD_TIMEOUT, out);
            if (run.exit() != 0 && initScript != null && run.tail().contains("cyclonedxBom") && run.tail().contains("already exists")) {
                out.accept("      plugin CycloneDX déjà appliqué par le build : nouvelle tentative sans l'ajouter…");
                Files.writeString(initScript, initScript("", false), StandardCharsets.UTF_8);
                run = run(command(tool, gradleArgs(".gradle/" + initScript.getFileName(), !online), windows), project, env, log, BUILD_TIMEOUT, out);
            }
        } finally {
            if (initScript != null) Files.deleteIfExists(initScript);
        }
        if (run.exit() != 0) {
            String why = run.exit() == -1 ? "La génération du SBOM a dépassé " + BUILD_TIMEOUT.toMinutes() + " minutes et a été arrêtée."
                    : diagnose(run.tail(), kind, project, windows);
            StringBuilder msg = new StringBuilder(why.isBlank() ? "La génération du SBOM a échoué (code " + run.exit() + ")." : why);
            final Run failed = run;
            if (why.isBlank()) {
                List<String> lines = run.tail().lines().filter(l -> !l.isBlank()).toList();
                msg.append(" Dernières lignes :\n  ").append(String.join("\n  ", lines.subList(Math.max(0, lines.size() - 12), lines.size())));
            }
            msg.append("\nJournal complet : ").append(failed.log());
            throw new IllegalStateException(msg.toString());
        }
        // Only the SBOM this run wrote: a file already there (another tool, an earlier run) is never analysed.
        Path sbom = freshSbom(sbomsBefore, sbomState(project)).orElseThrow(() -> new IllegalStateException(
                "Le build a réussi mais n'a écrit aucun SBOM CycloneDX aux emplacements habituels"
                + Main.findSbom(project).map(old -> " (le fichier existant " + project.relativize(old).toString().replace('\\', '/')
                        + " n'a pas été réécrit par cette exécution et n'est pas utilisé)").orElse("") + ". Journal : " + log));
        String body = Files.readString(sbom, StandardCharsets.UTF_8);
        out.accept("      SBOM : " + project.relativize(sbom).toString().replace('\\', '/'));

        // 2. Analysis
        out.accept("[2/3] Analyse " + (online ? "en ligne (OSV, CISA KEV, EPSS, Maven Central)" : "hors ligne (inventaire seulement)") + "…");
        var scan = analyse.apply(body, online);
        try {
            new ScanStore(AppInfo.dataDir()).save(scan);
            saved[0] = scan.id();
        } catch (IOException ex) {
            out.accept("      ! analyse non enregistrée : " + ex.getMessage());
        }
        long distinct = scan.vulnerabilities().stream().map(ScanModel.Vulnerability::id).distinct().count();
        Map<String,Integer> byPriority = new TreeMap<>();
        for (var v : scan.vulnerabilities()) byPriority.merge(v.triage(), 1, Integer::sum);
        int kev = scan.kevEvidence() != null && scan.kevEvidence().matchedCves() != null ? scan.kevEvidence().matchedCves().size() : 0;
        boolean complete = ProjectPatcher.complete(scan);
        String found = !online ? "failles non recherchées (hors ligne)"
                : distinct > 0 ? distinct + " avis distincts" + (complete ? "" : " parmi les dépendances vérifiées")
                : complete ? "aucune faille connue" : "aucune faille trouvée parmi les dépendances vérifiées (analyse incomplète)";
        out.accept("      " + scan.components().size() + " dépendances, " + found
                + (byPriority.isEmpty() ? "" : " (" + String.join(", ", byPriority.entrySet().stream().map(e -> e.getKey() + " : " + e.getValue()).toList()) + ")")
                + (kev > 0 ? ", dont " + kev + " CVE exploitée(s) activement (CISA KEV)" : "")
                + (scan.springBootVersion() == null || scan.springBootVersion().isBlank() ? "" : " — Spring Boot " + scan.springBootVersion()) + ".");
        if (online && !complete) {
            var c = scan.osvCoverage();
            out.accept("      ! Analyse incomplète : " + (c == null ? "couverture OSV inconnue" : (c.total() - c.queried()) + " dépendance(s) sur " + c.total() + " non vérifiée(s) sur OSV") + ".");
        }
        out.accept("      Statut : " + scan.status() + "." + (saved[0] == null ? "" : " " + reportHint(open)));

        // 3. Patch
        if (!online) {
            out.accept("[3/3] Correction : relancez sans --offline (la correction exige une analyse vérifiée en ligne).");
            return 0;
        }
        out.accept("[3/3] Correction (mode " + mode + ")…");
        var result = ProjectPatcher.patch(buildFiles, scan, mode);
        PatchCommand.requireSameProject(result, scan, force);
        for (Object note : (List<?>) result.get("notes")) out.accept("      " + (Boolean.TRUE.equals(result.get("nothingToFix")) ? "" : "! ") + note);
        if (Boolean.TRUE.equals(result.get("nothingToFix"))) {
            if (Boolean.FALSE.equals(result.get("analysisComplete"))) {
                out.accept("Terminé : aucun patch écrit. Analyse incomplète (code de sortie 3) : ce résultat ne vaut pas validation.");
                return 3;
            }
            out.accept("Terminé : aucun patch écrit, le projet n'a pas besoin d'être modifié.");
            return 0;
        }
        Path target = patchFile;
        Files.writeString(target, (String) result.get("patch"), StandardCharsets.UTF_8);
        long changedFiles = ((List<?>) result.get("files")).stream().filter(f -> Boolean.TRUE.equals(((Map<?,?>) f).get("changed"))).count();
        for (Object raw : (List<?>) result.get("changes")) {
            var c = (Map<?,?>) raw;
            out.accept("      - " + c.get("file") + " : " + c.get("coordinate") + " " + c.get("from") + " → " + c.get("to"));
        }
        PatchCommand.printIncoming(result);
        out.accept("Terminé : " + changedFiles + " fichier(s) à modifier, " + ((List<?>) result.get("changes")).size() + " modification(s). "
                + "Estimation après application : " + result.get("predictedAdvisoriesAfter") + " avis distincts sur " + result.get("distinctAdvisories") + ".");
        out.accept("Patch : " + target);
        for (String line : PatchCommand.verificationLines(result, kind == Kind.GRADLE, windows, Launch.command("init", project.toString())))
            out.accept(line);
        return 0;
    }
}
