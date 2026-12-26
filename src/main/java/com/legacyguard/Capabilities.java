package com.legacyguard;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/**
 * What LegacyGuard may do here (3.0, lot 1). Three sets meet:
 * <ul>
 *   <li>the <b>distribution</b>: the profile this JAR was built for and the capabilities it declares
 *       ({@code META-INF/legacyguard/distribution.properties}; absent: the standard distribution, as in 2.3.2), keeping
 *       only those whose code is really installed in the JAR;</li>
 *   <li>the <b>mission</b>: a profile chosen for this run ({@code --profile}, else {@code LEGACYGUARD_PROFILE}), which can
 *       only narrow the distribution, never widen it;</li>
 *   <li>the <b>role</b> of the local web session (Lecteur, Validateur, Administrateur), unchanged.</li>
 * </ul>
 * The effective right is their intersection, decided by {@link #decide} before any side effect, for every command line
 * entry and API route. The web interface only displays the decisions the server sends ({@link #operations}).
 */
public final class Capabilities {

    /** What a part of LegacyGuard can do. Labels are shown in refusals. */
    public enum Capability {
        REPORT_READ("consultation des rapports enregistrés"),
        REPORT_EXPORT("export des rapports (HTML, CSV)"),
        SBOM_INVENTORY("inventaire d'un SBOM local sans réseau"),
        EVIDENCE_REVIEW("revue locale de preuves CI publiques"),
        REPORT_WRITE("enregistrement de rapports et de preuves"),
        REPORT_DELETE("suppression de rapports"),
        PROJECT_BUILD("lancement du build Maven ou Gradle du projet"),
        ANALYSIS_ONLINE("analyse en ligne (OSV, CISA KEV, EPSS, Maven Central)"),
        PATCH_GENERATE("génération de patch Maven ou Gradle"),
        GITHUB_PR("ouverture de pull request GitHub"),
        /** 3.0, lot 1C-2: display preferences of this workstation (interface and report languages); no business right. */
        PREFERENCES("préférences d'affichage du poste (langues de l'interface et des rapports)");

        final String label;
        Capability(String label) { this.label = label; }
        public String label() { return label; }
    }

    /** Distributions and missions offered. A mission is one of these profiles, contained in the distribution. */
    public enum Profile {
        STANDARD("standard", EnumSet.allOf(Capability.class)),
        CONSULTATION("consultation", EnumSet.of(Capability.REPORT_READ, Capability.REPORT_EXPORT, Capability.SBOM_INVENTORY,
                Capability.EVIDENCE_REVIEW, Capability.PREFERENCES)),
        JAVA_PATCH("java-patch", EnumSet.complementOf(EnumSet.of(Capability.GITHUB_PR)));

        final String id;
        final Set<Capability> capabilities;
        Profile(String id, Set<Capability> capabilities) { this.id = id; this.capabilities = capabilities; }
        public String id() { return id; }
        public Set<Capability> capabilities() { return EnumSet.copyOf(capabilities); }

        /** The profile with this name; an unknown name is an error, never the standard profile. */
        public static Profile named(String name) {
            String n = name == null ? "" : name.strip();
            for (Profile p : values()) if (p.id.equals(n)) return p;
            throw new IllegalArgumentException("Profil inconnu : " + (n.isEmpty() ? "(vide)" : n) + ". Profils : "
                    + Arrays.stream(values()).map(Profile::id).collect(Collectors.joining(", ")) + ".");
        }
    }

    /**
     * What a command line entry or an API route does: the capabilities it uses and, on the API, the minimum local role
     * (null: no web session, the command line keeps its existing local access model).
     */
    public enum Operation {
        SERVE(null, Capability.REPORT_READ),
        REPORT_READ(LocalAccess.Role.VIEWER, Capability.REPORT_READ),
        REPORT_EXPORT(LocalAccess.Role.VIEWER, Capability.REPORT_READ, Capability.REPORT_EXPORT),
        SBOM_INVENTORY(null, Capability.SBOM_INVENTORY),
        SBOM_ANALYSE_ONLINE(null, Capability.SBOM_INVENTORY, Capability.ANALYSIS_ONLINE),
        SBOM_IMPORT(LocalAccess.Role.ADMIN, Capability.SBOM_INVENTORY, Capability.REPORT_WRITE),
        SBOM_IMPORT_ONLINE(LocalAccess.Role.ADMIN, Capability.SBOM_INVENTORY, Capability.REPORT_WRITE, Capability.ANALYSIS_ONLINE),
        MAVEN_EVIDENCE_IMPORT(LocalAccess.Role.ADMIN, Capability.REPORT_WRITE),
        EVIDENCE_REVIEW(LocalAccess.Role.REVIEWER, Capability.EVIDENCE_REVIEW),
        TARGET_VERIFY(LocalAccess.Role.REVIEWER, Capability.ANALYSIS_ONLINE),
        PATCH_POM(LocalAccess.Role.REVIEWER, Capability.PATCH_GENERATE),
        PATCH_PROJECT(LocalAccess.Role.REVIEWER, Capability.PATCH_GENERATE),
        GITHUB_PR(LocalAccess.Role.REVIEWER, Capability.PATCH_GENERATE, Capability.GITHUB_PR),
        REPORT_DELETE(LocalAccess.Role.ADMIN, Capability.REPORT_DELETE),
        INIT(null, Capability.PROJECT_BUILD, Capability.REPORT_WRITE, Capability.PATCH_GENERATE),
        INIT_ONLINE(null, Capability.PROJECT_BUILD, Capability.REPORT_WRITE, Capability.PATCH_GENERATE, Capability.ANALYSIS_ONLINE),
        /** 3.0, lot 1C-2: PUT /api/v1/preferences. Every signed-in role (D3): it changes the display only. */
        PREFERENCES_WRITE(LocalAccess.Role.VIEWER, Capability.PREFERENCES);

        final LocalAccess.Role role;
        final Set<Capability> uses;
        Operation(LocalAccess.Role role, Capability first, Capability... others) { this.role = role; this.uses = EnumSet.of(first, others); }
        public LocalAccess.Role role() { return role; }
        public Set<Capability> uses() { return EnumSet.copyOf(uses); }
    }

    public enum Reason { ALLOWED, UNAVAILABLE, ROLE }

    /** The decision for one operation: allowed, or why not (never a secret), with the capabilities missing. */
    public record Decision(boolean allowed, Reason reason, String message, Set<Capability> missing) {}

    /** Refusal of an operation absent from this distribution or mission: exit code 4 on the command line, 403 on the API. */
    public static final class Refused extends RuntimeException {
        public Refused(String message) { super(message); }
    }

    /**
     * A part of LegacyGuard, as delivered: identifier, version, dependencies, capabilities, formats, limits, access it
     * needs and the tests that cover it. {@code classes}: every top-level class of the module (3.0, lot 1B), each of
     * which must be in the JAR for the module to be installed; a module partly present makes the distribution invalid.
     * The build selects each module's sources from modules/ID.txt (same lists; CapabilitiesTests checks they agree).
     */
    record Module(String id, List<String> requires, Set<Capability> capabilities, List<String> formats, String limits,
                  String access, String network, List<String> classes, List<String> tests) {}

    static final List<Module> MODULES = List.of(
            new Module("core", List.of(), EnumSet.of(Capability.REPORT_READ, Capability.REPORT_EXPORT, Capability.SBOM_INVENTORY,
                    Capability.EVIDENCE_REVIEW, Capability.REPORT_WRITE, Capability.REPORT_DELETE, Capability.PREFERENCES),
                    List.of("CycloneDX JSON (SBOM)", "rapports LegacyGuard JSON", "HTML", "CSV"),
                    "SBOM de 2 Mo au plus ; 500 rapports conservés",
                    "lecture du SBOM fourni ; écriture des rapports dans le dossier de données local uniquement",
                    "aucun", List.of("ApiServer", "AppInfo", "Capabilities", "ConsoleText", "Coordinates", "CvssV3", "DependencyGraph",
                    "EvidenceBundleReview", "ExecutiveSummary", "ExecutiveSummaryHtml", "HtmlReport", "InventoryReconciliation", "Json", "KevPriority", "Launch", "LocalAccess", "Main",
                    "MavenEvidence", "MavenEvidenceStore", "MavenVersion", "MigrationPlanner", "Modules", "OverrideSnippets",
                    "PreferencesStore", "PullRequestConnector", "RemediationPlanner", "ReportCatalog", "ReportExports", "ReportLanguage", "ReportText", "SbomInventory", "SbomParser", "ScanComparison",
                    "ScanModel", "ScanStore", "SpringBootPlan"),
                    List.of("Tests", "LocalAccessApiTests", "CapabilitiesTests", "ReportI18nTests", "ExecutiveSummaryTests", "ExecutiveSummaryRegressionTests", "ExecutiveSummaryHtmlTests", "TechnicalReportWordingTests", "PreferencesStoreTests", "PreferencesApiTests")),
            new Module("pom-model", List.of("core"), EnumSet.noneOf(Capability.class), List.of("pom.xml (lecture avec positions)"),
                    "lecture seule, en mémoire", "aucun : composant partagé par java-analysis et java-patch", "aucun",
                    List.of("PomModel"), List.of("ProjectPatcherTests", "IncomingDependenciesTests")),
            new Module("java-analysis", List.of("core", "pom-model"), EnumSet.of(Capability.ANALYSIS_ONLINE),
                    List.of("CycloneDX JSON (SBOM)"),
                    "requêtes bornées par analyse ; cache local Maven Central de 30 jours",
                    "aucun fichier du projet ; cache local des versions publiées",
                    "api.osv.dev, CISA KEV, api.first.org (EPSS), Maven Central : noms et versions des dépendances",
                    List.of("BomReader", "CandidateVerifier", "EpssClient", "IncomingDependencies", "KevClient", "MavenCentralClient",
                    "OsvClient", "OsvEnrichment", "ScanEngine", "SpringBootBomClient", "TargetVerifier"),
                    List.of("Tests", "KevClientTests", "EpssClientTests", "TargetVerifierTests", "IncomingDependenciesTests")),
            new Module("java-patch", List.of("core", "pom-model"), EnumSet.of(Capability.PATCH_GENERATE),
                    List.of("pom.xml", "build.gradle(.kts)", "settings.gradle(.kts)", "gradle.properties", "gradle/*.versions.toml"),
                    "300 fichiers de build ; ressources lues en lecture seule (100 fichiers, 512 Ko, 8 Mo)",
                    "lit les fichiers de build et, en lecture seule, application*.properties|yml et *.sql ; écrit un patch, jamais le projet",
                    "aucun", List.of("Compatibility", "GradlePatcher", "PatchCommand", "PomPatcher", "ProjectPatcher", "UnifiedDiff"),
                    List.of("ProjectPatcherTests", "GradlePatcherTests", "CompatibilityTests", "CompatibilityAuditTests", "CapabilitiesTests")),
            new Module("java-build", List.of("core", "pom-model", "java-analysis", "java-patch"), EnumSet.of(Capability.PROJECT_BUILD),
                    List.of("Maven (pom.xml, mvnw)", "Gradle (build.gradle(.kts), gradlew)"),
                    "build lancé seulement par init, à la demande, sur un projet de confiance",
                    "exécute le wrapper Maven ou Gradle du projet (init) avec le plugin CycloneDX, sans modifier le projet",
                    "celui du build du projet (dépôts Maven ou Gradle qu'il déclare)",
                    List.of("InitCommand", "ProjectInit"), List.of("ProjectInitTests", "LaunchTests", "CapabilitiesTests")),
            new Module("connector-github", List.of("core", "pom-model", "java-patch"), EnumSet.of(Capability.GITHUB_PR),
                    List.of("API REST GitHub"), "une branche legacyguard/… et une pull request par demande ; jamais la branche de base",
                    "lit les fichiers de build de la branche, crée une branche et une pull request avec le jeton fourni (jamais enregistré)",
                    "api.github.com", List.of("GitHubPullRequest"),
                    List.of("GitHubPullRequestTests", "CapabilitiesTests")));

    /**
     * The modules a profile is made of: the core, always (report writing and deletion stay in it, refused by the
     * profile where it excludes them), the modules serving its capabilities, and the modules they require.
     */
    static List<String> modulesOf(Profile profile) {
        Set<String> out = new java.util.LinkedHashSet<>(List.of("core"));
        for (Module m : MODULES)
            if (!m.id().equals("core") && !m.capabilities().isEmpty() && profile.capabilities.containsAll(m.capabilities())) {
                out.addAll(m.requires()); out.add(m.id());
            }
        return MODULES.stream().map(Module::id).filter(out::contains).toList();
    }

    static Module module(String id) { return MODULES.stream().filter(m -> m.id().equals(id)).findFirst().orElseThrow(); }

    /**
     * The JAR as it is, checked against the distribution it declares, before anything runs: every module of the
     * profile complete, no module of another profile present, even in part. An invalid composition stops LegacyGuard
     * (never a silent fallback to another distribution, never a module loaded from a JAR that should not hold it).
     */
    static void checkComposition(Profile distribution, Predicate<String> classPresent) {
        List<String> wanted = modulesOf(distribution);
        List<String> problems = new ArrayList<>();
        for (Module m : MODULES) {
            List<String> missing = m.classes().stream().filter(c -> !classPresent.test(c)).toList();
            boolean any = missing.size() < m.classes().size();
            if (wanted.contains(m.id()) && !missing.isEmpty())
                problems.add("module « " + m.id() + " » incomplet (classes absentes : " + String.join(", ", missing) + ")");
            else if (!wanted.contains(m.id()) && any)
                problems.add("module « " + m.id() + " » présent alors qu'il est exclu de cette distribution (classes : "
                        + m.classes().stream().filter(classPresent).collect(Collectors.joining(", ")) + ")");
        }
        if (!problems.isEmpty())
            throw new IllegalStateException("Distribution invalide « " + distribution.id + " » : " + String.join(" ; ", problems)
                    + ". Ce JAR n'a pas été produit par package.sh ou a été modifié : utilisez le JAR publié.");
    }

    static final String DESCRIPTOR = "META-INF/legacyguard/distribution.properties";
    static final String CONNECTOR_GITHUB = "com.legacyguard.GitHubPullRequest";

    private final Profile distribution;
    private final Set<Capability> declared, installed, enabled, effective;
    private final Profile mission;

    private Capabilities(Profile distribution, Set<Capability> declared, Set<Capability> installed, Profile mission) {
        this.distribution = distribution;
        this.declared = EnumSet.copyOf(declared);
        this.installed = installed.isEmpty() ? EnumSet.noneOf(Capability.class) : EnumSet.copyOf(installed);
        this.mission = mission;
        Set<Capability> e = EnumSet.copyOf(distribution.capabilities);
        e.retainAll(declared);
        e.retainAll(this.installed);
        this.enabled = e;
        Set<Capability> eff = EnumSet.copyOf(e.isEmpty() ? EnumSet.noneOf(Capability.class) : e);
        eff.retainAll(mission.capabilities);
        this.effective = eff;
    }

    /**
     * distribution: the profile of the JAR; declared: what its descriptor lists; mission: a profile name or null (the
     * distribution itself); installed: whether a capability's code is in the JAR. Unknown mission: error; mission wider
     * than the distribution: refused, never widened.
     */
    public static Capabilities of(Profile distribution, Set<Capability> declared, String mission, Predicate<Capability> installed) {
        Set<Capability> present = EnumSet.noneOf(Capability.class);
        for (Capability c : Capability.values()) if (installed.test(c)) present.add(c);
        Profile m = mission == null ? distribution : Profile.named(mission);
        if (!distribution.capabilities.containsAll(m.capabilities))
            throw new Refused("Le profil « " + m.id + " » n'est pas disponible dans la distribution « " + distribution.id
                    + " » : une mission ne peut pas élargir la distribution. Profils disponibles : " + available(distribution) + ".");
        return new Capabilities(distribution, declared.isEmpty() ? EnumSet.noneOf(Capability.class) : EnumSet.copyOf(declared), present, m);
    }

    private static String available(Profile distribution) {
        return Arrays.stream(Profile.values()).filter(p -> distribution.capabilities.containsAll(p.capabilities)).map(Profile::id)
                .collect(Collectors.joining(", "));
    }

    /** True when a capability's code is in this JAR: every class of every module serving it (and of the modules it requires). */
    static boolean classesPresent(Capability c, Predicate<String> classPresent) {
        for (Module m : MODULES)
            if (m.capabilities().contains(c))
                for (String id : java.util.stream.Stream.concat(m.requires().stream(), java.util.stream.Stream.of(m.id())).toList())
                    for (String cls : module(id).classes())
                        if (!classPresent.test(cls)) return false;
        return true;
    }

    /** From the JAR (or classes folder) this code runs from: its descriptor, its composition, its classes, then the mission. */
    static Capabilities load(Map<String,String> env, String cliProfile) {
        ClassLoader loader = Capabilities.class.getClassLoader();
        // A resource lookup, never a class load: an excluded module is not even looked for as code.
        Predicate<String> present = cls -> loader.getResource("com/legacyguard/" + cls + ".class") != null;
        URL descriptor = loader.getResource(DESCRIPTOR);
        checkComposition(distributionOf(descriptor), present);
        return load(descriptor, env, cliProfile, c -> classesPresent(c, present));
    }

    /** The profile a descriptor declares (none: standard), or an invalid distribution. */
    private static Profile distributionOf(URL descriptor) {
        if (descriptor == null) return Profile.STANDARD;
        Properties p = new Properties();
        try (InputStream in = descriptor.openStream()) { p.load(new java.io.InputStreamReader(in, StandardCharsets.UTF_8)); }
        catch (IOException ex) { throw new IllegalStateException("Distribution invalide : descripteur illisible (" + ex.getMessage() + ")"); }
        try { return Profile.named(p.getProperty("distribution", "")); }
        catch (IllegalArgumentException ex) { throw new IllegalStateException("Distribution invalide : " + ex.getMessage()); }
    }

    /** Tests: the descriptor under this folder, every class installed. */
    static Capabilities load(Path folder, Map<String,String> env, String cliProfile) throws IOException {
        Path d = folder.resolve(DESCRIPTOR);
        return load(Files.isRegularFile(d) ? d.toUri().toURL() : null, env, cliProfile, c -> true);
    }

    private static Capabilities load(URL descriptor, Map<String,String> env, String cliProfile, Predicate<Capability> installed) {
        Profile distribution = Profile.STANDARD;
        Set<Capability> declared = EnumSet.allOf(Capability.class);
        if (descriptor != null) {
            Properties p = new Properties();
            try (InputStream in = descriptor.openStream()) { p.load(new java.io.InputStreamReader(in, StandardCharsets.UTF_8)); }
            catch (IOException ex) { throw new IllegalStateException("Distribution invalide : descripteur illisible (" + ex.getMessage() + ")"); }
            try {
                distribution = Profile.named(p.getProperty("distribution", ""));
                // No list: the profile's capabilities. A list can only narrow them (it is intersected with the profile).
                String list = p.getProperty("capabilities");
                declared = list == null ? distribution.capabilities() : EnumSet.noneOf(Capability.class);
                if (list != null)
                    for (String c : list.split(","))
                        if (!c.isBlank()) declared.add(Capability.valueOf(c.strip().toUpperCase(Locale.ROOT)));
            } catch (IllegalArgumentException ex) {
                // Fail closed: a damaged descriptor never turns a restricted JAR into a standard one.
                throw new IllegalStateException("Distribution invalide : " + ex.getMessage());
            }
        }
        String mission = cliProfile != null ? cliProfile : env.get("LEGACYGUARD_PROFILE");
        return of(distribution, declared, mission, installed);
    }

    private static volatile Capabilities current;

    /** The capabilities of this run: loaded once from the JAR and the environment, or set by {@link #select}. */
    public static Capabilities current() {
        Capabilities c = current;
        if (c == null) synchronized (Capabilities.class) {
            if (current == null) current = load(System.getenv(), null);
            c = current;
        }
        return c;
    }

    static void setCurrentForTests(Capabilities c) { current = c; }

    /**
     * Command line: takes the profile selection out of the arguments, wherever it is ({@code --profile NAME} or
     * {@code --profile=NAME}), sets this run's capabilities and returns the remaining arguments. Never ignored: a
     * missing, empty or unknown name, a second selection, or any other option starting with --profile is an error;
     * a mission wider than the distribution is refused.
     */
    static String[] select(String[] args) {
        List<String> rest = new ArrayList<>();
        String profile = null;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            String value;
            if (a.equals("--profile")) {
                if (i + 1 >= args.length || args[i + 1].startsWith("-")) throw new IllegalArgumentException("--profile attend un nom de profil : " + names());
                value = args[++i];
            } else if (a.startsWith("--profile=")) {
                value = a.substring("--profile=".length());
            } else if (a.startsWith("--profile")) {
                throw new IllegalArgumentException("Option inconnue : " + a + " (sélection de profil : --profile NOM ou --profile=NOM)");
            } else { rest.add(a); continue; }
            if (profile != null) throw new IllegalArgumentException("Un seul profil par exécution : --profile donné deux fois");
            profile = Profile.named(value).id;   // empty or unknown: error, never the standard profile
        }
        current = load(System.getenv(), profile);
        return rest.toArray(String[]::new);
    }

    private static String names() { return Arrays.stream(Profile.values()).map(Profile::id).collect(Collectors.joining(", ")); }

    /**
     * The arguments of a command LegacyGuard suggests (relaunch on a free port, report, new analysis): with
     * {@code --profile MISSION} first when this run's mission is narrower than its distribution, so that the suggested
     * command does what this one does. Unchanged otherwise (the standard commands stay as in 2.3.2).
     */
    static String[] relaunchArguments(String... args) {
        Capabilities c = current();
        if (c.mission() == c.distribution()) return args;
        String[] out = new String[args.length + 2];
        out[0] = "--profile";
        out[1] = c.mission().id;
        System.arraycopy(args, 0, out, 2, args.length);
        return out;
    }

    public Profile distribution() { return distribution; }
    public Profile mission() { return mission; }
    public Set<Capability> effective() { return EnumSet.copyOf(effective.isEmpty() ? EnumSet.noneOf(Capability.class) : effective); }

    /** The decision for this operation and role (null role: command line). Capabilities first: no role brings back a missing one. */
    public Decision decide(Operation op, LocalAccess.Role role) {
        Set<Capability> missing = EnumSet.noneOf(Capability.class);
        for (Capability c : op.uses) if (!effective.contains(c)) missing.add(c);
        if (!missing.isEmpty()) {
            Capability first = missing.iterator().next();
            String why;
            if (!distribution.capabilities.contains(first) || !declared.contains(first))
                why = "non disponible dans la distribution « " + distribution.id + " »";
            else if (!installed.contains(first)) why = "module non installé dans cette distribution (« " + distribution.id + " »)";
            else why = "non activée pour la mission « " + mission.id + " » (distribution « " + distribution.id + " »)";
            return new Decision(false, Reason.UNAVAILABLE, "Fonction " + why + " : "
                    + missing.stream().map(Capability::label).collect(Collectors.joining(", ")) + ".", missing);
        }
        if (role != null && op.role != null && !role.allows(op.role))
            return new Decision(false, Reason.ROLE, "Insufficient local role", missing);
        return new Decision(true, Reason.ALLOWED, "", missing);
    }

    /** Command line: refuses the operation, before any side effect, when this distribution or mission lacks it. */
    public void require(Operation... ops) {
        for (Operation op : ops) {
            Decision d = decide(op, null);
            if (!d.allowed()) throw new Refused(d.message());
        }
    }

    /** What the interface needs, for this role: each operation allowed or not, and why (computed here, never in JavaScript). */
    Map<String,Object> operations(LocalAccess.Role role) {
        Map<String,Object> out = new LinkedHashMap<>();
        for (Operation op : Operation.values()) {
            if (op.role == null) continue;
            Decision d = decide(op, role);
            Map<String,Object> m = new LinkedHashMap<>();
            m.put("allowed", d.allowed());
            m.put("reason", d.reason().name());
            if (!d.allowed()) m.put("message", d.reason() == Reason.ROLE ? roleMessage(op.role) : d.message());
            out.put(op.name(), m);
        }
        return out;
    }

    private static String roleMessage(LocalAccess.Role role) {
        return switch (role) {
            case ADMIN -> "Opération réservée à l’administrateur";
            case REVIEWER -> "Opération réservée au validateur";
            case VIEWER -> "Session requise";
        };
    }

    /** Distribution, mission, capabilities and modules (installed, enabled, authorized for the mission), as JSON. */
    Map<String,Object> summary() {
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("version", AppInfo.version());
        out.put("distribution", distribution.id);
        out.put("mission", mission.id);
        out.put("declared", names(declared));
        out.put("installed", names(installed));
        out.put("effective", names(effective));
        List<Object> modules = new ArrayList<>();
        for (Module m : MODULES) {
            Map<String,Object> e = new LinkedHashMap<>();
            e.put("id", m.id());
            e.put("version", AppInfo.version());
            e.put("requires", m.requires());
            e.put("capabilities", names(m.capabilities()));
            e.put("formats", m.formats());
            e.put("limits", m.limits());
            e.put("access", m.access());
            e.put("network", m.network());
            e.put("tests", m.tests());
            if (m.capabilities().isEmpty()) {
                // A shared component: there when a module that needs it is.
                boolean needed = MODULES.stream().filter(o -> o.requires().contains(m.id()) && !o.capabilities().isEmpty())
                        .anyMatch(o -> installed.containsAll(o.capabilities()));
                e.put("installed", needed);
                e.put("enabled", needed);
                e.put("authorized", MODULES.stream().filter(o -> o.requires().contains(m.id()) && !o.capabilities().isEmpty())
                        .anyMatch(o -> effective.containsAll(o.capabilities())));
            } else {
                e.put("installed", installed.containsAll(m.capabilities()));
                e.put("enabled", enabled.containsAll(m.capabilities()));
                e.put("authorized", effective.containsAll(m.capabilities()));
            }
            modules.add(e);
        }
        out.put("modules", modules);
        return out;
    }

    private static List<String> names(Set<Capability> set) { return set.stream().map(Enum::name).toList(); }

    /** The pull request connector, loaded only when installed and allowed: absent from restricted JARs (lot 1). */
    PullRequestConnector pullRequestConnector() {
        require(Operation.GITHUB_PR);
        try {
            return (PullRequestConnector) Class.forName(CONNECTOR_GITHUB).getDeclaredConstructor().newInstance();
        } catch (ReflectiveOperationException | LinkageError ex) {
            throw new Refused("Fonction module non installé dans cette distribution (« " + distribution.id + " ») : "
                    + Capability.GITHUB_PR.label() + ".");
        }
    }
}
