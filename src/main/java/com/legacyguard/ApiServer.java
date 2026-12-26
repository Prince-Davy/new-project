package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;

/** Loopback-only HTTP service: deliberately unsuitable for public internet exposure. */
public final class ApiServer implements AutoCloseable {
    private static final int MAX_SBOM_BYTES = 2 * 1024 * 1024;
    /** Every pom.xml of a project, JSON-encoded (escaping included). */
    private static final int MAX_PROJECT_BYTES = 24 * 1024 * 1024;
    private final HttpServer server;
    private final ScanStore store;
    private final MavenEvidenceStore mavenEvidenceStore;
    /** The core inventory, or the online engine when this run may analyse online (module java-analysis). */
    private final Modules.Analyzer engine;
    /** Modules java-analysis (target check) and java-patch, loaded by name on first allowed use: absent from consultation. */
    private volatile Modules.CandidateCheck candidateVerifier;
    private volatile Modules.Patches patches;
    /** Loaded on first use, only when its module is installed and allowed: absent from restricted JARs. */
    private volatile PullRequestConnector github;
    private final LocalAccess localAccess = new LocalAccess();
    private final Path root;
    private final Capabilities capabilities;
    /** 3.0, lot 1C-2: display preferences, in the folder that holds the reports folder (never read from the environment). */
    private volatile PreferencesStore preferences;
    private static final int MAX_PREFERENCES_BYTES = PreferencesStore.MAX_BYTES;

    public ApiServer(int port, Path root, Path data, Modules.Analyzer engine) throws IOException {
        this(port, root, data, engine, null);
    }
    /** candidateVerifier: null to load module java-analysis's on first allowed use. */
    public ApiServer(int port, Path root, Path data, Modules.Analyzer engine, Modules.CandidateCheck candidateVerifier) throws IOException {
        this(port, root, data, engine, candidateVerifier, Capabilities.current());
    }
    /** capabilities: this distribution and mission; every route is decided against them before any side effect. */
    public ApiServer(int port, Path root, Path data, Modules.Analyzer engine, Modules.CandidateCheck candidateVerifier, Capabilities capabilities) throws IOException {
        this.capabilities = capabilities;
        this.candidateVerifier = candidateVerifier;
        this.root = root.toAbsolutePath().normalize();
        this.engine = engine;
        this.store = new ScanStore(data);
        this.mavenEvidenceStore = new MavenEvidenceStore(data.resolveSibling("maven-evidence"));
        Path preferencesDir = data.toAbsolutePath().normalize().getParent();
        // Test runs (LEGACYGUARD_TEST_ISOLATION=1) never start on the user's real folder.
        PreferencesStore.checkIsolation(preferencesDir, System.getenv(), System.getProperty("user.home"));
        this.preferences = new PreferencesStore(preferencesDir);
        this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 32);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/", this::route);
    }
    public int port() { return server.getAddress().getPort(); }
    /** The listening address: always 127.0.0.1 (tests check it, nothing else may be bound). */
    InetSocketAddress address() { return server.getAddress(); }
    /** Tests point the GitHub client at a local fake API. */
    void githubForTests(PullRequestConnector client) { this.github = client; }
    /**
     * 3.0, lot 1C-2: the Content-Type of PUT /api/v1/preferences, read as a media type (RFC 9110): exactly one header,
     * {@code application/json}, optionally one parameter {@code charset=utf-8} (bare or quoted), type and charset
     * case-insensitive (ASCII), optional spaces or tabs around ";" only. No space inside the type, around "=" or in the
     * value; any other type, parameter or repetition: refused (415) before the body is read.
     */
    static boolean jsonContentType(java.util.List<String> values) {
        return values != null && values.size() == 1 && JSON_CONTENT_TYPE.matcher(values.get(0)).matches();
    }
    private static final java.util.regex.Pattern JSON_CONTENT_TYPE = java.util.regex.Pattern.compile(
            "[ \\t]*application/json(?:[ \\t]*;[ \\t]*charset=(?:utf-8|\"utf-8\"))?[ \\t]*", java.util.regex.Pattern.CASE_INSENSITIVE);
    /** Tests make the preferences write fail (injected mover) on the same folder. */
    void preferencesForTests(PreferencesStore store) { this.preferences = store; }
    /** Tests count the patch generators' calls through their own module instance. */
    void patchesForTests(Modules.Patches patches) { this.patches = patches; }
    public void printAccessCodes() { System.out.println(localAccess.consoleHelp()); }
    String accessCodes() { return localAccess.consoleHelp(); }
    /** init --open: the report produced by that run, shown first after sign-in (never in the address). */
    private volatile String focusScan;
    void focus(String scanId) { this.focusScan = scanId; }
    private Map<String,Object> sessionBody(LocalAccess.Session signed, boolean withNotice) {
        Map<String,Object> body = new java.util.LinkedHashMap<>();
        body.put("authenticated", true);
        body.put("role", signed.role().name());
        body.put("csrfToken", signed.csrf());
        if (withNotice) body.put("notice", "Local ephemeral access only; no customer identity verification");
        body.put("idleTimeoutMinutes", 30);
        body.put("absoluteTimeoutHours", 8);
        if (focusScan != null) body.put("launchScan", focusScan);
        // What this session may do here (distribution ∩ mission ∩ role), decided by the server: the interface only shows it.
        body.put("distribution", capabilities.distribution().id());
        body.put("mission", capabilities.mission().id());
        body.put("operations", capabilities.operations(signed.role()));
        return body;
    }

    /**
     * The operation an API route performs, or null for a route outside the decision table (read with the Lecteur role
     * when it is a GET, else Administrateur, as before). Its role is the one each route required in 2.3.2.
     */
    static Capabilities.Operation operation(String method, String path, URI uri) {
        if (path.equals("/api/v1/evidence-review")) return method.equals("POST") ? Capabilities.Operation.EVIDENCE_REVIEW : null;
        if (path.equals("/api/v1/capabilities")) return method.equals("GET") ? Capabilities.Operation.REPORT_READ : null;
        // 3.0, lot 1C-2: the write is its own operation (never the fallback); GET needs a session only, like /session.
        if (path.equals("/api/v1/preferences")) return method.equals("PUT") ? Capabilities.Operation.PREFERENCES_WRITE : null;
        if (path.equals("/api/v1/scans")) {
            if (method.equals("GET")) return Capabilities.Operation.REPORT_READ;
            if (method.equals("POST")) return "true".equalsIgnoreCase(queryValue(uri, "online"))
                    ? Capabilities.Operation.SBOM_IMPORT_ONLINE : Capabilities.Operation.SBOM_IMPORT;
            return null;
        }
        if (!path.startsWith("/api/v1/scans/")) return null;
        String[] parts = path.split("/");
        if (parts.length == 5)
            return method.equals("GET") ? Capabilities.Operation.REPORT_READ : method.equals("DELETE") ? Capabilities.Operation.REPORT_DELETE : null;
        if (parts.length != 6) return null;
        return switch (method + " " + parts[5]) {
            case "GET report", "GET summary", "GET vulnerabilities.csv", "GET osv-gaps.csv", "GET dependencies.csv", "GET remediations.csv" -> Capabilities.Operation.REPORT_EXPORT;
            case "GET dependencies", "GET maven-evidence", "GET remediations", "GET compare" -> Capabilities.Operation.REPORT_READ;
            case "POST maven-evidence" -> Capabilities.Operation.MAVEN_EVIDENCE_IMPORT;
            case "POST verify-candidate" -> Capabilities.Operation.TARGET_VERIFY;
            case "POST pom-patch" -> Capabilities.Operation.PATCH_POM;
            case "POST project-patch" -> Capabilities.Operation.PATCH_PROJECT;
            case "POST github-pr" -> Capabilities.Operation.GITHUB_PR;
            default -> null;
        };
    }
    String localCodeForTests(LocalAccess.Role role) { return localAccess.testCode(role); }
    public void start() { server.start(); }
    @Override public void close() { server.stop(0); }

    private void route(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if (path.equals("/api/v1/health") && method.equals("GET")) { json(exchange, 200, Map.of("status", "UP", "mode", "localhost-only")); return; }
            // 3.0, lot 1C-2: before sign-in, the interface language only (validated code), never a session, path or source.
            if (path.equals("/api/v1/preferences/display")) {
                if (!method.equals("GET")) { error(exchange, 405, "Method not allowed"); return; }
                json(exchange, 200, Map.of("interfaceLanguage", preferences.read().interfaceLanguage().code())); return;
            }
            if (path.equals("/api/v1/session")) {
                if (method.equals("POST")) {
                    if (!LocalAccess.sameOrigin(exchange, port())) { error(exchange, 403, "Same-origin login required"); return; }
                    if (!"application/json".equalsIgnoreCase(String.valueOf(exchange.getRequestHeaders().getFirst("Content-Type")))) {
                        error(exchange, 415, "Content-Type must be application/json"); return;
                    }
                    byte[] bytes;
                    try (InputStream input=exchange.getRequestBody()) { bytes=input.readNBytes(2049); }
                    if (bytes.length > 2048) { error(exchange, 413, "Login input too large"); return; }
                    Map<String,Object> request=Json.object(Json.parse(new String(bytes,StandardCharsets.UTF_8)));
                    LocalAccess.Session signed=localAccess.signIn(Json.string(request.get("role")),Json.string(request.get("code")));
                    exchange.getResponseHeaders().set("Set-Cookie",localAccess.cookie(signed));
                    json(exchange, 200, sessionBody(signed, true)); return;
                }
                LocalAccess.Session signed=localAccess.current(exchange);
                if (method.equals("GET")) {
                    if (signed==null) { error(exchange, 401, "Authentication required"); return; }
                    json(exchange,200,sessionBody(signed, false)); return;
                }
                if (method.equals("DELETE")) {
                    if (signed==null) { error(exchange, 401, "Authentication required"); return; }
                    if (!LocalAccess.sameOrigin(exchange,port()) || !LocalAccess.csrf(exchange,signed)) {
                        error(exchange,403,"Invalid session CSRF proof"); return;
                    }
                    localAccess.signOut(signed);
                    exchange.getResponseHeaders().set("Set-Cookie",localAccess.clearCookie());
                    json(exchange,200,Map.of("authenticated",false)); return;
                }
                error(exchange,405,"Method not allowed"); return;
            }
            if (path.startsWith("/api/v1/")) {
                LocalAccess.Session signed=localAccess.current(exchange);
                if (signed==null) { error(exchange,401,"Authentication required"); return; }
                // One decision before any side effect: distribution and mission first (no role brings back a missing
                // function), then the role. A refusal for this distribution is told apart from a role refusal.
                Capabilities.Operation op = operation(method, path, exchange.getRequestURI());
                if (op != null) {
                    var decision = capabilities.decide(op, signed.role());
                    if (decision.reason() == Capabilities.Reason.UNAVAILABLE) {
                        Map<String,Object> refusal = new java.util.LinkedHashMap<>();
                        refusal.put("error", decision.message());
                        refusal.put("reason", "UNAVAILABLE");
                        refusal.put("operation", op.name());
                        refusal.put("distribution", capabilities.distribution().id());
                        refusal.put("mission", capabilities.mission().id());
                        json(exchange, 403, refusal); return;
                    }
                    if (!decision.allowed()) { error(exchange,403,"Insufficient local role"); return; }
                } else if (!signed.role().allows("GET".equals(method) ? LocalAccess.Role.VIEWER : LocalAccess.Role.ADMIN)) {
                    error(exchange,403,"Insufficient local role"); return;
                }
                if (!"GET".equals(method) && (!LocalAccess.sameOrigin(exchange,port()) || !LocalAccess.csrf(exchange,signed))) {
                    error(exchange,403,"Invalid session CSRF proof"); return;
                }
            }
            // 3.0, lot 1C-2: display preferences. The session, the PREFERENCES_WRITE decision, same origin and CSRF were
            // checked just above (in that order); then the type, the size and the strict body, all before any write.
            if (path.equals("/api/v1/preferences")) {
                if (method.equals("GET")) { json(exchange, 200, preferences.read().toMap()); return; }
                if (!method.equals("PUT")) { error(exchange, 405, "Method not allowed"); return; }
                if (!jsonContentType(exchange.getRequestHeaders().get("Content-Type"))) {
                    error(exchange, 415, "Content-Type must be application/json"); return;
                }
                byte[] bytes;
                try (InputStream input = exchange.getRequestBody()) { bytes = input.readNBytes(MAX_PREFERENCES_BYTES + 1); }
                if (bytes.length > MAX_PREFERENCES_BYTES) { error(exchange, 413, "Preferences exceed 1 KiB"); return; }
                ReportLanguage[] wanted = PreferencesStore.parseRequest(bytes);
                try {
                    json(exchange, 200, preferences.write(wanted[0], wanted[1]).toMap());
                } catch (IOException ex) {
                    System.err.println("Préférences d'affichage non enregistrées : écriture impossible, réglages précédents conservés.");
                    error(exchange, 500, "Preferences not saved; previous settings kept");
                }
                return;
            }
            // V1.0: bounded, non-persistent, read-only review of public CI evidence.
            if (path.equals("/api/v1/evidence-review")) {
                if (!method.equals("POST")) { error(exchange, 405, "Method not allowed"); return; }
                if (!"application/zip".equalsIgnoreCase(String.valueOf(exchange.getRequestHeaders().getFirst("Content-Type")))) {
                    error(exchange, 415, "Content-Type must be application/zip"); return;
                }
                if (!LocalAccess.sameOrigin(exchange, port())) {
                    error(exchange, 403, "Cross-origin evidence submission refused"); return;
                }
                String expectedDigest = exchange.getRequestHeaders().getFirst("X-Manifest-SHA256");
                if (expectedDigest == null || !expectedDigest.matches("[0-9a-f]{64}")) {
                    error(exchange, 400, "External manifest SHA-256 required"); return;
                }
                byte[] evidenceBytes;
                try (InputStream input = exchange.getRequestBody()) { evidenceBytes = input.readNBytes(MAX_SBOM_BYTES + 1); }
                if (evidenceBytes.length > MAX_SBOM_BYTES) { error(exchange, 413, "Evidence ZIP exceeds 2 MiB limit"); return; }
                json(exchange, 200, EvidenceBundleReview.review(evidenceBytes, expectedDigest)); return;
            }
            if (path.equals("/api/v1/capabilities") && method.equals("GET")) {
                Map<String,Object> body = new java.util.LinkedHashMap<>(capabilities.summary());
                body.put("operations", capabilities.operations(localAccess.current(exchange).role()));
                json(exchange, 200, body); return;
            }
            if (path.equals("/api/v1/scans")) {
                if (method.equals("GET")) {
                    json(exchange, 200, store.list().stream().map(s -> s.toMap(false)).toList()); return;
                }
                if (method.equals("POST")) {
                    if (!String.valueOf(exchange.getRequestHeaders().getFirst("Content-Type")).toLowerCase().startsWith("application/json")) {
                        error(exchange, 415, "Content-Type must be application/json"); return;
                    }
                    byte[] content;
                    try (InputStream input = exchange.getRequestBody()) { content = input.readNBytes(MAX_SBOM_BYTES + 1); }
                    if (content.length > MAX_SBOM_BYTES) { error(exchange, 413, "SBOM exceeds 2 MiB limit"); return; }
                    if (content.length == 0) { error(exchange, 400, "Empty SBOM"); return; }
                    boolean online = "true".equalsIgnoreCase(queryValue(exchange.getRequestURI(), "online"));
                    Scan scan = engine.scan(new String(content, StandardCharsets.UTF_8), online);
                    store.save(scan);
                    json(exchange, 201, scan.toMap(true)); return;
                }
                error(exchange, 405, "Method not allowed"); return;
            }
            if (path.startsWith("/api/v1/scans/")) {
                String[] parts = path.split("/");
                if (parts.length < 5 || parts.length > 6) { error(exchange, 404, "Not found"); return; }
                String id = parts[4];
                try { UUID.fromString(id); } catch (IllegalArgumentException ex) { error(exchange, 400, "Invalid scan ID"); return; }
                if (parts.length == 6 && "report".equals(parts[5]) && method.equals("GET")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    ReportLanguage language = reportLanguage(exchange);
                    exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=legacyguard-" + id + language.fileSuffix() + ".html");
                    send(exchange, 200, "text/html; charset=utf-8", HtmlReport.render(found.get(), language).getBytes(StandardCharsets.UTF_8)); return;
                }
                if (parts.length == 6 && "summary".equals(parts[5]) && method.equals("GET")) {
                    // 3.0: executive summary, standalone A4 HTML (FR/EN), same contract as the technical report.
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    ReportLanguage language = reportLanguage(exchange);
                    exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=legacyguard-" + id + language.fileSuffix() + "-summary.html");
                    send(exchange, 200, "text/html; charset=utf-8", ExecutiveSummaryHtml.render(found.get(), language).getBytes(StandardCharsets.UTF_8)); return;
                }
                if (parts.length == 6 && "vulnerabilities.csv".equals(parts[5]) && method.equals("GET")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    ReportLanguage language = reportLanguage(exchange);
                    exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=legacyguard-" + id + language.fileSuffix() + "-vulnerabilities.csv");
                    send(exchange, 200, "text/csv; charset=utf-8", ReportExports.vulnerabilitiesCsv(found.get(), language).getBytes(StandardCharsets.UTF_8)); return;
                }
                if (parts.length == 6 && "osv-gaps.csv".equals(parts[5]) && method.equals("GET")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    ReportLanguage language = reportLanguage(exchange);
                    exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=legacyguard-" + id + language.fileSuffix() + "-osv-gaps.csv");
                    send(exchange, 200, "text/csv; charset=utf-8",
                            ReportExports.osvGapsCsv(found.get(), language).getBytes(StandardCharsets.UTF_8)); return;
                }
                if (parts.length == 6 && "dependencies".equals(parts[5]) && method.equals("GET")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    ReportLanguage language = reportLanguage(exchange);
                    json(exchange, 200, ReportLanguage.render(language, () -> DependencyGraph.forScan(found.get()))); return;
                }
                if (parts.length == 6 && "dependencies.csv".equals(parts[5]) && method.equals("GET")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    ReportLanguage language = reportLanguage(exchange);
                    exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=legacyguard-" + id + language.fileSuffix() + "-dependencies.csv");
                    send(exchange, 200, "text/csv; charset=utf-8", ReportExports.dependenciesCsv(found.get(), language).getBytes(StandardCharsets.UTF_8)); return;
                }
                if (parts.length == 6 && "maven-evidence".equals(parts[5])) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    if (method.equals("GET")) {
                        json(exchange, 200, mavenEvidenceStore.find(id).orElse(Map.of("status", "NOT_IMPORTED",
                                "notice", "Import dependency:tree JSON and optionally effective-pom XML for this scan.")));
                        return;
                    }
                    if (method.equals("POST")) {
                        if (!String.valueOf(exchange.getRequestHeaders().getFirst("Content-Type")).toLowerCase().startsWith("application/json")) {
                            error(exchange, 415, "Content-Type must be application/json"); return;
                        }
                        byte[] bytes;
                        try (InputStream input = exchange.getRequestBody()) { bytes = input.readNBytes(MAX_SBOM_BYTES + 1); }
                        if (bytes.length > MAX_SBOM_BYTES) { error(exchange, 413, "Maven evidence exceeds 2 MiB limit"); return; }
                        Map<String,Object> body = Json.object(Json.parse(new String(bytes, StandardCharsets.UTF_8)));
                        Map<String,Object> evidence = MavenEvidence.analyze(found.get().toMap(true), body);
                        mavenEvidenceStore.save(id, evidence);
                        json(exchange, 200, evidence); return;
                    }
                    error(exchange, 405, "Method not allowed"); return;
                }
                if (parts.length == 6 && "remediations".equals(parts[5]) && method.equals("GET")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    ReportLanguage language = reportLanguage(exchange);
                    json(exchange, 200, ReportLanguage.render(language, () -> RemediationPlanner.forScan(found.get()))); return;
                }
                if (parts.length == 6 && "verify-candidate".equals(parts[5]) && method.equals("POST")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    if (!String.valueOf(exchange.getRequestHeaders().getFirst("Content-Type")).toLowerCase().startsWith("application/json")) {
                        error(exchange, 415, "Content-Type must be application/json"); return;
                    }
                    byte[] bytes;
                    try (InputStream input = exchange.getRequestBody()) { bytes = input.readNBytes(2049); }
                    if (bytes.length > 2048) { error(exchange, 413, "Candidate request exceeds 2 KiB"); return; }
                    Map<String,Object> body = Json.object(Json.parse(new String(bytes, StandardCharsets.UTF_8)));
                    Modules.CandidateCheck verifier = candidateVerifier;
                    if (verifier == null) candidateVerifier = verifier = Modules.candidates(capabilities);
                    json(exchange, 200, verifier.verify(found.get(), Json.string(body.get("component")),
                            Json.string(body.get("currentVersion")), Json.string(body.get("candidateVersion")))); return;
                }
                // The client's pom.xml is read in memory, patched and returned; it is never stored.
                if (parts.length == 6 && "pom-patch".equals(parts[5]) && method.equals("POST")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    String type = String.valueOf(exchange.getRequestHeaders().getFirst("Content-Type")).toLowerCase();
                    if (!type.startsWith("application/xml") && !type.startsWith("text/xml")) {
                        error(exchange, 415, "Content-Type must be application/xml"); return;
                    }
                    byte[] bytes;
                    try (InputStream input = exchange.getRequestBody()) { bytes = input.readNBytes(MAX_SBOM_BYTES + 1); }
                    if (bytes.length > MAX_SBOM_BYTES) { error(exchange, 413, "pom.xml exceeds the size limit"); return; }
                    String query = String.valueOf(exchange.getRequestURI().getRawQuery());
                    String mode = query.contains("mode=extended") ? "extended" : "compatible";
                    try {
                        json(exchange, 200, patches(Capabilities.Operation.PATCH_POM).pom(new String(bytes, StandardCharsets.UTF_8), found.get(), mode));
                    } catch (IllegalArgumentException | IllegalStateException ex) {
                        error(exchange, 400, ex.getMessage());
                    }
                    return;
                }
                // Every pom.xml of a multi-module project, {"files":[{"path","content"}]}: patched in memory, never stored.
                if (parts.length == 6 && "project-patch".equals(parts[5]) && method.equals("POST")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    String type = String.valueOf(exchange.getRequestHeaders().getFirst("Content-Type")).toLowerCase();
                    if (!type.startsWith("application/json")) { error(exchange, 415, "Content-Type must be application/json"); return; }
                    byte[] bytes;
                    try (InputStream input = exchange.getRequestBody()) { bytes = input.readNBytes(MAX_PROJECT_BYTES + 1); }
                    if (bytes.length > MAX_PROJECT_BYTES) { error(exchange, 413, "Project exceeds the size limit"); return; }
                    String query = String.valueOf(exchange.getRequestURI().getRawQuery());
                    String mode = query.contains("mode=extended") ? "extended" : "compatible";
                    try {
                        var body = Json.object(Json.parse(new String(bytes, StandardCharsets.UTF_8)));
                        // Build files and resources are read by module java-patch, by its own rules and limits.
                        json(exchange, 200, patches(Capabilities.Operation.PATCH_PROJECT).project(body, found.get(), mode));
                    } catch (IllegalArgumentException | IllegalStateException | ClassCastException ex) {
                        error(exchange, 400, ex.getMessage() == null ? "Requête invalide" : ex.getMessage());
                    }
                    return;
                }
                // Pull request in the client's GitHub repository. The token is used for this request only, never stored.
                if (parts.length == 6 && "github-pr".equals(parts[5]) && method.equals("POST")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    String type = String.valueOf(exchange.getRequestHeaders().getFirst("Content-Type")).toLowerCase();
                    if (!type.startsWith("application/json")) { error(exchange, 415, "Content-Type must be application/json"); return; }
                    byte[] bytes;
                    try (InputStream input = exchange.getRequestBody()) { bytes = input.readNBytes(8 * 1024 + 1); }
                    if (bytes.length > 8 * 1024) { error(exchange, 413, "Request exceeds the size limit"); return; }
                    try {
                        var body = Json.object(Json.parse(new String(bytes, StandardCharsets.UTF_8)));
                        PullRequestConnector connector = github;
                        if (connector == null) github = connector = capabilities.pullRequestConnector();
                        json(exchange, 200, connector.open(found.get(), Json.string(body.get("repository")), Json.string(body.get("baseBranch")),
                                Json.string(body.get("mode")), Json.string(body.get("token")), !Boolean.FALSE.equals(body.get("draft"))));
                    } catch (Capabilities.Refused ex) {
                        error(exchange, 403, ex.getMessage());
                    } catch (PullRequestConnector.ConnectorException ex) {
                        error(exchange, ex.status, ex.getMessage());
                    } catch (IllegalArgumentException | ClassCastException ex) {
                        error(exchange, 400, "Requête invalide");
                    }
                    return;
                }
                if (parts.length == 6 && "remediations.csv".equals(parts[5]) && method.equals("GET")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    ReportLanguage language = reportLanguage(exchange);
                    exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=legacyguard-" + id + language.fileSuffix() + "-remediations.csv");
                    send(exchange, 200, "text/csv; charset=utf-8", ReportExports.remediationsCsv(found.get(), language).getBytes(StandardCharsets.UTF_8)); return;
                }
                if (parts.length == 6 && "compare".equals(parts[5]) && method.equals("GET")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    var previous = store.list().stream().filter(s -> s.project().equals(found.get().project())
                            && s.createdAt().compareTo(found.get().createdAt()) < 0).findFirst();
                    if (previous.isEmpty()) { json(exchange, 200, Map.of("comparable", false,
                            "message", "No previous scan of this application exists")); return; }
                    json(exchange, 200, ScanComparison.compare(previous.get(), found.get())); return;
                }
                if (parts.length == 5 && method.equals("GET")) {
                    var found = store.find(id);
                    if (found.isEmpty()) { error(exchange, 404, "Scan not found"); return; }
                    // 3.0, lot 1C-2: ?lang as for the exports; only the producers' texts follow it (26 listed paths).
                    ReportLanguage language = reportLanguage(exchange);
                    json(exchange, 200, ReportLanguage.render(language, () -> found.get().toMap(true))); return;
                }
                if (parts.length == 5 && method.equals("DELETE")) {
                    if (!store.delete(id)) { error(exchange, 404, "Scan not found"); return; }
                    mavenEvidenceStore.delete(id);
                    json(exchange, 200, Map.of("deleted", true)); return;
                }
                error(exchange, 405, "Method not allowed"); return;
            }
            if (!method.equals("GET")) { error(exchange, 405, "Method not allowed"); return; }
            String resource = switch (path) {
                case "/", "/index.html" -> "web/index.html";
                case "/app.js" -> "web/app.js";
                case "/decision.js" -> "web/decision.js";
                case "/maven-evidence.js" -> "web/maven-evidence.js";
                case "/evidence-review.js" -> "web/evidence-review.js";
                case "/access.js" -> "web/access.js";
                case "/locale-fr.js" -> "web/locale-fr.js";
                case "/styles.css" -> "web/styles.css";
                case "/sample" -> "samples/demo-sbom.json";
                default -> "";
            };
            if (resource.isEmpty()) { error(exchange, 404, "Not found"); return; }
            byte[] content = asset(resource);
            if (content == null) { error(exchange, 404, "Asset missing"); return; }
            String type = resource.endsWith(".js") ? "application/javascript; charset=utf-8" :
                    resource.endsWith(".css") ? "text/css; charset=utf-8" :
                    resource.endsWith(".json") ? "application/json; charset=utf-8" : "text/html; charset=utf-8";
            send(exchange, 200, type, content);
        } catch (Capabilities.Refused ex) {
            // A module that this distribution should hold and does not: refused like any absent function, never a 500.
            Map<String,Object> refusal = new java.util.LinkedHashMap<>();
            refusal.put("error", ex.getMessage());
            refusal.put("reason", "UNAVAILABLE");
            refusal.put("distribution", capabilities.distribution().id());
            refusal.put("mission", capabilities.mission().id());
            json(exchange, 403, refusal);
        } catch (IllegalArgumentException ex) {
            error(exchange, 400, safeMessage(ex));
        } catch (Exception ex) {
            System.err.println("Request failure: " + ex.getClass().getSimpleName());
            error(exchange, 500, "Internal server error");
        } finally { exchange.close(); }
    }

    /**
     * A web asset from the fixed list above: from the sources folder when present (development), otherwise from the
     * released jar, so java -jar legacyguard.jar works from any directory.
     */
    private byte[] asset(String resource) throws IOException {
        Path file = root.resolve(resource).normalize();
        if (file.startsWith(root) && Files.isRegularFile(file)) return Files.readAllBytes(file);
        try (var in = ApiServer.class.getResourceAsStream("/" + resource)) {
            return in == null ? null : in.readAllBytes();
        }
    }

    private static String safeMessage(IllegalArgumentException ex) {
        String message = ex.getMessage();
        if (message == null) return "Invalid request";
        return message.length() < 180 ? message : message.substring(0, 180);
    }
    private static String queryValue(URI uri, String key) {
        String query = uri.getRawQuery();
        if (query == null) return "";
        for (String piece : query.split("&")) {
            String[] kv = piece.split("=", 2);
            if (key.equals(kv[0])) return kv.length == 2 ? kv[1] : "";
        }
        return "";
    }
    private static void error(HttpExchange exchange, int code, String message) throws IOException {
        json(exchange, code, Map.of("error", message));
    }
    /**
     * ?lang= of a report or export (3.0, lot 1C-1): absent means French, as before; fr or en; anything else is a 400
     * (IllegalArgumentException), before any byte is sent. Only one lang parameter is read; others are refused.
     */
    static ReportLanguage reportLanguage(HttpExchange exchange) {
        String query = exchange.getRequestURI().getRawQuery();
        String value = null;
        if (query != null) for (String pair : query.split("&", -1)) {
            if (!pair.equals("lang") && !pair.startsWith("lang=")) continue;
            // ?lang (no value), ?lang= (empty) and a repeated lang are refused like an unknown language: 400, no effect.
            if (value != null) throw new IllegalArgumentException("Langue de rapport non prise en charge. Langues disponibles : fr, en.");
            value = pair.equals("lang") ? "" : pair.substring("lang=".length());
        }
        return ReportLanguage.parse(value);
    }

    /** Module java-patch, loaded on first allowed use (the route was decided before), then kept. */
    private Modules.Patches patches(Capabilities.Operation op) {
        Modules.Patches p = patches;
        if (p == null) patches = p = Modules.patches(capabilities, op);
        return p;
    }

    private static void json(HttpExchange exchange, int code, Object data) throws IOException {
        send(exchange, code, "application/json; charset=utf-8", Json.stringify(data).getBytes(StandardCharsets.UTF_8));
    }
    private static void send(HttpExchange exchange, int code, String type, byte[] bytes) throws IOException {
        var headers = exchange.getResponseHeaders();
        headers.set("Content-Type", type);
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("Cache-Control", "no-store");
        headers.set("X-Frame-Options", "DENY");
        headers.set("Cross-Origin-Resource-Policy", "same-origin");
        headers.set("Cross-Origin-Opener-Policy", "same-origin");
        headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        headers.set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
        exchange.sendResponseHeaders(code, bytes.length);
        try (var out = exchange.getResponseBody()) { out.write(bytes); }
    }
}