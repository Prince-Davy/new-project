package com.legacyguard;

import com.legacyguard.GitHubPullRequest.GitHubException;
import com.legacyguard.ProjectPatcher.PomFile;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Pull request in the client's repository, against a local fake of the GitHub API. No network. */
public final class GitHubPullRequestTests {
    private static void ok(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    static final String TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
    static final String C0 = "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0", T0 = "7070707070707070707070707070707070707070",
            T1 = "7171717171717171717171717171717171717171", C1 = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";

    /** In-memory repository acme/erp: the multi-module project of ProjectPatcherTests plus files that must be ignored. */
    static final class FakeGitHub implements AutoCloseable {
        final HttpServer server;
        final Map<String,String> files = new LinkedHashMap<>();
        final Map<String,String> modes = new LinkedHashMap<>();
        final List<String> requests = new ArrayList<>();
        final List<String> authorizations = new ArrayList<>();
        Map<String,Object> postedTree, postedCommit, postedPull;
        final List<String> refs = new ArrayList<>();
        boolean truncated, rejectToken, forbidWrites;
        final List<Object> openPulls = new ArrayList<>();
        byte[] rawPom;   // optional non-UTF-8 pom.xml content

        FakeGitHub() throws Exception {
            for (PomFile f : ProjectPatcherTests.project()) { files.put(f.path(), f.text()); modes.put(f.path(), "100644"); }
            modes.put("tools/pom.xml", "100755");
            files.put("batch/worker/src/test/resources/fixture/pom.xml", ProjectPatcherTests.WORKER);
            files.put("web/target/classes/META-INF/maven/pom.xml", ProjectPatcherTests.WORKER);
            files.put("README.md", "# ERP");
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", this::handle);
            server.start();
        }
        URI api() { return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/"); }
        public void close() { server.stop(0); }

        private void send(HttpExchange e, int status, Object body) throws java.io.IOException {
            byte[] bytes = Json.stringify(body).getBytes(StandardCharsets.UTF_8);
            e.sendResponseHeaders(status, bytes.length);
            e.getResponseBody().write(bytes);
            e.close();
        }

        private String blobSha(String path) { return String.format("%040x", new java.math.BigInteger(1, path.getBytes(StandardCharsets.UTF_8)).mod(java.math.BigInteger.TWO.pow(160))); }

        private void handle(HttpExchange e) throws java.io.IOException {
            String method = e.getRequestMethod(), path = e.getRequestURI().getPath(), query = String.valueOf(e.getRequestURI().getQuery());
            requests.add(method + " " + path);
            authorizations.add(String.valueOf(e.getRequestHeaders().getFirst("Authorization")));
            String body = new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if (rejectToken) { send(e, 401, Map.of("message", "Bad credentials " + TOKEN)); return; }
            if (forbidWrites && method.equals("POST")) { send(e, 403, Map.of("message", "Write access to this path is not permitted")); return; }
            String prefix = "/repos/acme/erp";
            if (!path.startsWith(prefix)) { send(e, 404, Map.of("message", "Not Found")); return; }
            String rest = path.substring(prefix.length());
            switch (method + " " + rest) {
                case "GET " -> send(e, 200, Map.of("default_branch", "main", "full_name", "acme/erp"));
                case "GET /git/ref/heads/main", "GET /git/ref/heads/release/2.x" -> send(e, 200, Map.of("object", Map.of("sha", C0, "type", "commit")));
                case "GET /git/commits/" + C0 -> send(e, 200, Map.of("sha", C0, "tree", Map.of("sha", T0)));
                case "GET /git/trees/" + T0 -> {
                    ok("recursive=1".equals(query), "tree read recursively");
                    List<Object> entries = new ArrayList<>();
                    entries.add(Map.of("path", "batch", "type", "tree", "mode", "040000", "sha", "aa".repeat(20)));
                    for (var f : files.entrySet())
                        entries.add(Map.of("path", f.getKey(), "type", "blob", "mode", modes.getOrDefault(f.getKey(), "100644"),
                                "sha", blobSha(f.getKey()), "size", f.getValue().length()));
                    send(e, 200, Map.of("sha", T0, "tree", entries, "truncated", truncated));
                }
                case "POST /git/trees" -> { postedTree = Json.object(Json.parse(body)); send(e, 201, Map.of("sha", T1)); }
                case "POST /git/commits" -> { postedCommit = Json.object(Json.parse(body)); send(e, 201, Map.of("sha", C1)); }
                case "POST /git/refs" -> {
                    String ref = Json.string(Json.object(Json.parse(body)).get("ref"));
                    if (refs.isEmpty() && !ref.matches(".*-\\d$")) { refs.add("existing:" + ref); send(e, 422, Map.of("message", "Reference already exists")); return; }
                    refs.add(ref);
                    send(e, 201, Map.of("ref", ref, "object", Map.of("sha", C1)));
                }
                case "GET /pulls" -> send(e, 200, openPulls);
                case "POST /pulls" -> {
                    postedPull = Json.object(Json.parse(body));
                    send(e, 201, Map.of("number", 42, "html_url", "https://github.com/acme/erp/pull/42"));
                }
                default -> {
                    if (method.equals("GET") && rest.startsWith("/git/blobs/")) {
                        String sha = rest.substring("/git/blobs/".length());
                        for (var f : files.entrySet())
                            if (blobSha(f.getKey()).equals(sha)) {
                                byte[] content = rawPom != null && f.getKey().equals("api/pom.xml") ? rawPom : f.getValue().getBytes(StandardCharsets.UTF_8);
                                send(e, 200, Map.of("sha", sha, "encoding", "base64", "content", Base64.getMimeEncoder().encodeToString(content)));
                                return;
                            }
                    }
                    send(e, 404, Map.of("message", "Not Found"));
                }
            }
        }
    }

    /** The sample scan, as if its SBOM described the project with this artifactId. */
    static ScanModel.Scan named(String project) {
        var map = new LinkedHashMap<String,Object>(OverrideSnippetsTests.sample().toMap(true));
        map.put("project", project);
        return ScanModel.Scan.fromMap(map);
    }

    private static GitHubException refused(Runnable action) {
        try { action.run(); } catch (GitHubException ex) { return ex; }
        throw new AssertionError("accepted");
    }

    @SuppressWarnings("unchecked")
    private static void creates() throws Exception {
        try (FakeGitHub fake = new FakeGitHub()) {
            var client = new GitHubPullRequest(fake.api());
            var scan = named("parent");
            var result = client.open(scan, new GitHubPullRequest.Request("https://github.com/acme/erp.git", "", "compatible", TOKEN, true));
            ok("CREATED".equals(result.get("status")) && "https://github.com/acme/erp/pull/42".equals(result.get("url"))
                    && Integer.valueOf(42).equals(((Number) result.get("number")).intValue()), "pull request created: " + result);
            ok("main".equals(result.get("baseBranch")) && C0.equals(result.get("baseCommit")), "default branch and exact commit read");
            String stem = "legacyguard/compatible-" + scan.id().substring(0, 8);
            ok((stem + "-2").equals(result.get("branch")) && fake.refs.equals(List.of("existing:refs/heads/" + stem, "refs/heads/" + stem + "-2")),
                    "an existing branch is never overwritten, the next name is used: " + fake.refs);
            ok(fake.authorizations.stream().allMatch(a -> a.equals("Bearer " + TOKEN)), "the token is sent to the GitHub API only as Bearer");
            ok(!Json.stringify(result).contains(TOKEN), "the token never appears in the result");

            // Exactly the files ProjectPatcher changes, written on top of the commit that was read.
            ok(T0.equals(fake.postedTree.get("base_tree")), "new tree based on the tree that was read");
            Map<String,Map<String,Object>> written = new LinkedHashMap<>();
            for (Object raw : (List<Object>) fake.postedTree.get("tree")) { var t = Json.object(raw); written.put(Json.string(t.get("path")), t); }
            var expected = ProjectPatcher.patch(ProjectPatcherTests.project(), scan, "compatible");
            Map<String,String> expectedFiles = new LinkedHashMap<>();
            for (Object raw : (List<Object>) expected.get("files")) {
                var f = Json.object(raw);
                if (Boolean.TRUE.equals(f.get("changed"))) expectedFiles.put(Json.string(f.get("path")), Json.string(f.get("patchedPom")));
            }
            ok(written.keySet().equals(expectedFiles.keySet()), "written files: " + written.keySet() + " expected " + expectedFiles.keySet());
            for (var e : expectedFiles.entrySet()) ok(e.getValue().equals(written.get(e.getKey()).get("content")), "content of " + e.getKey());
            ok("100755".equals(written.get("tools/pom.xml").get("mode")) && "100644".equals(written.get("pom.xml").get("mode")), "file modes kept");
            ok(written.keySet().stream().noneMatch(p -> p.contains("src/test") || p.contains("target/")), "fixtures and build output never written");
            ok(List.of(C0).equals(fake.postedCommit.get("parents")) && T1.equals(fake.postedCommit.get("tree")), "commit on top of the commit read");
            ok(Json.string(fake.postedCommit.get("message")).startsWith("LegacyGuard : correctifs de sécurité des dépendances (bloc compatible)"), "commit message");

            String body = Json.string(fake.postedPull.get("body"));
            ok("main".equals(fake.postedPull.get("base")) && (stem + "-2").equals(fake.postedPull.get("head")) && Boolean.TRUE.equals(fake.postedPull.get("draft")),
                    "draft pull request from the new branch to the base branch: " + fake.postedPull);
            ok(body.contains("| `batch/worker/pom.xml` | ch.qos.logback:logback-core | 1.2.3 → **1.2.13** | version déclarée |"),
                    "changes table in the description:\n" + body);
            ok(body.contains("du 2026-12-19 00:00 UTC — "), "readable analysis date:\n" + body);
            ok(body.contains("Estimation après fusion : **") && body.contains("### Avant de fusionner") && !body.contains(TOKEN), "estimate and checklist, no token");
            ok(fake.requests.stream().filter(r -> r.startsWith("GET /repos/acme/erp/git/blobs/")).count() == 7,
                    "pom.xml files are downloaded except build output (target/), the src/test fixture is read then left out: " + fake.requests);

            var release = client.open(scan, new GitHubPullRequest.Request("acme/erp", "release/2.x", "extended", TOKEN, false));
            ok("release/2.x".equals(release.get("baseBranch")) && "release/2.x".equals(fake.postedPull.get("base"))
                    && Boolean.FALSE.equals(fake.postedPull.get("draft")) && Json.string(release.get("branch")).startsWith("legacyguard/extended-"),
                    "explicit base branch, extended mode, ready for review: " + release);
        }
    }

    /** Nothing to change but part of the dependencies unchecked on OSV: reported as incomplete, never as a validation. */
    private static void incompleteNothingToDo() throws Exception {
        try (FakeGitHub fake = new FakeGitHub()) {
            var map = new LinkedHashMap<String,Object>(named("parent").toMap(true));
            map.put("vulnerabilities", List.of());
            map.put("status", "PARTIAL");
            map.put("osvCoverage", Map.of("available", true, "total", 8, "queried", 3));
            var result = new GitHubPullRequest(fake.api()).open(ScanModel.Scan.fromMap(map), new GitHubPullRequest.Request("acme/erp", "", "compatible", TOKEN, true));
            ok("NOTHING_TO_DO".equals(result.get("status")) && Boolean.FALSE.equals(result.get("analysisComplete")), "incomplete: " + result);
            ok(String.valueOf(result.get("notes")).contains("Analyse incomplète : 5 dépendance(s) sur 8"), "reason given: " + result.get("notes"));
            ok(fake.requests.stream().noneMatch(r -> r.startsWith("POST")), "nothing written");
            var full = new GitHubPullRequest(fake.api()).open(named("parent"), new GitHubPullRequest.Request("acme/erp", "", "compatible", TOKEN, true));
            ok(Boolean.TRUE.equals(full.get("analysisComplete")), "complete analysis flagged as such");
        }
    }

    /** Running twice on the same branch: the open LegacyGuard pull request is reported, no second branch or PR. */
    private static void noDuplicatePullRequest() throws Exception {
        try (FakeGitHub fake = new FakeGitHub()) {
            var request = new GitHubPullRequest.Request("acme/erp", "", "compatible", TOKEN, true);
            var first = new GitHubPullRequest(fake.api()).open(named("parent"), request);
            ok("CREATED".equals(first.get("status")), "first run creates: " + first);
            String body = Json.string(fake.postedPull.get("body"));
            ok(body.contains(GitHubPullRequest.MARKER + first.get("fingerprint")), "fingerprint recorded in the description");
            fake.openPulls.add(Map.of("number", 42, "html_url", "https://github.com/acme/erp/pull/42",
                    "head", Map.of("ref", String.valueOf(first.get("branch"))), "body", body));
            int posts = (int) fake.requests.stream().filter(r -> r.startsWith("POST ")).count();
            var second = new GitHubPullRequest(fake.api()).open(named("parent"), request);
            ok("ALREADY_OPEN".equals(second.get("status")) && ((Number) second.get("number")).intValue() == 42, "existing pull request reported: " + second);
            ok(fake.requests.stream().filter(r -> r.startsWith("POST ")).count() == posts, "nothing written the second time");
            var extended = new GitHubPullRequest(fake.api()).open(named("parent"), new GitHubPullRequest.Request("acme/erp", "", "extended", TOKEN, true));
            ok("CREATED".equals(extended.get("status")), "other changes (extended mode) still create their own pull request");
        }
    }

    /** A Gradle repository: scripts, properties and catalog read and patched; wrapper and build output never touched. */
    @SuppressWarnings("unchecked")
    private static void gradleRepository() throws Exception {
        try (FakeGitHub fake = new FakeGitHub()) {
            fake.files.clear();
            fake.modes.clear();
            for (PomFile f : GradlePatcherTests.kotlinProject()) fake.files.put(f.path(), f.text());
            fake.files.put("gradle/wrapper/gradle-wrapper.properties", "distributionUrl=https\\://services.gradle.org/distributions/gradle-8.14-bin.zip\n");
            fake.files.put("core/build/tmp/build.gradle.kts", GradlePatcherTests.CORE);
            fake.files.put("README.md", "# Shop");
            var scan = named("overrides");
            var result = new GitHubPullRequest(fake.api()).open(scan, new GitHubPullRequest.Request("acme/erp", "", "compatible", TOKEN, true));
            ok("CREATED".equals(result.get("status")) && "gradle".equals(result.get("buildSystem")), "Gradle pull request created: " + result);
            ok(Integer.valueOf(6).equals(((Number) result.get("pomFiles")).intValue()), "six build files read, wrapper and build output left out: " + result);
            Map<String,Object> written = new LinkedHashMap<>();
            for (Object raw : (List<Object>) fake.postedTree.get("tree")) { var t = Json.object(raw); written.put(Json.string(t.get("path")), t.get("content")); }
            var expected = ProjectPatcher.patch(GradlePatcherTests.kotlinProject(), scan, "compatible");
            Map<String,Object> expectedFiles = new LinkedHashMap<>();
            for (Object raw : (List<Object>) expected.get("files")) {
                var f = Json.object(raw);
                if (Boolean.TRUE.equals(f.get("changed"))) expectedFiles.put(Json.string(f.get("path")), f.get("patchedPom"));
            }
            ok(written.equals(expectedFiles), "written files: " + written.keySet() + " expected " + expectedFiles.keySet());
            ok(Json.string(fake.postedCommit.get("message")).contains("3 fichier(s) de build modifié(s)"), "commit message: " + fake.postedCommit.get("message"));
            String body = Json.string(fake.postedPull.get("body"));
            ok(body.contains("3 fichier(s) Gradle") && body.contains("`./gradlew build`") && body.contains("| catalogue de versions |"),
                    "Gradle wording in the description:\n" + body);

            var other = refused(() -> new GitHubPullRequest(fake.api()).open(named("billing"),
                    new GitHubPullRequest.Request("acme/erp", "", "compatible", TOKEN, true)));
            ok(other.getMessage().contains("aucun projet Gradle de ce nom"), "another Gradle project is refused: " + other.getMessage());
        }
    }

    private static void nothingToDo() throws Exception {
        try (FakeGitHub fake = new FakeGitHub()) {
            fake.files.clear();
            StringBuilder managed = new StringBuilder();
            for (String[] d : new String[][] {{"ch.qos.logback", "logback-core", "1.2.13"}, {"org.apache.tomcat.embed", "tomcat-embed-core", "9.0.125"},
                    {"org.apache.tomcat.embed", "tomcat-embed-el", "9.0.125"}})
                managed.append("<dependency><groupId>").append(d[0]).append("</groupId><artifactId>").append(d[1])
                       .append("</artifactId><version>").append(d[2]).append("</version></dependency>\n");
            fake.files.put("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version>\n"
                    + "<dependencyManagement><dependencies>\n" + managed + "</dependencies></dependencyManagement></project>\n");
            var result = new GitHubPullRequest(fake.api()).open(named("b"),
                    new GitHubPullRequest.Request("acme/erp", "main", "compatible", TOKEN, true));
            ok("NOTHING_TO_DO".equals(result.get("status")) && fake.requests.stream().noneMatch(r -> r.startsWith("POST")),
                    "versions already at the targets: nothing is written to the repository: " + fake.requests + " " + result);
            var other = refused(() -> new GitHubPullRequest(fake.api()).open(named("billing"),
                    new GitHubPullRequest.Request("acme/erp", "main", "compatible", TOKEN, true)));
            ok(other.status == 422 && other.getMessage().contains("ne contient pas le projet analysé « billing »")
                    && fake.requests.stream().noneMatch(r -> r.startsWith("POST")), "a repository that is not the analysed project is never modified: " + other.getMessage());
        }
    }

    private static void refusals() throws Exception {
        try (FakeGitHub fake = new FakeGitHub()) {
            var client = new GitHubPullRequest(fake.api());
            var scan = named("parent");
            ok(refused(() -> client.open(scan, new GitHubPullRequest.Request("acme", "", "compatible", TOKEN, true))).status == 400, "invalid repository");
            ok(refused(() -> client.open(scan, new GitHubPullRequest.Request("acme/erp", "", "compatible", "abc", true))).status == 400, "invalid token");
            for (String branch : List.of("../main", "main..x", "-x", "a b", "x.lock", "x/"))
                ok(refused(() -> client.open(scan, new GitHubPullRequest.Request("acme/erp", branch, "compatible", TOKEN, true))).status == 400,
                        "invalid branch " + branch);
            ok(refused(() -> client.open(scan, new GitHubPullRequest.Request("acme/other", "", "compatible", TOKEN, true))).status == 404, "unknown repository");
            fake.rejectToken = true;
            var unauthorized = refused(() -> client.open(scan, new GitHubPullRequest.Request("acme/erp", "", "compatible", TOKEN, true)));
            ok(unauthorized.status == 401 && unauthorized.getMessage().startsWith("Jeton refusé") && !unauthorized.getMessage().contains(TOKEN),
                    "rejected token explained, never echoed: " + unauthorized.getMessage());
            fake.rejectToken = false;
            fake.forbidWrites = true;
            var forbidden = refused(() -> client.open(scan, new GitHubPullRequest.Request("acme/erp", "", "compatible", TOKEN, true)));
            ok(forbidden.status == 403 && forbidden.getMessage().endsWith("Réponse de GitHub : Write access to this path is not permitted")
                    && !forbidden.getMessage().contains(TOKEN), "GitHub's own explanation of a 403 is kept: " + forbidden.getMessage());
            fake.forbidWrites = false;
            fake.requests.clear();   // the refused write attempt above is expected; later refusals must not write at all
            fake.truncated = true;
            ok(refused(() -> client.open(scan, new GitHubPullRequest.Request("acme/erp", "", "compatible", TOKEN, true))).getMessage()
                    .startsWith("Dépôt trop volumineux"), "truncated tree refused rather than partially patched");
            fake.truncated = false;
            fake.rawPom = ProjectPatcherTests.API.replace("UTF-8", "ISO-8859-1").replace("<artifactId>api</artifactId>", "<artifactId>caf\u00e9</artifactId>")
                    .getBytes(StandardCharsets.ISO_8859_1);
            var latin = refused(() -> client.open(scan, new GitHubPullRequest.Request("acme/erp", "", "compatible", TOKEN, true)));
            ok(latin.status == 422 && latin.getMessage().startsWith("api/pom.xml n'est pas encodé en UTF-8"), "non UTF-8 pom refused: " + latin.getMessage());
            ok(fake.requests.stream().noneMatch(r -> r.startsWith("POST")), "a refusal never writes to the repository");
        }
        try { new GitHubPullRequest(URI.create("http://example.com/")); throw new AssertionError("plain http accepted"); }
        catch (IllegalArgumentException expected) { }
    }

    /** API route: REVIEWER role, CSRF, error status passthrough, token never written to disk. */
    private static void api() throws Exception {
        var scan = named("parent");
        Path dir = Files.createTempDirectory("legacyguard-github-api-");
        new ScanStore(dir).save(scan);
        try (FakeGitHub fake = new FakeGitHub(); ApiServer server = new ApiServer(0, Path.of("."), dir, new ScanEngine())) {
            server.githubForTests(new GitHubPullRequest(fake.api()));
            server.start();
            String base = "http://127.0.0.1:" + server.port();
            URI endpoint = URI.create(base + "/api/v1/scans/" + scan.id() + "/github-pr");
            var client = java.net.http.HttpClient.newHttpClient();
            String body = Json.stringify(Map.of("repository", "acme/erp", "mode", "compatible", "token", TOKEN, "draft", true));
            var created = client.send(AuthTestClient.builder(server, endpoint).header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(), java.net.http.HttpResponse.BodyHandlers.ofString());
            ok(created.statusCode() == 200 && created.body().contains("\"status\":\"CREATED\"") && !created.body().contains(TOKEN),
                    "route opens the pull request: " + created.statusCode() + " " + created.body());
            var missing = client.send(AuthTestClient.builder(server, endpoint).header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body.replace("acme/erp", "acme/none"))).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            ok(missing.statusCode() == 404 && missing.body().contains("introuvable"), "GitHub refusal passed through: " + missing.body());
            var anonymous = client.send(java.net.http.HttpRequest.newBuilder(endpoint).header("Origin", base).header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(), java.net.http.HttpResponse.BodyHandlers.ofString());
            ok(anonymous.statusCode() == 401, "no session, no pull request");
            var login = client.send(java.net.http.HttpRequest.newBuilder(URI.create(base + "/api/v1/session")).header("Origin", base)
                    .header("Content-Type", "application/json").POST(java.net.http.HttpRequest.BodyPublishers.ofString(Json.stringify(
                            Map.of("role", "VIEWER", "code", server.localCodeForTests(LocalAccess.Role.VIEWER))))).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            var viewer = client.send(java.net.http.HttpRequest.newBuilder(endpoint).header("Origin", base)
                    .header("Cookie", login.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0])
                    .header("X-CSRF-Token", Json.string(Json.object(Json.parse(login.body())).get("csrfToken")))
                    .header("Content-Type", "application/json").POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            ok(viewer.statusCode() == 403, "a VIEWER cannot open a pull request");
            int requestsBefore = fake.requests.size();
            var noCsrf = client.send(java.net.http.HttpRequest.newBuilder(endpoint).header("Origin", "https://evil.example")
                    .header("Content-Type", "application/json").POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(),
                    java.net.http.HttpResponse.BodyHandlers.ofString());
            ok(noCsrf.statusCode() >= 400 && fake.requests.size() == requestsBefore, "cross-site request never reaches GitHub");
            try (var walk = Files.walk(dir.getParent().resolve(dir.getFileName()))) {
                for (Path p : walk.filter(Files::isRegularFile).toList())
                    ok(!Files.readString(p, StandardCharsets.ISO_8859_1).contains(TOKEN), "token written to " + p);
            }
        } finally {
            try (var walk = Files.walk(dir)) { walk.sorted(java.util.Comparator.reverseOrder()).forEach(x -> x.toFile().delete()); }
        }
    }

    public static void main(String[] args) throws Exception {
        gradleRepository();
        noDuplicatePullRequest();
        incompleteNothingToDo();
        creates();
        nothingToDo();
        refusals();
        api();
        System.out.println("PASS: GitHub pull request on the exact base commit, reactor poms only, branch never overwritten, token never stored or echoed, API roles");
    }
}
