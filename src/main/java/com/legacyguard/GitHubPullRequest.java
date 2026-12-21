package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Opens a pull request with the LegacyGuard fix directly in the client's GitHub repository:
 * the pom.xml files are read from the base branch, patched by {@link ProjectPatcher}, then committed on a new branch
 * on top of exactly the commit that was read (Git Data API), and a pull request is opened against the base branch.
 * The token is used for this request only: never stored, logged or returned. Only the configured GitHub API host
 * (api.github.com, or LEGACYGUARD_GITHUB_API for GitHub Enterprise) ever receives it.
 */
public final class GitHubPullRequest implements PullRequestConnector {
    /** A refusal that can be shown to the user as is (never contains the token). */
    public static final class GitHubException extends PullRequestConnector.ConnectorException {
        GitHubException(int status, String message) { super(status, message); }
    }

    public record Request(String repository, String baseBranch, String mode, String token, boolean draft) {}

    private static final Pattern REPOSITORY = Pattern.compile("[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}");
    private static final Pattern BRANCH = Pattern.compile("[A-Za-z0-9._/-]{1,200}");
    private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_]{20,255}");
    private static final Set<String> SKIPPED = Set.of("target", "build", "node_modules", ".git", ".idea", ".mvn", "out", ".gradle");
    private static final int MAX_RESPONSE = 48 * 1024 * 1024;
    private static final int MAX_POM = 2 * 1024 * 1024;
    private static final int MAX_BODY = 60_000;

    private final HttpClient http;
    private final URI api;

    public GitHubPullRequest() {
        this(URI.create(System.getenv().getOrDefault("LEGACYGUARD_GITHUB_API", "https://api.github.com/")));
    }

    /** {@code api} must be https (http only on the loopback interface, for tests) and end with "/". */
    public GitHubPullRequest(URI api) {
        String host = api.getHost() == null ? "" : api.getHost();
        boolean loopback = host.equals("127.0.0.1") || host.equals("localhost");
        if (!"https".equals(api.getScheme()) && !(loopback && "http".equals(api.getScheme())))
            throw new IllegalArgumentException("L'API GitHub doit être en https");
        this.api = api.toString().endsWith("/") ? api : URI.create(api + "/");
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    /** {@link PullRequestConnector}: the same request, given field by field (the core does not know {@link Request}). */
    @Override public Map<String,Object> open(Scan scan, String repository, String baseBranch, String mode, String token, boolean draft) {
        return open(scan, new Request(repository, baseBranch, mode, token, draft));
    }

    public Map<String,Object> open(Scan scan, Request request) {
        String repository = request.repository() == null ? "" : request.repository().trim();
        if (repository.startsWith("https://github.com/")) repository = repository.substring("https://github.com/".length());
        if (repository.endsWith(".git")) repository = repository.substring(0, repository.length() - 4);
        if (!REPOSITORY.matcher(repository).matches())
            throw new GitHubException(400, "Dépôt invalide : indiquez propriétaire/dépôt (par exemple acme/erp)");
        String token = request.token() == null ? "" : request.token().trim();
        if (!TOKEN.matcher(token).matches()) throw new GitHubException(400, "Jeton GitHub absent ou au format invalide");
        String mode = "extended".equals(request.mode()) ? "extended" : "compatible";
        Session s = new Session(repository, token);

        // 1. Base branch and the exact commit that is read.
        var repo = Json.object(s.call("GET", "", null));
        String base = request.baseBranch() == null || request.baseBranch().isBlank()
                ? Json.string(repo.get("default_branch")) : request.baseBranch().trim();
        checkBranch(base);
        String baseCommit = Json.string(Json.object(Json.object(s.call("GET", "git/ref/heads/" + path(base), null)).get("object")).get("sha"));
        String baseTree = Json.string(Json.object(Json.object(s.call("GET", "git/commits/" + sha(baseCommit), null)).get("tree")).get("sha"));

        // 2. Every Maven or Gradle build file of the branch (build output and tool folders skipped).
        var tree = Json.object(s.call("GET", "git/trees/" + sha(baseTree) + "?recursive=1", null));
        if (Boolean.TRUE.equals(tree.get("truncated")))
            throw new GitHubException(422, "Dépôt trop volumineux pour être lu en une fois par l'API GitHub : utilisez la ligne de commande (--patch-pom).");
        Map<String,String> modes = new LinkedHashMap<>();
        List<ProjectPatcher.PomFile> files = new ArrayList<>();
        Map<String,Long> resourceSizes = new LinkedHashMap<>();
        Map<String,String> resourceShas = new LinkedHashMap<>();
        int builds = 0;
        for (Object raw : Json.arrayOrEmpty(tree.get("tree"))) {
            var entry = Json.object(raw);
            String path = Json.string(entry.get("path"));
            if (!"blob".equals(entry.get("type")) || !ProjectPatcher.isProjectFile(path)) continue;
            if (List.of(path.split("/")).stream().anyMatch(SKIPPED::contains)) continue;
            if (!ProjectPatcher.isBuildFile(path)) {
                // Read only, for the compatibility notes: chosen by the patcher's rule before any download.
                resourceSizes.put(path, entry.get("size") instanceof Number n ? n.longValue() : -1L);
                resourceShas.put(path, Json.string(entry.get("sha")));
                continue;
            }
            if (++builds > ProjectPatcher.MAX_FILES)
                throw new GitHubException(422, "Trop de fichiers de build dans le dépôt (" + ProjectPatcher.MAX_FILES + " maximum)");
            if (entry.get("size") instanceof Number n && n.longValue() > MAX_POM) throw new GitHubException(422, path + " dépasse 2 Mo");
            var blob = Json.object(s.call("GET", "git/blobs/" + sha(Json.string(entry.get("sha"))), null));
            files.add(new ProjectPatcher.PomFile(path, utf8(path, Base64.getMimeDecoder().decode(Json.string(blob.get("content"))))));
            modes.put(path, Json.string(entry.get("mode")));
        }
        if (builds == 0) throw new GitHubException(422, "Aucun pom.xml ni script Gradle sur la branche " + base + " : ce dépôt n'est pas un projet Maven ou Gradle.");
        // Resources not read (beyond the limits, unreadable) stay listed without text: the patch counts them as not read.
        Set<String> read = new java.util.HashSet<>(ProjectPatcher.resourcesToRead(resourceSizes));
        for (String path : resourceSizes.keySet()) {
            String text = null;
            if (read.contains(path)) {
                var blob = Json.object(s.call("GET", "git/blobs/" + sha(resourceShas.get(path)), null));
                try { text = utf8(path, Base64.getMimeDecoder().decode(Json.string(blob.get("content")))); }
                catch (GitHubException unreadable) { text = null; }
            }
            files.add(new ProjectPatcher.PomFile(path, text));
        }

        // 3. The fix.
        Map<String,Object> patch;
        try { patch = ProjectPatcher.patch(files, scan, mode); }
        catch (IllegalArgumentException | IllegalStateException ex) { throw new GitHubException(422, ex.getMessage()); }
        if (Boolean.FALSE.equals(patch.get("projectMatch")))
            throw new GitHubException(422, "La branche " + base + " de " + repository + " ne contient pas le projet analysé « "
                    + scan.project() + " » (" + ("gradle".equals(patch.get("buildSystem")) ? "aucun projet Gradle de ce nom" : "aucun pom.xml avec cet artifactId")
                    + ") : vérifiez le dépôt, la branche ou l'analyse.");
        List<Map<String,Object>> changed = new ArrayList<>();
        for (Object raw : Json.arrayOrEmpty(patch.get("files"))) {
            var f = Json.object(raw);
            if (Boolean.TRUE.equals(f.get("changed"))) changed.add(f);
        }
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("repository", repository);
        out.put("baseBranch", base);
        out.put("baseCommit", baseCommit);
        out.put("mode", mode);
        out.put("buildSystem", patch.get("buildSystem"));
        out.put("pomFiles", files.size());
        out.put("filesChanged", changed.size());
        out.put("changes", Json.arrayOrEmpty(patch.get("changes")).size());
        out.put("notes", patch.get("notes"));
        out.put("predictedAdvisoriesAfter", patch.get("predictedAdvisoriesAfter"));
        out.put("distinctAdvisories", patch.get("distinctAdvisories"));
        // False when part of the dependencies could not be checked on OSV: « nothing to do » is then not a validation.
        out.put("analysisComplete", !Boolean.FALSE.equals(patch.get("analysisComplete")));
        if (changed.isEmpty()) { out.put("status", "NOTHING_TO_DO"); return out; }

        // 4a. The same changes already proposed by an open LegacyGuard pull request: no duplicate branch or PR.
        String fingerprint = fingerprint(base, mode, changed);
        out.put("fingerprint", fingerprint);
        try {
            for (Object raw : Json.arrayOrEmpty(s.call("GET", "pulls?state=open&per_page=100", null))) {
                var pr = Json.object(raw);
                String head = Json.string(Json.objectOrEmpty(pr.get("head")).get("ref"));
                if (head.startsWith("legacyguard/") && Json.string(pr.get("body")).contains(MARKER + fingerprint)) {
                    out.put("status", "ALREADY_OPEN");
                    out.put("number", pr.get("number"));
                    out.put("branch", head);
                    String url = Json.string(pr.get("html_url"));
                    out.put("url", url.startsWith("https://") ? url : "");
                    return out;
                }
            }
        } catch (GitHubException ex) {
            if (ex.status == 401) throw ex;   // other refusals (listing not allowed): the pull request is still created
        }

        // 4. Tree, commit and branch on top of the commit that was read, then the pull request.
        List<Object> entries = new ArrayList<>();
        for (var f : changed) {
            String path = Json.string(f.get("path"));
            entries.add(Map.of("path", path, "mode", modes.getOrDefault(path, "100644").isEmpty() ? "100644" : modes.get(path),
                    "type", "blob", "content", Json.string(f.get("patchedPom"))));
        }
        String newTree = Json.string(Json.object(s.call("POST", "git/trees", Map.of("base_tree", baseTree, "tree", entries))).get("sha"));
        String label = "compatible".equals(mode) ? "bloc compatible" : "bloc étendu";
        String message = "LegacyGuard : correctifs de sécurité des dépendances (" + label + ")\n\n" + changed.size() + " fichier(s) de build modifié(s), "
                + out.get("changes") + " modification(s). Analyse " + scan.id() + " du " + date(scan.createdAt()) + ".";
        String commit = Json.string(Json.object(s.call("POST", "git/commits",
                Map.of("message", message, "tree", sha(newTree), "parents", List.of(baseCommit)))).get("sha"));
        String branch = null;
        String stem = "legacyguard/" + mode + "-" + scan.id().substring(0, Math.min(8, scan.id().length()));
        for (int attempt = 1; attempt <= 5 && branch == null; attempt++) {
            String candidate = attempt == 1 ? stem : stem + "-" + attempt;
            try {
                s.call("POST", "git/refs", Map.of("ref", "refs/heads/" + candidate, "sha", sha(commit)));
                branch = candidate;
            } catch (GitHubException ex) {
                if (ex.status != 422 || !ex.getMessage().contains("already exists")) throw ex;   // existing branch: next name
            }
        }
        if (branch == null) throw new GitHubException(409, "Les branches " + stem + " à " + stem + "-5 existent déjà : supprimez les anciennes.");
        var pull = Json.object(s.call("POST", "pulls", Map.of("title", "LegacyGuard : correctifs de sécurité des dépendances (" + label + ")",
                "head", branch, "base", base, "body", body(scan, patch, changed, label) + "\n<!-- " + MARKER + fingerprint + " -->\n", "draft", request.draft(),
                "maintainer_can_modify", true)));
        out.put("status", "CREATED");
        out.put("branch", branch);
        out.put("commit", commit);
        out.put("number", pull.get("number"));
        String url = Json.string(pull.get("html_url"));
        out.put("url", url.startsWith("https://") ? url : "");
        return out;
    }

    static final String MARKER = "legacyguard-fingerprint: ";

    /** Same base branch, mode and resulting file contents → same fingerprint. */
    static String fingerprint(String base, String mode, List<Map<String,Object>> changed) {
        try {
            var md = java.security.MessageDigest.getInstance("SHA-256");
            md.update((base + "\u0000" + mode).getBytes(StandardCharsets.UTF_8));
            changed.stream().sorted(java.util.Comparator.comparing(f -> Json.string(f.get("path")))).forEach(f -> {
                md.update(("\u0000" + Json.string(f.get("path")) + "\u0000").getBytes(StandardCharsets.UTF_8));
                md.update(Json.string(f.get("patchedPom")).getBytes(StandardCharsets.UTF_8));
            });
            return java.util.HexFormat.of().formatHex(md.digest()).substring(0, 32);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** Markdown description: estimate, changes per file, notes, and what to do before merging. */
    static String body(Scan scan, Map<String,Object> patch, List<Map<String,Object>> changed, String label) {
        StringBuilder b = new StringBuilder();
        b.append("## Correctifs de sécurité proposés par LegacyGuard (").append(label).append(")\n\n");
        b.append("- Analyse : `").append(scan.project().replace("`", "'")).append("` du ").append(date(scan.createdAt()))
         .append(" — ").append(scan.vulnerabilities().size()).append(" avis connus\n");
        b.append("- Estimation après fusion : **").append(patch.get("predictedAdvisoriesAfter")).append(" avis distincts** sur ")
         .append(patch.get("distinctAdvisories")).append("\n");
        b.append("- Fichiers modifiés : ").append(changed.size()).append("gradle".equals(patch.get("buildSystem")) ? " fichier(s) Gradle\n\n" : " pom.xml\n\n");
        b.append("| Fichier | Dépendance | Version | Modifiée via |\n|---|---|---|---|\n");
        Map<String,String> how = Map.of("PARENT", "parent Spring Boot", "BOOT_PROPERTY", "propriété Spring Boot",
                "PROJECT_PROPERTY", "propriété du projet", "INHERITED_PROPERTY", "propriété héritée redéfinie",
                "DECLARED_VERSION", "version déclarée", "DEPENDENCY_MANAGEMENT_ADDED", "ajout dependencyManagement",
                "CATALOG_VERSION", "catalogue de versions", "CONSTRAINT_ADDED", "ajout contrainte Gradle");
        for (Object raw : Json.arrayOrEmpty(patch.get("changes"))) {
            var c = Json.object(raw);
            b.append("| `").append(cell(c.get("file"))).append("` | ").append(cell(c.get("coordinate"))).append(" | ")
             .append(cell(c.get("from"))).append(" → **").append(cell(c.get("to"))).append("** | ")
             .append(cell(how.getOrDefault(Json.string(c.get("how")), Json.string(c.get("how"))))).append(" |\n");
            if (b.length() > MAX_BODY - 4_000) { b.append("| … | liste tronquée | | |\n"); break; }
        }
        var incoming = Json.arrayOrEmpty(patch.get("incoming"));
        if (!incoming.isEmpty()) {
            b.append("\n### Nouvelles dépendances apportées par ces versions\n\n");
            for (Object raw : incoming) {
                var i = Json.object(raw);
                var ids = Json.arrayOrEmpty(i.get("advisoryIds"));
                b.append("- `").append(cell(i.get("coordinate"))).append(' ').append(cell(i.get("version"))).append("`, apportée par ")
                 .append(cell(Json.string(i.get("via")).replace('@', ' ')))
                 .append(ids.isEmpty() ? " — aucun avis connu" : " — **" + ids.size() + " avis** : " + cell(String.join(", ", ids.stream().map(Json::string).toList())))
                 .append('\n');
            }
        }
        var shifted = Json.arrayOrEmpty(patch.get("shifted"));
        if (!shifted.isEmpty()) {
            b.append("\n### Versions déplacées par effet de bord\n\n");
            for (Object raw : shifted) {
                var x = Json.object(raw);
                b.append("- `").append(cell(x.get("coordinate"))).append("` ").append(cell(x.get("from"))).append(" → ").append(cell(x.get("to"))).append('\n');
            }
        }
        var notes = Json.arrayOrEmpty(patch.get("notes"));
        if (!notes.isEmpty()) {
            b.append("\n### Points d'attention\n\n");
            for (Object n : notes) b.append("- ").append(cell(n)).append('\n');
        }
        long toCheck = Json.arrayOrEmpty(patch.get("compatibility")).stream().filter(n -> !Boolean.TRUE.equals(Json.objectOrEmpty(n).get("applied"))).count();
        b.append("\n### État du patch\n\n- [x] Généré par LegacyGuard\n- [ ] Compilation vérifiée\n- [ ] Tests vérifiés\n- [ ] Nouvelle analyse effectuée\n");
        if (toCheck > 0) b.append("\n**").append(toCheck).append(" point(s) de compatibilité à traiter** (voir « Points d'attention ») : la compatibilité n'est pas démontrée.\n");
        b.append("\n### Avant de fusionner\n\n1. Compiler et lancer les tests (").append("gradle".equals(patch.get("buildSystem")) ? "`./gradlew build`" : "`mvn verify`").append(").\n2. Relancer une analyse LegacyGuard sur le nouveau SBOM.\n")
         .append("3. Les versions ont été contrôlées sur OSV et Maven Central au moment de l'analyse ; elles ne garantissent pas la compatibilité fonctionnelle.\n");
        return b.length() > MAX_BODY ? b.substring(0, MAX_BODY) : b.toString();
    }

    /** "2026-12-19 10:00 UTC" for an ISO instant, the text itself otherwise. */
    static String date(String instant) {
        try {
            return java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(java.time.ZoneOffset.UTC)
                    .format(java.time.Instant.parse(instant));
        } catch (RuntimeException ex) {
            return instant == null ? "" : instant;
        }
    }

    private static String cell(Object value) {
        return Json.string(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static void checkBranch(String branch) {
        if (!BRANCH.matcher(branch).matches() || branch.contains("..") || branch.contains("//") || branch.startsWith("/")
                || branch.startsWith("-") || branch.endsWith("/") || branch.endsWith(".lock"))
            throw new GitHubException(400, "Nom de branche invalide : " + branch.replaceAll("[^A-Za-z0-9._/-]", "?"));
    }

    private static String path(String branch) { return branch; }   // validated: only [A-Za-z0-9._/-]

    private static String sha(String value) {
        if (value == null || !value.matches("[0-9a-f]{40}|[0-9a-f]{64}")) throw new GitHubException(502, "Réponse GitHub inattendue");
        return value;
    }

    /** Strict UTF-8: a pom in another encoding is refused rather than silently corrupted when written back. */
    private static String utf8(String path, byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException ex) {
            throw new GitHubException(422, path + " n'est pas encodé en UTF-8 : correction automatique refusée pour ne pas l'altérer.");
        }
    }

    private final class Session {
        private final String repository, token;
        Session(String repository, String token) { this.repository = repository; this.token = token; }

        Object call(String method, String relative, Object body) {
            URI uri = api.resolve("repos/" + repository + (relative.isEmpty() ? "" : "/" + relative));
            HttpRequest.Builder b = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(30))
                    .header("Accept", "application/vnd.github+json").header("X-GitHub-Api-Version", "2022-11-28")
                    .header("User-Agent", "LegacyGuard").header("Authorization", "Bearer " + token);
            if (body == null) b.method(method, HttpRequest.BodyPublishers.noBody());
            else b.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(Json.stringify(body)));
            HttpResponse<InputStream> response;
            byte[] data;
            try {
                response = http.send(b.build(), HttpResponse.BodyHandlers.ofInputStream());
                try (InputStream in = response.body()) { data = in.readNBytes(MAX_RESPONSE + 1); }
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new GitHubException(504, "Requête GitHub interrompue");
            } catch (Exception ex) {
                throw new GitHubException(504, "GitHub injoignable (" + ex.getClass().getSimpleName() + ")");
            }
            if (data.length > MAX_RESPONSE) throw new GitHubException(502, "Réponse GitHub trop volumineuse");
            String text = new String(data, StandardCharsets.UTF_8);
            int status = response.statusCode();
            if (status >= 200 && status < 300) {
                try { return Json.parse(text); } catch (RuntimeException ex) { throw new GitHubException(502, "Réponse GitHub illisible"); }
            }
            String detail = "";
            try { detail = Json.string(Json.object(Json.parse(text)).get("message")); } catch (RuntimeException ignored) { }
            detail = detail.replace(token, "***").replaceAll("[\\r\\n<>]", " ");
            if (detail.length() > 200) detail = detail.substring(0, 200) + "…";
            String message = switch (status) {
                case 401 -> "Jeton refusé par GitHub (expiré ou révoqué)";
                case 403 -> "Accès refusé par GitHub : le jeton doit avoir les droits Contents (écriture) et Pull requests (écriture) sur "
                        + repository + ", ou la limite de requêtes est atteinte" + (detail.isEmpty() ? "" : ". Réponse de GitHub : " + detail);
                case 404 -> "Dépôt ou branche introuvable sur GitHub (ou jeton sans accès à " + repository + ")";
                case 409 -> "Dépôt GitHub vide ou en conflit";
                case 422 -> "GitHub a refusé la requête" + (detail.isEmpty() ? "" : " : " + detail);
                default -> "Erreur GitHub " + status + (detail.isEmpty() ? "" : " : " + detail);
            };
            throw new GitHubException(status == 422 ? 422 : status >= 500 ? 502 : status, message);
        }
    }
}
