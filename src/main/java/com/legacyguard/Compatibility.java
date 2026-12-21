package com.legacyguard;

import com.legacyguard.ProjectPatcher.PomFile;
import com.legacyguard.ScanModel.Scan;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Known breaking points of the Spring Boot upgrades a patch performs, stated before the patch is applied. Version
 * numbers alone say nothing about them: each rule comes from the Spring Boot or H2 release notes, and names the files
 * and lines concerned. Only the MySQL driver coordinates are changed in the patch (a pure relocation); SQL schemas and
 * application properties are never rewritten.
 */
final class Compatibility {
    private Compatibility() {}

    static final String MYSQL_OLD = "mysql:mysql-connector-java";
    static final String MYSQL_NEW = "com.mysql:mysql-connector-j";
    /** Spring Boot 2.7.8 manages the MySQL driver under com.mysql:mysql-connector-j only (release notes of 2.7). */
    static final String MYSQL_RELOCATED_IN = "2.7.8";
    /** spring.datasource.* initialization properties, deprecated in 2.5, are removed in 2.7 (release notes of 2.5 and 2.7). */
    static final String SQL_INIT_REMOVED_IN = "2.7.0";
    static final String H2 = "com.h2database:h2";

    private static final Pattern CREATE_TABLE = Pattern.compile("(?i)\\bCREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?([A-Za-z_][\\w]*)\\s*\\(?");
    private static final Pattern IDENTITY_COLUMN = Pattern.compile("(?i)^\\s*\\(?\\s*([A-Za-z_][\\w]*)\\s+(?:INT|INTEGER|BIGINT|SMALLINT)\\s+IDENTITY\\b");
    private static final Pattern INSERT = Pattern.compile("(?i)\\bINSERT\\s+INTO\\s+([A-Za-z_][\\w]*)\\s*(\\(([^)]*)\\))?\\s*VALUES\\s*(.*)$");
    private static final Pattern FIRST_VALUE = Pattern.compile("\\(\\s*(\\d+)\\s*[,)]");

    /**
     * H2 scripts: lines declaring an old "INTEGER IDENTITY" column (added to {@code where}) and, for each such table whose
     * initial data inserts explicit identifiers in that column, the statement that moves its counter past them
     * ("ALTER TABLE visits ALTER COLUMN id RESTART WITH 5;"). Only identity columns declared first in their table are
     * followed through inserts without a column list; anything less certain is left to the listed lines.
     */
    static List<String> identityRestarts(List<PomFile> res, List<String> where) {
        Map<String,String> identity = new LinkedHashMap<>();   // table (lower case) → identity column, when declared first
        Map<String,Long> max = new LinkedHashMap<>();
        Map<String,String> names = new LinkedHashMap<>();
        List<PomFile> scripts = res.stream().filter(f -> f.path().endsWith(".sql") && !otherDatabase(f.path())).toList();
        for (PomFile f : scripts) {
            String[] lines = f.text().split("\\r?\\n", -1);
            String table = null; boolean firstColumn = false;
            for (int i = 0; i < lines.length; i++) {
                Matcher c = CREATE_TABLE.matcher(lines[i]);
                if (c.find()) {
                    table = c.group(1); firstColumn = true;
                    String rest = lines[i].substring(c.end()).trim();
                    if (rest.isEmpty()) continue;
                    lines[i] = rest;
                }
                Matcher m = IDENTITY_COLUMN.matcher(lines[i]);
                if (m.find()) {
                    where.add(f.path() + ":" + (i + 1));
                    if (table != null && firstColumn) { identity.put(table.toLowerCase(java.util.Locale.ROOT), m.group(1)); names.put(table.toLowerCase(java.util.Locale.ROOT), table); }
                }
                if (!lines[i].isBlank()) firstColumn = false;
            }
        }
        for (PomFile f : scripts)
            for (String line : f.text().split("\\r?\\n", -1)) {
                Matcher m = INSERT.matcher(line);
                if (!m.find()) continue;
                String key = m.group(1).toLowerCase(java.util.Locale.ROOT);
                String column = identity.get(key);
                if (column == null) continue;
                if (m.group(3) != null && !m.group(3).split(",")[0].trim().equalsIgnoreCase(column)) continue;
                Matcher v = FIRST_VALUE.matcher(m.group(4));
                while (v.find()) max.merge(key, Long.parseLong(v.group(1)), Math::max);
            }
        List<String> out = new ArrayList<>();
        for (var e : max.entrySet())
            out.add("ALTER TABLE " + names.get(e.getKey()) + " ALTER COLUMN " + identity.get(e.getKey()) + " RESTART WITH " + (e.getValue() + 1) + ";");
        return out;
    }

    /** Database names that mark a script as written for another engine than H2 (db/hsqldb/schema.sql, schema-mysql.sql…). */
    private static final Set<String> OTHER_DATABASES = Set.of("hsqldb", "hsql", "mysql", "mariadb", "postgres", "postgresql",
            "oracle", "mssql", "sqlserver", "db2", "derby", "sqlite");

    /** A script whose path names another database engine: H2 never runs it, so it is not listed for H2. */
    static boolean otherDatabase(String path) {
        for (String token : path.toLowerCase(java.util.Locale.ROOT).split("[/._\\-]+"))
            if (OTHER_DATABASES.contains(token)) return true;
        return false;
    }

    /** Deprecated spring.datasource.* initialization keys and their spring.sql.init.* replacement ("" = none). */
    static final Map<String,String> SQL_INIT = mapOf(
            "spring.datasource.schema", "spring.sql.init.schema-locations",
            "spring.datasource.data", "spring.sql.init.data-locations",
            "spring.datasource.initialization-mode", "spring.sql.init.mode",
            "spring.datasource.platform", "spring.sql.init.platform",
            "spring.datasource.continue-on-error", "spring.sql.init.continue-on-error",
            "spring.datasource.separator", "spring.sql.init.separator",
            "spring.datasource.sql-script-encoding", "spring.sql.init.encoding",
            "spring.datasource.schema-username", "spring.sql.init.username",
            "spring.datasource.schema-password", "spring.sql.init.password",
            "spring.datasource.data-username", "spring.sql.init.username",
            "spring.datasource.data-password", "spring.sql.init.password");

    private static Map<String,String> mapOf(String... pairs) {
        Map<String,String> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put(pairs[i], pairs[i + 1]);
        return java.util.Collections.unmodifiableMap(m);
    }

    /** Read-only project files the checks look at: application properties and SQL scripts under src/main/resources. */
    static boolean isResourceFile(String path) {
        String p = path.replace('\\', '/');
        int at = p.startsWith("src/main/resources/") ? 0 : p.indexOf("/src/main/resources/") + 1;
        if (at < 0 || (at == 0 && !p.startsWith("src/main/resources/"))) return false;
        String rest = p.substring(at + "src/main/resources/".length());
        String name = rest.substring(rest.lastIndexOf('/') + 1);
        return (!rest.contains("/") && name.matches("application[A-Za-z0-9_.\\-]*\\.(properties|ya?ml)")) || name.endsWith(".sql");
    }

    /** True when the Boot upgrade from → to crosses the given version (from below it, to at or above it). */
    static boolean crosses(String from, String to, String threshold) {
        if (to == null || to.isBlank()) return false;
        return MavenVersion.compare(to, threshold) >= 0 && (from == null || from.isBlank() || MavenVersion.compare(from, threshold) < 0);
    }

    /**
     * The notes for this patch. bootFrom/bootTo: the Spring Boot upgrade the patch places (empty when none);
     * relocated: build files where the MySQL coordinates were changed; explicitMysql: files declaring the old driver with
     * its own version (left as is); resources: application properties and SQL scripts provided (null when none were).
     */
    static List<Map<String,Object>> notes(Scan scan, String bootFrom, String bootTo, List<Map<String,Object>> entries,
                                          List<String> relocated, List<String> explicitMysql, List<PomFile> resources) {
        List<Map<String,Object>> out = new ArrayList<>();
        boolean resourcesGiven = resources != null && !resources.isEmpty();
        List<PomFile> res = resources == null ? List.of() : resources;

        // 1. MySQL driver coordinates (Spring Boot 2.7.8+).
        boolean usesMysql = scan.components().stream().anyMatch(c -> MYSQL_OLD.equals(c.group() + ":" + c.name()))
                || !relocated.isEmpty() || !explicitMysql.isEmpty();
        if (usesMysql && crosses(bootFrom, bootTo, MYSQL_RELOCATED_IN)) {
            if (!relocated.isEmpty())
                out.add(note("MYSQL_COORDINATES", true, "Pilote MySQL : nouvelles coordonnées dans le patch",
                        "À partir de Spring Boot " + MYSQL_RELOCATED_IN + ", la version du pilote MySQL n'est gérée que sous " + MYSQL_NEW
                                + " : " + MYSQL_OLD + " sans version rendrait le POM invalide. Le patch remplace " + MYSQL_OLD + " par "
                                + MYSQL_NEW + " (même pilote, version gérée par Spring Boot " + bootTo + ").", relocated));
            if (!explicitMysql.isEmpty())
                out.add(note("MYSQL_COORDINATES_EXPLICIT", false, "Pilote MySQL : version explicite conservée",
                        MYSQL_OLD + " est déclaré avec sa propre version : il reste valide mais n'est plus suivi par Spring Boot "
                                + bootTo + ". Remplacez-le par " + MYSQL_NEW + " sans version pour bénéficier des mises à jour gérées.", explicitMysql));
            if (relocated.isEmpty() && explicitMysql.isEmpty())
                out.add(note("MYSQL_COORDINATES_TRANSITIVE", false, "Pilote MySQL : présent sans déclaration directe",
                        MYSQL_OLD + " est dans le projet sans être déclaré dans les fichiers de build fournis (dépendance transitive ou"
                                + " fichier absent) : vérifiez qu'il résout toujours avec Spring Boot " + bootTo + ".", List.of()));
        }

        // 2. spring.datasource.* initialization properties, removed in Spring Boot 2.7.
        if (crosses(bootFrom, bootTo, SQL_INIT_REMOVED_IN)) {
            List<String> where = new ArrayList<>();
            List<String> replace = new ArrayList<>();
            for (PomFile f : res) {
                if (f.path().endsWith(".sql")) continue;
                String[] lines = f.text().split("\r?\n", -1);
                for (int i = 0; i < lines.length; i++)
                    for (var e : SQL_INIT.entrySet())
                        if (declares(lines[i], e.getKey(), f.path())) {
                            where.add(f.path() + ":" + (i + 1));
                            replace.add(e.getKey() + " → " + (e.getValue().isEmpty() ? "aucun équivalent" : e.getValue()));
                        }
            }
            if (!where.isEmpty())
                out.add(note("SQL_INIT_PROPERTIES", false, "Initialisation SQL : propriétés retirées en Spring Boot 2.7",
                        "Les propriétés spring.datasource.* d'initialisation (dépréciées en 2.5) sont retirées en 2.7 : les scripts SQL ne"
                                + " seraient plus chargés. Renommez-les (non modifié par LegacyGuard) : "
                                + String.join(" ; ", new java.util.LinkedHashSet<>(replace)) + ". Séparer schéma et données par des"
                                + " identifiants distincts n'est plus possible : un seul couple spring.sql.init.username/password.", where));
            else if (!resourcesGiven)
                out.add(note("SQL_INIT_PROPERTIES_UNCHECKED", false, "Initialisation SQL : fichiers application non lus",
                        "Spring Boot " + bootTo + " ne lit plus spring.datasource.schema, .data, .initialization-mode… (remplacés par"
                                + " spring.sql.init.*). Aucun fichier application*.properties / *.yml n'a été lu : vérifiez-les.", List.of()));
        }

        // 3. H2 1.x → 2.x: backwards incompatible (H2 release notes, migration guide). Never rewritten.
        String h2From = scan.components().stream().filter(c -> H2.equals(c.group() + ":" + c.name())).map(ScanModel.Component::version)
                .filter(v -> v != null && v.startsWith("1.")).findFirst().orElse(null);
        String h2To = null;
        for (var e : entries)
            if (H2.equals(Json.string(e.get("coordinate")))) h2To = Json.string(e.get("to"));
        if (h2To == null && bootTo != null && !bootTo.isBlank() && scan.bootEvidence() != null)
            for (var o : scan.bootEvidence().options())
                if (bootTo.equals(o.version()) && o.managed().containsKey(H2)) h2To = o.managed().get(H2);
        if (h2From != null && h2To != null && h2To.matches("[2-9]\\..*")) {
            List<String> where = new ArrayList<>();
            var restarts = identityRestarts(res, where);
            out.add(note("H2_V2", false, "H2 " + h2From + " → " + h2To + " : migration manuelle à prévoir",
                    "H2 2.x est incompatible avec H2 1.x. LegacyGuard ne modifie aucun script SQL. "
                            + (where.isEmpty() ? (resourcesGiven ? "Aucune déclaration « INTEGER IDENTITY » trouvée dans les scripts fournis ; "
                                    : "Aucun script SQL lu : ") + "vérifiez tout de même les scripts et les tests. "
                            : "« INTEGER IDENTITY » ne fonctionne plus : écrivez « INTEGER GENERATED BY DEFAULT AS IDENTITY » (lignes"
                                    + " listées). ")
                            + (restarts.isEmpty() ? "" : "Les données initiales insèrent des identifiants explicites et H2 2.x ne fait"
                                    + " plus avancer le compteur : la prochaine insertion réutiliserait un identifiant existant. Après ces"
                                    + " insertions, ajoutez : " + String.join(" ", restarts) + " ")
                            + "H2 2.x réserve davantage de mots-clés (option NON_KEYWORDS en dépannage) ; une base fichier H2 1.x"
                            + " doit être exportée (SCRIPT) avec H2 1.x puis réimportée (RUNSCRIPT). Lancez les tests avant d'appliquer.",
                    where));
        }
        return out;
    }

    /** A properties or YAML line that sets the key (YAML: the last segment under its parents is matched loosely). */
    private static boolean declares(String line, String key, String path) {
        String l = line.strip();
        if (l.startsWith("#") || l.startsWith("!")) return false;
        if (path.endsWith(".properties")) return l.matches(Pattern.quote(key) + "\\s*[=:].*");
        // YAML: flat key, or the leaf of spring.datasource (« schema: », « data: », « initialization-mode: »...).
        String leaf = key.substring("spring.datasource.".length());
        return l.matches(Pattern.quote(key) + "\\s*:.*") || (line.startsWith(" ") && l.matches(Pattern.quote(leaf) + "\\s*:.*"));
    }

    private static Map<String,Object> note(String id, boolean applied, String title, String detail, List<String> where) {
        Map<String,Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("applied", applied);
        m.put("title", title);
        m.put("detail", detail);
        m.put("locations", List.copyOf(where));
        return m;
    }

    /** One line per note, for the plain notes list shown everywhere (CLI, HTML, pull request). */
    static String asText(Map<String,Object> n) {
        @SuppressWarnings("unchecked") List<String> where = (List<String>) n.get("locations");
        return (Boolean.TRUE.equals(n.get("applied")) ? "[appliqué dans le patch] " : "[à vérifier] ") + n.get("title") + " — " + n.get("detail")
                + (where.isEmpty() ? "" : " Fichiers : " + String.join(", ", where) + ".");
    }

    /** Old driver coordinates as a Gradle string literal without version: 'mysql:mysql-connector-java'. */
    static final Pattern GRADLE_MYSQL = Pattern.compile("([\"'])mysql:mysql-connector-java\\1");

    static Matcher gradleMysql(String code) { return GRADLE_MYSQL.matcher(code); }
}
