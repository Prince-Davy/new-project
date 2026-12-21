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

    /** Application files and SQL scripts read, and not read (limits, unreadable or not sent), for this patch. */
    record Coverage(int applicationRead, int applicationOmitted, int sqlRead, int sqlOmitted) {
        static final Coverage NONE = new Coverage(0, 0, 0, 0);

        Map<String,Object> toMap() {
            Map<String,Object> m = new LinkedHashMap<>();
            m.put("application", Map.of("read", applicationRead, "omitted", applicationOmitted));
            m.put("sql", Map.of("read", sqlRead, "omitted", sqlOmitted));
            return m;
        }

        /** The omission, said plainly whenever there is one; empty otherwise. */
        String omissionText() {
            List<String> parts = new ArrayList<>();
            if (applicationOmitted > 0) parts.add(applicationOmitted + " fichier(s) application non lu(s)");
            if (sqlOmitted > 0) parts.add(sqlOmitted + " script(s) SQL non lu(s)");
            if (parts.isEmpty()) return "";
            return "Lecture partielle des ressources : " + String.join(" et ", parts) + " (au plus " + ProjectPatcher.MAX_RESOURCES
                    + " fichiers de 512 Ko, 8 Mo en tout, lus dans cet ordre : fichiers application puis scripts SQL, par chemin ; fichiers"
                    + " illisibles ou non envoyés comptés). Les points de compatibilité peuvent être incomplets ; le patch des fichiers"
                    + " de build n'en dépend pas.";
        }
    }

    /**
     * Where the old MySQL driver coordinates were found in the build files: relocated in the patch (dependency declarations
     * without version, under the Spring Boot management the patch upgrades); explicit version (kept); version catalog
     * (kept); anything else (kept, to review). Locations are "file" or "file:line".
     */
    record Mysql(List<String> relocated, List<String> explicit, List<String> catalog, List<String> review) {
        static final Mysql NONE = new Mysql(List.of(), List.of(), List.of(), List.of());
        boolean found() { return !relocated.isEmpty() || !explicit.isEmpty() || !catalog.isEmpty() || !review.isEmpty(); }
    }

    // ---------------------------------------------------------------- H2 scripts

    /** What the H2 scripts provided show: IDENTITY lines, certain counter restarts, and tables whose maximum is to check. */
    record H2Report(List<String> identityLines, List<String> restarts, List<String> toCheck) {}

    private static final String NAME = "(?:\"[^\"]{1,128}\"|[A-Za-z_][A-Za-z0-9_$]*)(?:\\.(?:\"[^\"]{1,128}\"|[A-Za-z_][A-Za-z0-9_$]*))?";
    private static final Pattern CREATE_TABLE = Pattern.compile("(?is)^\\s*CREATE\\s+(?:(?:GLOBAL|LOCAL)\\s+)?(?:(?:TEMPORARY|TEMP|MEMORY|CACHED)\\s+)*TABLE\\s+"
            + "(?:IF\\s+NOT\\s+EXISTS\\s+)?(" + NAME + ")\\s*\\(");
    private static final Pattern IDENTITY_COLUMN = Pattern.compile("(?is)^(" + NAME + ")\\s+(TINYINT|SMALLINT|INT|INTEGER|BIGINT)\\s+IDENTITY\\b.*");
    private static final Pattern NOT_A_COLUMN = Pattern.compile("(?is)^(CONSTRAINT|PRIMARY|FOREIGN|UNIQUE|CHECK|INDEX|KEY)\\b.*");
    private static final Pattern INSERT = Pattern.compile("(?is)^\\s*INSERT\\s+INTO\\s+(" + NAME + ")\\s*");
    private static final Pattern OTHER_WRITE = Pattern.compile("(?is)^\\s*(MERGE\\s+INTO|UPDATE|ALTER\\s+TABLE|TRUNCATE\\s+TABLE)\\s+(" + NAME + ")\\b(.*)");
    private static final Pattern INTEGER_LITERAL = Pattern.compile("[+-]?\\d{1,40}");
    private static final Map<String,java.math.BigInteger> TYPE_MAX = Map.of(
            "TINYINT", java.math.BigInteger.valueOf(Byte.MAX_VALUE), "SMALLINT", java.math.BigInteger.valueOf(Short.MAX_VALUE),
            "INT", java.math.BigInteger.valueOf(Integer.MAX_VALUE), "INTEGER", java.math.BigInteger.valueOf(Integer.MAX_VALUE),
            "BIGINT", java.math.BigInteger.valueOf(Long.MAX_VALUE));

    /** One identity column of a table of one module, and what the scripts insert into it. */
    private static final class IdentityTable {
        final String table, column, type, declaredIn;
        final int index;
        java.math.BigInteger max;
        String lastInsertFile, generatedAt;
        final List<String> doubts = new ArrayList<>();
        IdentityTable(String table, String column, String type, int index, String declaredIn) {
            this.table = table; this.column = column; this.type = type.toUpperCase(java.util.Locale.ROOT); this.index = index; this.declaredIn = declaredIn;
        }
    }

    /**
     * Reads the H2 scripts (scripts for another engine excluded) statement by statement, comments and string literals
     * understood: every column declared "INTEGER IDENTITY" (line listed), and, for each such table, the counter restart
     * that its explicit identifiers require: given only when every insert of these scripts into it is a plain number, all
     * SQL scripts were read and the value fits the column type. Otherwise the table is listed with the query to run.
     */
    static H2Report h2(List<PomFile> resources, boolean allSqlRead) {
        List<PomFile> scripts = resources.stream().filter(f -> f.path().endsWith(".sql") && !otherDatabase(f.path()))
                .sorted(java.util.Comparator.comparing(PomFile::path)).toList();
        Map<String,IdentityTable> tables = new LinkedHashMap<>();   // "module|TABLE" → identity
        List<String> lines = new ArrayList<>();
        Map<PomFile,List<int[]>> statements = new LinkedHashMap<>();
        Map<PomFile,String> cleaned = new LinkedHashMap<>();
        for (PomFile f : scripts) {
            String clean = withoutComments(f.text());
            cleaned.put(f, clean);
            statements.put(f, split(clean, 0, clean.length(), ';'));
        }
        // 1. Tables and their identity column, wherever the script is (data scripts may come first by name).
        for (PomFile f : scripts) {
            String clean = cleaned.get(f);
            for (int[] st : statements.get(f)) {
                Matcher c = CREATE_TABLE.matcher(clean.substring(st[0], st[1]));
                if (!c.find()) continue;
                int open = st[0] + c.end() - 1, close = closing(clean, open, st[1]);
                if (close < 0) continue;
                int column = 0;
                for (int[] el : split(clean, open + 1, close, ',')) {
                    String element = clean.substring(el[0], el[1]).strip();
                    if (element.isEmpty() || NOT_A_COLUMN.matcher(element).matches()) continue;
                    Matcher id = IDENTITY_COLUMN.matcher(element);
                    if (id.matches()) {
                        int at = el[0] + (clean.substring(el[0], el[1]).length() - clean.substring(el[0], el[1]).stripLeading().length());
                        lines.add(f.path() + ":" + lineOf(clean, at));
                        String key = module(f.path()) + "|" + identifier(c.group(1));
                        tables.putIfAbsent(key, new IdentityTable(c.group(1), id.group(1), id.group(2), column, f.path()));
                    }
                    column++;
                }
            }
        }
        // 2. What is written into them.
        for (PomFile f : scripts) {
            String clean = cleaned.get(f);
            for (int[] st : statements.get(f)) {
                String statement = clean.substring(st[0], st[1]);
                Matcher other = OTHER_WRITE.matcher(statement);
                if (other.matches()) {
                    IdentityTable t = table(tables, f.path(), other.group(2), clean, st[0]);
                    String verb = other.group(1).toUpperCase(java.util.Locale.ROOT).replaceAll("\\s+", " ");
                    if (t != null && (!verb.equals("ALTER TABLE") || other.group(3).toUpperCase(java.util.Locale.ROOT).matches("(?s).*\\b(RESTART|ALTER\\s+COLUMN)\\b.*")))
                        t.doubts.add(verb + " dans " + f.path() + ":" + lineOf(clean, st[0] + leading(statement)));
                    continue;
                }
                Matcher ins = INSERT.matcher(statement);
                if (!ins.find()) continue;
                IdentityTable t = table(tables, f.path(), ins.group(1), clean, st[0]);
                if (t == null) continue;
                insert(t, f.path(), clean, st[0] + ins.end(), st[1]);
            }
        }
        List<String> restarts = new ArrayList<>(), toCheck = new ArrayList<>();
        Map<String,List<String>> byFile = new LinkedHashMap<>();
        for (IdentityTable t : tables.values()) {
            if (t.max == null && t.doubts.isEmpty()) continue;   // only generated identifiers: nothing to restart
            // Generated and explicit identifiers mixed: the counter's position depends on the order and start of
            // generation, which these scripts do not settle (H2 2.x does not move it past explicit values).
            if (t.max != null && t.generatedAt != null) t.doubts.add("identifiants générés (" + t.generatedAt + ") et explicites mêlés");
            java.math.BigInteger next = t.max == null ? null : t.max.add(java.math.BigInteger.ONE);
            String reason = !t.doubts.isEmpty() ? String.join(", ", t.doubts)
                    : !allSqlRead ? "scripts SQL non tous lus"
                    : next.compareTo(TYPE_MAX.get(t.type)) > 0 ? "valeur suivante hors de la borne " + t.type : null;
            if (reason == null)
                byFile.computeIfAbsent(t.lastInsertFile, k -> new ArrayList<>())
                        .add("ALTER TABLE " + t.table + " ALTER COLUMN " + t.column + " RESTART WITH " + next + ";");
            else
                toCheck.add(t.table + " (" + t.declaredIn + ", " + reason + ") : SELECT MAX(" + t.column + ") FROM " + t.table
                        + "; puis ALTER TABLE " + t.table + " ALTER COLUMN " + t.column + " RESTART WITH <maximum + 1>;");
        }
        for (var e : byFile.entrySet()) restarts.add("après " + e.getKey() + " : " + String.join(" ", e.getValue()));
        return new H2Report(lines, restarts, toCheck);
    }

    private static void generated(IdentityTable t, String where) { if (t.generatedAt == null) t.generatedAt = where; }

    /**
     * The identity table a statement writes to. The exact name (same schema qualification) is the table; a name that
     * differs only by its schema (person, PUBLIC.person, app.person) may or may not be the same table depending on the
     * connection's schema, which the scripts do not say: no schema is assumed, the table's maximum becomes uncertain.
     */
    private static IdentityTable table(Map<String,IdentityTable> tables, String path, String name, String clean, int at) {
        String module = module(path), id = identifier(name);
        IdentityTable exact = tables.get(module + "|" + id);
        if (exact != null) return exact;
        String last = id.substring(id.lastIndexOf('.') + 1);
        for (var e : tables.entrySet()) {
            String key = e.getKey();
            if (!key.startsWith(module + "|")) continue;
            String other = key.substring(module.length() + 1);
            if (other.substring(other.lastIndexOf('.') + 1).equals(last))
                e.getValue().doubts.add("nom « " + name.strip() + " » dans " + path + ":" + lineOf(clean, at + leading(clean.substring(at)))
                        + ", schéma différent de la déclaration");
        }
        return null;
    }

    /** Values of INSERT INTO t [(columns)] VALUES (…), (…) for the identity column; anything else is a doubt. */
    private static void insert(IdentityTable t, String path, String clean, int from, int to) {
        String rest = clean.substring(from, to);
        int index = t.index, cursor = from;
        String where = path + ":" + lineOf(clean, from);
        if (rest.startsWith("(")) {
            int close = closing(clean, from, to);
            if (close < 0) { t.doubts.add("INSERT illisible dans " + where); return; }
            List<int[]> columns = split(clean, from + 1, close, ',');
            index = -1;
            for (int i = 0; i < columns.size(); i++)
                if (identifier(clean.substring(columns.get(i)[0], columns.get(i)[1]).strip()).equals(identifier(t.column))) index = i;
            cursor = close + 1;
        }
        String tail = clean.substring(cursor, to).strip();
        if (!tail.toUpperCase(java.util.Locale.ROOT).startsWith("VALUES")) {
            if (tail.toUpperCase(java.util.Locale.ROOT).matches("DEFAULT\\s+VALUES\\s*")) { generated(t, where); return; }
            t.doubts.add("INSERT … SELECT dans " + where);
            return;
        }
        if (index < 0) { generated(t, where); return; }   // the identity column is not given: generated
        int values = clean.indexOf(tail, cursor) + "VALUES".length();
        for (int[] row : split(clean, values, to, ',')) {
            String r = clean.substring(row[0], row[1]).strip();
            if (!r.startsWith("(") || !r.endsWith(")")) { t.doubts.add("VALUES illisible dans " + where); return; }
            int open = row[0] + clean.substring(row[0], row[1]).indexOf('(');
            int close = closing(clean, open, row[1]);
            List<int[]> cells = split(clean, open + 1, close, ',');
            if (index >= cells.size()) { t.doubts.add("VALUES incomplet dans " + where); return; }
            String v = clean.substring(cells.get(index)[0], cells.get(index)[1]).strip();
            if (v.equalsIgnoreCase("DEFAULT")) { generated(t, where); continue; }
            // H2 2.x (default mode) refuses NULL in an identity column (SQLState 23502), where H2 1.x generated a value.
            if (v.equalsIgnoreCase("NULL")) { t.doubts.add("NULL inséré dans la colonne d'identité (" + where + "), refusé par H2 2.x : écrivez DEFAULT"); continue; }
            if (!INTEGER_LITERAL.matcher(v).matches()) { t.doubts.add("valeur calculée dans " + where); return; }
            var n = new java.math.BigInteger(v);
            if (t.max == null || n.compareTo(t.max) > 0) t.max = n;
            t.lastInsertFile = path;
        }
    }

    /** The text with -- and /* comments blanked (line breaks kept), string literals and quoted names untouched. */
    static String withoutComments(String sql) {
        StringBuilder b = new StringBuilder(sql);
        int i = 0, n = sql.length();
        while (i < n) {
            char c = sql.charAt(i);
            if (c == '\'' || c == '"') {
                int j = i + 1;
                while (j < n) {
                    if (sql.charAt(j) == c) { if (j + 1 < n && sql.charAt(j + 1) == c) { j += 2; continue; } break; }
                    j++;
                }
                i = j + 1;
            } else if (c == '-' && i + 1 < n && sql.charAt(i + 1) == '-') {
                while (i < n && sql.charAt(i) != '\n') { b.setCharAt(i, ' '); i++; }
            } else if (c == '/' && i + 1 < n && sql.charAt(i + 1) == '*') {
                int end = sql.indexOf("*/", i + 2);
                end = end < 0 ? n : end + 2;
                for (int k = i; k < end; k++) if (sql.charAt(k) != '\n') b.setCharAt(k, ' ');
                i = end;
            } else i++;
        }
        return b.toString();
    }

    /** [start, end) ranges of text between separators at parenthesis depth 0, outside quotes. */
    private static List<int[]> split(String s, int from, int to, char separator) {
        List<int[]> out = new ArrayList<>();
        int depth = 0, start = from;
        for (int i = from; i < to; i++) {
            char c = s.charAt(i);
            if (c == '\'' || c == '"') {
                int j = i + 1;
                while (j < to && !(s.charAt(j) == c && (j + 1 >= to || s.charAt(j + 1) != c))) j += s.charAt(j) == c ? 2 : 1;
                i = j;
            } else if (c == '(') depth++;
            else if (c == ')') depth--;
            else if (c == separator && depth == 0) { if (!s.substring(start, i).isBlank()) out.add(new int[] {start, i}); start = i + 1; }
        }
        if (start < to && !s.substring(start, to).isBlank()) out.add(new int[] {start, to});
        return out;
    }

    /** The parenthesis closing the one at open, outside quotes, or -1. */
    private static int closing(String s, int open, int to) {
        int depth = 0;
        for (int i = open; i < to; i++) {
            char c = s.charAt(i);
            if (c == '\'' || c == '"') {
                int j = i + 1;
                while (j < to && !(s.charAt(j) == c && (j + 1 >= to || s.charAt(j + 1) != c))) j += s.charAt(j) == c ? 2 : 1;
                i = j;
            } else if (c == '(') depth++;
            else if (c == ')' && --depth == 0) return i;
        }
        return -1;
    }

    private static int lineOf(String text, int offset) {
        int line = 1;
        for (int i = 0; i < offset && i < text.length(); i++) if (text.charAt(i) == '\n') line++;
        return line;
    }

    private static int leading(String s) { return s.length() - s.stripLeading().length(); }

    /** H2 names: unquoted ones are upper-cased, quoted ones kept as written. */
    private static String identifier(String name) {
        StringBuilder out = new StringBuilder();
        for (String part : name.strip().split("\\.(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)")) {
            if (out.length() > 0) out.append('.');
            out.append(part.startsWith("\"") && part.endsWith("\"") && part.length() > 1 ? part.substring(1, part.length() - 1)
                    : part.toUpperCase(java.util.Locale.ROOT));
        }
        return out.toString();
    }

    /** "api/" for api/src/main/resources/…, "" for src/main/resources/…: tables of different modules are different. */
    private static String module(String path) {
        int at = path.indexOf("src/main/resources/");
        return at <= 0 ? "" : path.substring(0, at);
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
     * The notes for this patch. bootFrom/bootTo: the Spring Boot upgrade the patch places (empty when none); mysql: where
     * the old driver coordinates were found; resources: application properties and SQL scripts read; coverage: what was
     * read and what was not.
     */
    static List<Map<String,Object>> notes(Scan scan, String bootFrom, String bootTo, List<Map<String,Object>> entries,
                                          Mysql mysql, List<PomFile> resources, Coverage coverage) {
        List<Map<String,Object>> out = new ArrayList<>();
        List<PomFile> res = resources == null ? List.of() : resources;
        Coverage cov = coverage == null ? Coverage.NONE : coverage;
        Mysql my = mysql == null ? Mysql.NONE : mysql;

        // 1. MySQL driver coordinates (Spring Boot 2.7.8+).
        boolean usesMysql = scan.components().stream().anyMatch(c -> MYSQL_OLD.equals(c.group() + ":" + c.name())) || my.found();
        if (usesMysql && crosses(bootFrom, bootTo, MYSQL_RELOCATED_IN)) {
            if (!my.relocated().isEmpty())
                out.add(note("MYSQL_COORDINATES", true, "Pilote MySQL : nouvelles coordonnées dans le patch",
                        "À partir de Spring Boot " + MYSQL_RELOCATED_IN + ", la version du pilote MySQL n'est gérée que sous " + MYSQL_NEW
                                + " : " + MYSQL_OLD + " sans version ne serait plus résolu. Le patch remplace " + MYSQL_OLD + " par "
                                + MYSQL_NEW + " dans les déclarations de dépendance gérées par Spring Boot " + bootTo
                                + " (même pilote, version gérée).", my.relocated()));
            if (!my.explicit().isEmpty())
                out.add(note("MYSQL_COORDINATES_EXPLICIT", false, "Pilote MySQL : version explicite conservée",
                        MYSQL_OLD + " est déclaré avec sa propre version : il reste valide mais n'est plus suivi par Spring Boot "
                                + bootTo + ". Remplacez-le par " + MYSQL_NEW + " sans version pour bénéficier des mises à jour gérées.", my.explicit()));
            if (!my.catalog().isEmpty())
                out.add(note("MYSQL_COORDINATES_CATALOG", false, "Pilote MySQL : catalogue de versions conservé",
                        "Le catalogue déclare " + MYSQL_OLD + " (non modifié par LegacyGuard) : à partir de Spring Boot " + MYSQL_RELOCATED_IN
                                + ", déclarez " + MYSQL_NEW + ".", my.catalog()));
            if (!my.review().isEmpty())
                out.add(note("MYSQL_COORDINATES_REVIEW", false, "Pilote MySQL : mentions à revoir",
                        MYSQL_OLD + " apparaît hors d'une déclaration de dépendance reconnue, ou dans un module sans la gestion Spring Boot"
                                + " que le patch met à jour : texte conservé. Vérifiez chaque mention.", my.review()));
            if (!my.found())
                out.add(note("MYSQL_COORDINATES_TRANSITIVE", false, "Pilote MySQL : présent sans déclaration directe",
                        MYSQL_OLD + " est dans le projet sans être déclaré dans les fichiers de build fournis (dépendance transitive ou"
                                + " fichier absent) : vérifiez qu'il résout toujours avec Spring Boot " + bootTo + ".", List.of()));
        }

        // 2. spring.datasource.* initialization properties, removed in Spring Boot 2.7: the full key, never a neighbour.
        if (crosses(bootFrom, bootTo, SQL_INIT_REMOVED_IN)) {
            List<String> where = new ArrayList<>(), replace = new ArrayList<>(), uncertain = new ArrayList<>();
            for (PomFile f : res) {
                if (f.path().endsWith(".sql")) continue;
                for (Key k : keys(f)) {
                    if (k.uncertain()) { uncertain.add(f.path() + ":" + k.line()); continue; }
                    String old = SQL_INIT_RELAXED.get(relaxed(k.path()));
                    if (old == null) continue;
                    where.add(f.path() + ":" + k.line());
                    replace.add(old + " → " + SQL_INIT.get(old));
                }
            }
            if (!where.isEmpty())
                out.add(note("SQL_INIT_PROPERTIES", false, "Initialisation SQL : propriétés retirées en Spring Boot 2.7",
                        "Les propriétés spring.datasource.* d'initialisation (dépréciées en 2.5) sont retirées en 2.7 : les scripts SQL ne"
                                + " seraient plus chargés. Renommez-les (non modifié par LegacyGuard) : "
                                + String.join(" ; ", new java.util.LinkedHashSet<>(replace)) + "."
                                + (replace.stream().anyMatch(r -> r.contains("-username") || r.contains("-password"))
                                        ? " Les identifiants distincts pour le schéma et les données n'existent plus : un seul couple spring.sql.init.username/password."
                                        : "")
                                + (cov.applicationOmitted() > 0 ? " Des fichiers application n'ont pas été lus : vérifiez-les aussi." : ""), where));
            if (!uncertain.isEmpty())
                out.add(note("SQL_INIT_UNCERTAIN", false, "Initialisation SQL : lecture incertaine",
                        "Ces lignes définissent la configuration spring.datasource sous une forme que LegacyGuard ne lit pas avec certitude"
                                + " (mapping en ligne, ancre ou fusion YAML) : vérifiez-y les propriétés spring.datasource.* d'initialisation,"
                                + " retirées en Spring Boot 2.7 au profit de spring.sql.init.*.", uncertain));
            if (where.isEmpty() && uncertain.isEmpty() && (cov.applicationRead() == 0 || cov.applicationOmitted() > 0))
                out.add(note("SQL_INIT_PROPERTIES_UNCHECKED", false, "Initialisation SQL : fichiers application non lus",
                        "Spring Boot " + bootTo + " ne lit plus spring.datasource.schema, .data, .initialization-mode… (remplacés par"
                                + " spring.sql.init.*). " + (cov.applicationRead() == 0 ? "Aucun fichier application*.properties / *.yml n'a été lu"
                                : cov.applicationOmitted() + " fichier(s) application n'ont pas été lus") + " : vérifiez-les.", List.of()));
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
            var h2 = h2(res, cov.sqlOmitted() == 0);
            boolean anySql = cov.sqlRead() > 0;
            out.add(note("H2_V2", false, "H2 " + h2From + " → " + h2To + " : migration manuelle à prévoir",
                    "H2 2.x est incompatible avec H2 1.x. LegacyGuard ne modifie aucun script SQL. "
                            + (h2.identityLines().isEmpty() ? (anySql ? "Aucune déclaration « INTEGER IDENTITY » trouvée dans les scripts lus ; "
                                    : "Aucun script SQL lu : ") + "vérifiez tout de même les scripts et les tests. "
                            : "« INTEGER IDENTITY » ne fonctionne plus : écrivez « INTEGER GENERATED BY DEFAULT AS IDENTITY » (lignes"
                                    + " listées). ")
                            + (h2.restarts().isEmpty() && h2.toCheck().isEmpty() ? "" : "Les données initiales insèrent des identifiants"
                                    + " explicites et H2 2.x ne fait plus avancer le compteur : la prochaine insertion réutiliserait un identifiant"
                                    + " existant. ")
                            + (h2.restarts().isEmpty() ? "" : "Pour les données de ces scripts, ajoutez " + String.join(" ; ", h2.restarts())
                                    + " (une base qui contient d'autres lignes demande son maximum réel). ")
                            + (h2.toCheck().isEmpty() ? "" : "Maximum non déterminable avec certitude, à contrôler sur la base : "
                                    + String.join(" ; ", h2.toCheck()) + ". ")
                            + (cov.sqlOmitted() > 0 ? "Des scripts SQL n'ont pas été lus : la liste peut être incomplète. " : "")
                            + "H2 2.x réserve davantage de mots-clés (option NON_KEYWORDS en dépannage) ; une base fichier H2 1.x"
                            + " doit être exportée (SCRIPT) avec H2 1.x puis réimportée (RUNSCRIPT). Lancez les tests avant d'appliquer.",
                    h2.identityLines()));
        }
        return out;
    }

    /** SQL_INIT keys in Spring's relaxed form (lower case, no dash or underscore): "spring.datasource.initializationmode". */
    private static final Map<String,String> SQL_INIT_RELAXED = relaxedKeys();

    private static Map<String,String> relaxedKeys() {
        Map<String,String> m = new LinkedHashMap<>();
        for (String k : SQL_INIT.keySet()) m.put(relaxed(k), k);
        return java.util.Collections.unmodifiableMap(m);
    }

    /** Spring Boot relaxed binding: case, dashes and underscores ignored; list indexes ([0]) dropped. */
    static String relaxed(String key) {
        return key.replaceAll("\\[[^\\]]*\\]", "").toLowerCase(java.util.Locale.ROOT).replace("-", "").replace("_", "");
    }

    /** A configuration key set at a line of a file: its full path, or a line read without certainty. */
    record Key(int line, String path, boolean uncertain) {}

    /** Keys of a .properties or .yml/.yaml file, with their full path; values are never kept. */
    static List<Key> keys(PomFile f) {
        return f.path().endsWith(".properties") ? propertiesKeys(f.text()) : yamlKeys(f.text());
    }

    private static List<Key> propertiesKeys(String text) {
        List<Key> out = new ArrayList<>();
        String[] lines = text.split("\r?\n", -1);
        boolean continued = false;
        for (int i = 0; i < lines.length; i++) {
            String raw = lines[i];
            boolean wasContinued = continued;
            continued = trailingBackslashes(raw) % 2 == 1;
            if (wasContinued) continue;
            String l = raw.stripLeading();
            if (l.isEmpty() || l.startsWith("#") || l.startsWith("!")) continue;
            StringBuilder key = new StringBuilder();
            for (int j = 0; j < l.length(); j++) {
                char c = l.charAt(j);
                if (c == '\\' && j + 1 < l.length()) { key.append(l.charAt(++j)); continue; }
                if (c == '=' || c == ':' || Character.isWhitespace(c)) break;
                key.append(c);
            }
            if (key.length() > 0) out.add(new Key(i + 1, key.toString(), false));
        }
        return out;
    }

    private static int trailingBackslashes(String s) {
        int n = 0;
        for (int i = s.length() - 1; i >= 0 && s.charAt(i) == '\\'; i--) n++;
        return n;
    }

    private static final Pattern YAML_KEY = Pattern.compile("^(\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^']|'')*'|[^\\s#'\"{\\[\\]},&*!|>%@`-][^#]*?|-[^\\s#][^#]*?)\\s*:(?:\\s+(.*))?$");

    /**
     * YAML keys with their full path (indentation, dotted keys, several documents), without a YAML library. A flow
     * mapping, an anchor merge or a complex key under spring (or spring.datasource) cannot be followed with certainty:
     * that line is returned as uncertain rather than guessed.
     */
    private static List<Key> yamlKeys(String text) {
        List<Key> out = new ArrayList<>();
        java.util.Deque<Object[]> stack = new java.util.ArrayDeque<>();   // {indent, path}
        String[] lines = text.split("\r?\n", -1);
        int scalarIndent = -1;
        for (int i = 0; i < lines.length; i++) {
            String raw = lines[i].replace("\t", "  ");
            String content = stripYamlComment(raw);
            if (content.isBlank()) continue;
            int indent = raw.length() - raw.stripLeading().length();
            if (scalarIndent >= 0) {
                if (indent > scalarIndent) continue;
                scalarIndent = -1;
            }
            String body = content.strip();
            if (indent == 0 && (body.equals("---") || body.startsWith("--- ") || body.equals("..."))) { stack.clear(); continue; }
            if (body.startsWith("%")) continue;
            // List items: their keys sit one level deeper, under an index.
            while (body.startsWith("- ") || body.equals("-")) {
                while (!stack.isEmpty() && (int) stack.peek()[0] >= indent) stack.pop();
                String parent = stack.isEmpty() ? "" : (String) stack.peek()[1];
                stack.push(new Object[] {indent, parent + "[]"});
                int shift = body.equals("-") ? 1 : 2;
                indent += shift + (body.length() > shift ? body.substring(shift).length() - body.substring(shift).stripLeading().length() : 0);
                body = body.length() > shift ? body.substring(shift).strip() : "";
            }
            if (body.isEmpty()) continue;
            while (!stack.isEmpty() && (int) stack.peek()[0] >= indent) stack.pop();
            String parent = stack.isEmpty() ? "" : (String) stack.peek()[1];
            Matcher m = YAML_KEY.matcher(body);
            if (!m.matches()) {
                if (body.startsWith("{") || body.startsWith("?") || body.startsWith("<<")) {
                    if (concerns(parent)) out.add(new Key(i + 1, parent, true));
                }
                continue;
            }
            String key = unquote(m.group(1).strip());
            String full = parent.isEmpty() ? key : parent + "." + key;
            String value = m.group(2) == null ? "" : m.group(2).strip();
            if (key.equals("<<")) { if (concerns(parent)) out.add(new Key(i + 1, parent, true)); continue; }
            if (value.startsWith("{") || value.startsWith("*") || (value.startsWith("&") && value.contains("{"))) {
                if (concerns(full)) out.add(new Key(i + 1, full, true));
                else out.add(new Key(i + 1, full, false));
                continue;
            }
            out.add(new Key(i + 1, full, false));
            if (value.isEmpty() || value.startsWith("&") && !value.contains(" ")) stack.push(new Object[] {indent, full});
            else if (value.startsWith("|") || value.startsWith(">")) scalarIndent = indent;
        }
        return out;
    }

    /** True when the path is spring, spring.datasource or under it (relaxed form): where the removed keys live. */
    private static boolean concerns(String path) {
        String p = relaxed(path);
        return p.equals("spring") || p.equals("spring.datasource") || p.startsWith("spring.datasource.");
    }

    private static String unquote(String key) {
        if (key.length() > 1 && key.startsWith("\"") && key.endsWith("\"")) return key.substring(1, key.length() - 1).replace("\\\"", "\"");
        if (key.length() > 1 && key.startsWith("'") && key.endsWith("'")) return key.substring(1, key.length() - 1).replace("''", "'");
        return key;
    }

    /** The line without its comment: a # at the start or after a blank, outside quotes. */
    private static String stripYamlComment(String line) {
        char quote = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quote != 0) { if (c == quote) quote = 0; continue; }
            if ((c == '"' || c == '\'') && (i == 0 || " :[{,-".indexOf(line.charAt(i - 1)) >= 0)) quote = c;
            else if (c == '#' && (i == 0 || Character.isWhitespace(line.charAt(i - 1)))) return line.substring(0, i);
        }
        return line;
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

}
