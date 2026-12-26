package com.legacyguard;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Display preferences of this workstation (3.0, lot 1C-2): the interface language and the default report language,
 * in one versioned file, {@code preferences.json}, in the folder given to the constructor (next to the reports folder:
 * {@code ~/.legacyguard/} for the released JAR). This class never reads the environment: its folder is given.
 * <ul>
 *   <li>Strict: {@code {"schema":1,"interfaceLanguage":"fr"|"en","reportLanguage":"fr"|"en"}}, UTF-8 without BOM, at most
 *       1 KiB, no other key, no duplicate key, no escape sequence. Anything else reads as French / French
 *       ({@code DEFAULT_INVALID}) and the file is kept as it is: never rewritten, migrated or removed by a read.</li>
 *   <li>Absent: French / French ({@code DEFAULT_MISSING}); a read writes nothing.</li>
 *   <li>Write: a temporary file in the same folder, flushed to disk, then an atomic move onto the file. When the system
 *       cannot replace atomically, the write is refused (old file intact): never a non-atomic fallback. A symbolic
 *       link or a folder in place of the file is refused, its target untouched.</li>
 *   <li>Never stored: access code, session, CSRF token, role, identity, report identifier, path.</li>
 * </ul>
 */
final class PreferencesStore {
    static final String FILE = "preferences.json";
    static final int MAX_BYTES = 1024;
    static final int SCHEMA = 1;

    enum Source { FILE, DEFAULT_MISSING, DEFAULT_INVALID }

    record Preferences(ReportLanguage interfaceLanguage, ReportLanguage reportLanguage, Source source) {
        /** The answer of GET /api/v1/preferences: schema, the two codes and where they come from; never a path. */
        Map<String,Object> toMap() {
            Map<String,Object> out = new LinkedHashMap<>();
            out.put("schema", SCHEMA);
            out.put("interfaceLanguage", interfaceLanguage.code());
            out.put("reportLanguage", reportLanguage.code());
            out.put("source", source.name());
            return out;
        }
    }

    /** The last step of a write: an atomic replacement of target by source (injected by tests to make it fail). */
    @FunctionalInterface interface Mover { void move(Path source, Path target) throws IOException; }

    /** A write that could not be done safely: the old file is intact. */
    static final class WriteRefused extends IOException {
        WriteRefused(String message, Throwable cause) { super(message, cause); }
    }

    /** One writer at a time in this process; between processes the last atomic move wins. */
    private static final ReentrantLock WRITE = new ReentrantLock();
    private static final Mover ATOMIC = (source, target) -> Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);

    private final Path dir;
    private final Mover mover;
    private final AtomicBoolean warned = new AtomicBoolean();

    PreferencesStore(Path dir) { this(dir, ATOMIC); }
    PreferencesStore(Path dir, Mover mover) { this.dir = dir.toAbsolutePath().normalize(); this.mover = mover; }

    Path file() { return dir.resolve(FILE); }

    /** The preferences as they are on disk, read again at each call (two servers on two ports see the same values). */
    Preferences read() {
        Path f = file();
        BasicFileAttributes attrs;
        try { attrs = Files.readAttributes(f, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS); }
        catch (NoSuchFileException ex) { return defaults(Source.DEFAULT_MISSING); }
        catch (IOException ex) { return invalid(); }
        if (!attrs.isRegularFile() || attrs.size() > MAX_BYTES) return invalid();
        byte[] bytes;
        try (InputStream in = Files.newInputStream(f, LinkOption.NOFOLLOW_LINKS)) { bytes = in.readNBytes(MAX_BYTES + 1); }
        catch (IOException ex) { return invalid(); }
        if (bytes.length > MAX_BYTES) return invalid();
        try {
            Map<String,Object> m = strictObject(decode(bytes));
            if (!m.keySet().equals(Set.of("schema", "interfaceLanguage", "reportLanguage"))) return invalid();
            if (!Long.valueOf(SCHEMA).equals(m.get("schema"))) return invalid();
            return new Preferences(language(m.get("interfaceLanguage")), language(m.get("reportLanguage")), Source.FILE);
        } catch (IllegalArgumentException ex) {
            return invalid();
        }
    }

    /** Writes both values and returns them as read back. IOException: nothing changed on disk. */
    Preferences write(ReportLanguage interfaceLanguage, ReportLanguage reportLanguage) throws IOException {
        byte[] content = ("{\"schema\":" + SCHEMA + ",\"interfaceLanguage\":\"" + interfaceLanguage.code()
                + "\",\"reportLanguage\":\"" + reportLanguage.code() + "\"}\n").getBytes(StandardCharsets.UTF_8);
        WRITE.lock();
        try {
            Files.createDirectories(dir);
            Path f = file();
            if (Files.exists(f, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS))
                throw new WriteRefused("preferences file is not a regular file", null);
            Path tmp = temporary();
            try {
                try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                    ByteBuffer buf = ByteBuffer.wrap(content);
                    while (buf.hasRemaining()) ch.write(buf);
                    ch.force(true);
                }
                mover.move(tmp, f);
            } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
                throw new WriteRefused("atomic replacement unavailable on this file system", ex);
            } finally {
                Files.deleteIfExists(tmp);
            }
            syncFolder();
        } finally {
            WRITE.unlock();
        }
        return read();      // what is on disk now (another process may have written after this one)
    }

    private Path temporary() throws IOException {
        try {
            return Files.createTempFile(dir, ".preferences-", ".tmp", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException ex) {
            return Files.createTempFile(dir, ".preferences-", ".tmp");    // Windows: the user profile's rights
        }
    }

    /** The move is durable once the folder entry is: best effort where the system allows opening a folder. */
    private void syncFolder() {
        try (FileChannel ch = FileChannel.open(dir, StandardOpenOption.READ)) { ch.force(true); }
        catch (IOException | UnsupportedOperationException ex) { /* not available on this system */ }
    }

    private Preferences invalid() {
        if (warned.compareAndSet(false, true))
            System.err.println("Préférences d'affichage illisibles : français utilisé, fichier conservé tel quel.");
        return defaults(Source.DEFAULT_INVALID);
    }
    private static Preferences defaults(Source source) { return new Preferences(ReportLanguage.FR, ReportLanguage.FR, source); }

    /**
     * Body of PUT /api/v1/preferences: exactly {"interfaceLanguage":"fr"|"en","reportLanguage":"fr"|"en"}, nothing else.
     * IllegalArgumentException (a 400) for anything else, before any write.
     */
    static ReportLanguage[] parseRequest(byte[] body) {
        Map<String,Object> m = strictObject(decode(body));
        if (!m.keySet().equals(Set.of("interfaceLanguage", "reportLanguage")))
            throw new IllegalArgumentException("Préférences : deux champs attendus, interfaceLanguage et reportLanguage.");
        return new ReportLanguage[]{language(m.get("interfaceLanguage")), language(m.get("reportLanguage"))};
    }

    private static ReportLanguage language(Object v) {
        if ("fr".equals(v)) return ReportLanguage.FR;
        if ("en".equals(v)) return ReportLanguage.EN;
        throw new IllegalArgumentException("Préférences : langue non prise en charge. Langues disponibles : fr, en.");
    }

    private static String decode(byte[] bytes) {
        try {
            String s = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            if (s.startsWith("\uFEFF")) throw new IllegalArgumentException("Préférences : BOM refusé.");
            return s;
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Préférences : UTF-8 attendu.");
        }
    }

    /**
     * One flat JSON object of strings and whole numbers: no nesting, no escape sequence, no duplicate key, nothing after
     * it. Deliberately narrower than JSON (Json.parse keeps the last of two duplicate keys): the file and the request
     * either mean exactly one thing or are refused.
     */
    static Map<String,Object> strictObject(String s) {
        int[] i = {0};
        Map<String,Object> out = new LinkedHashMap<>();
        skip(s, i);
        expect(s, i, '{');
        skip(s, i);
        if (peek(s, i) == '}') { i[0]++; }
        else while (true) {
            skip(s, i);
            String key = string(s, i);
            skip(s, i);
            expect(s, i, ':');
            skip(s, i);
            Object value = peek(s, i) == '"' ? string(s, i) : number(s, i);
            if (out.put(key, value) != null) throw new IllegalArgumentException("Préférences : clé en double.");
            skip(s, i);
            char c = peek(s, i);
            i[0]++;
            if (c == '}') break;
            if (c != ',') throw new IllegalArgumentException("Préférences : JSON invalide.");
        }
        skip(s, i);
        if (i[0] != s.length()) throw new IllegalArgumentException("Préférences : contenu après l'objet.");
        return out;
    }
    private static char peek(String s, int[] i) {
        if (i[0] >= s.length()) throw new IllegalArgumentException("Préférences : JSON incomplet.");
        return s.charAt(i[0]);
    }
    private static void skip(String s, int[] i) { while (i[0] < s.length() && " \t\r\n".indexOf(s.charAt(i[0])) >= 0) i[0]++; }
    private static void expect(String s, int[] i, char c) {
        if (peek(s, i) != c) throw new IllegalArgumentException("Préférences : JSON invalide.");
        i[0]++;
    }
    private static String string(String s, int[] i) {
        expect(s, i, '"');
        int start = i[0];
        while (peek(s, i) != '"') {
            char c = s.charAt(i[0]);
            if (c == '\\' || c < 0x20) throw new IllegalArgumentException("Préférences : caractère refusé.");
            i[0]++;
        }
        String v = s.substring(start, i[0]);
        i[0]++;
        return v;
    }
    private static Long number(String s, int[] i) {
        int start = i[0];
        // ASCII 0-9 only: Character.isDigit would also take Arabic-Indic, full-width and other Unicode digits.
        while (i[0] < s.length() && s.charAt(i[0]) >= '0' && s.charAt(i[0]) <= '9') i[0]++;
        if (start == i[0] || i[0] - start > 9 || (i[0] - start > 1 && s.charAt(start) == '0')
                || (i[0] < s.length() && ".eE+-".indexOf(s.charAt(i[0])) >= 0))
            throw new IllegalArgumentException("Préférences : nombre invalide.");
        return Long.valueOf(s.substring(start, i[0]));
    }

    /**
     * Test runs only (LEGACYGUARD_TEST_ISOLATION=1): refuses a preferences folder under the user's folder, compared by
     * real path (a symbolic link into it is caught), for the JVM's user.home and for HOME and USERPROFILE alike, so a
     * test can never touch the real ~/.legacyguard. Without the variable: no check (production).
     */
    static void checkIsolation(Path dir, Map<String,String> env, String userHome) {
        if (!"1".equals(env.get("LEGACYGUARD_TEST_ISOLATION"))) return;
        Path real = realPath(dir);
        for (String home : new String[]{userHome, env.get("HOME"), env.get("USERPROFILE")}) {
            if (home == null || home.isBlank()) continue;
            Path h = realPath(Path.of(home));
            if (real.startsWith(h))
                throw new IllegalStateException("Isolation des tests : le dossier des préférences est sous le dossier de "
                        + "l'utilisateur ; démarrage refusé (LEGACYGUARD_TEST_ISOLATION=1). Indiquez un dossier temporaire "
                        + "avec LEGACYGUARD_DATA_DIR.");
        }
    }
    /** The real path of the deepest existing ancestor, followed by the rest of the path as given. */
    private static Path realPath(Path p) {
        Path abs = p.toAbsolutePath().normalize(), existing = abs;
        while (existing != null && !Files.exists(existing)) existing = existing.getParent();
        if (existing == null) return abs;
        try { return existing.toRealPath().resolve(existing.relativize(abs)).normalize(); }
        catch (IOException ex) { return abs; }
    }
}
