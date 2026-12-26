package com.legacyguard;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 3.0, lot 1C-2, PR A: the display preferences file (preferences.json), in a temporary folder only. Never the real
 * ~/.legacyguard: every store here is built on a folder this test created (P1 checks the real one from the outside).
 * P2 to P12 of the cadrage, plus atomic replacement refused when unavailable, concurrent reads and duplicate keys.
 */
public final class PreferencesStoreTests {
    private static int checks;
    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
        checks++;
    }
    private static String sha(Path p) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p)));
    }
    /** Names and bytes of a folder: nothing may be created, changed or left behind by a refusal. */
    private static Map<String,String> listing(Path dir) throws Exception {
        Map<String,String> out = new java.util.TreeMap<>();
        try (var s = Files.list(dir)) {
            for (Path p : s.toList())
                out.put(p.getFileName().toString(), Files.isRegularFile(p, java.nio.file.LinkOption.NOFOLLOW_LINKS) ? sha(p) : "<autre>");
        }
        return out;
    }
    private static Path fresh() throws IOException { return Files.createTempDirectory("legacyguard-preferences-test-"); }
    private static final String VALID = "{\"schema\":1,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}\n";

    public static void main(String[] args) throws Exception {
        ReportLanguage FR = ReportLanguage.FR, EN = ReportLanguage.EN;

        // Absent: French / French, nothing written by a read.
        Path dir = fresh();
        var store = new PreferencesStore(dir);
        var p = store.read();
        check(p.interfaceLanguage() == FR && p.reportLanguage() == FR && p.source() == PreferencesStore.Source.DEFAULT_MISSING, "absent → FR/FR " + p);
        check(listing(dir).isEmpty(), "a read creates nothing");
        check(store.file().equals(dir.resolve("preferences.json")), "file next to the data folder");

        // Valid write, read back, exact bytes on disk, nothing else in the folder.
        p = store.write(EN, FR);
        check(p.interfaceLanguage() == EN && p.reportLanguage() == FR && p.source() == PreferencesStore.Source.FILE, "write read back " + p);
        check(Files.readString(store.file()).equals(VALID), "canonical file " + Files.readString(store.file()));
        check(listing(dir).keySet().equals(Set.of("preferences.json")), "no temporary file left " + listing(dir));
        check(store.read().equals(p), "read = written");
        Map<String,Object> shown = store.read().toMap();
        check(shown.keySet().equals(Set.of("schema", "interfaceLanguage", "reportLanguage", "source"))
                && shown.get("schema").equals(1) && "en".equals(shown.get("interfaceLanguage")) && "FILE".equals(shown.get("source")),
                "toMap: schema, two codes, source, never a path " + shown);
        if (!System.getProperty("os.name").toLowerCase().contains("win"))
            check(Files.getPosixFilePermissions(store.file()).equals(java.nio.file.attribute.PosixFilePermissions.fromString("rw-------")),
                    "owner only (600) " + Files.getPosixFilePermissions(store.file()));

        // P4 malformed JSON, P5 unknown versions, P6 extra fields, P11 encodings and values, duplicate keys:
        // French / French, DEFAULT_INVALID, the file untouched (never rewritten, migrated or removed).
        List<byte[]> invalid = new ArrayList<>();
        for (String s : List.of("", "{", "not json", "[]", "null", "{\"schema\":1,\"interfaceLanguage\":\"en\"",
                "{\"schema\":2,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":0,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":\"1\",\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":1.0,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":01,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":-1,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                // R1 (contre-audit #61): only ASCII 0-9 are JSON digits; Arabic-Indic, full-width and other Unicode digits are not.
                "{\"schema\":\u0661,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":\uFF11,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":\u0660\u0661,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":\u06F1,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":\u0967,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":1\u0660,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":1,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\",\"theme\":\"dark\"}",
                "{\"schema\":1,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\",\"session\":\"x\"}",
                "{\"schema\":1,\"interfaceLanguage\":\"EN\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":1,\"interfaceLanguage\":\"fr \",\"reportLanguage\":\"fr\"}",
                "{\"schema\":1,\"interfaceLanguage\":\"de\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":1,\"interfaceLanguage\":null,\"reportLanguage\":\"fr\"}",
                "{\"schema\":1,\"interfaceLanguage\":[\"en\"],\"reportLanguage\":\"fr\"}",
                "{\"schema\":1,\"interfaceLanguage\":\"\\u0065n\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":1,\"interfaceLanguage\":\"en\",\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"fr\"}",
                "{\"schema\":1,\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"} {}",
                "\uFEFF" + VALID.strip()))
            invalid.add(s.getBytes(StandardCharsets.UTF_8));
        invalid.add(VALID.getBytes(StandardCharsets.UTF_16));
        invalid.add(new byte[]{'{', (byte) 0xC3, '"', '}'});                    // not UTF-8
        invalid.add((VALID.strip() + " ".repeat(1025 - VALID.strip().length())).getBytes(StandardCharsets.UTF_8)); // P7: 1 025 bytes
        for (byte[] bad : invalid) {
            Path d = fresh();
            Files.write(d.resolve("preferences.json"), bad);
            String before = sha(d.resolve("preferences.json"));
            var r = new PreferencesStore(d).read();
            check(r.interfaceLanguage() == FR && r.reportLanguage() == FR && r.source() == PreferencesStore.Source.DEFAULT_INVALID,
                    "invalid → FR/FR DEFAULT_INVALID : " + new String(bad, StandardCharsets.UTF_8) + " → " + r);
            check(sha(d.resolve("preferences.json")).equals(before) && listing(d).size() == 1, "invalid file untouched");
        }
        // Whitespace and key order are free in a hand-edited file; 1 024 bytes is still accepted.
        Path d0 = fresh();
        String spaced = "{ \"reportLanguage\" : \"en\" ,\n \"schema\" : 1, \"interfaceLanguage\":\"fr\" }";
        Files.writeString(d0.resolve("preferences.json"), spaced + " ".repeat(1024 - spaced.length()));
        var spacedRead = new PreferencesStore(d0).read();
        check(spacedRead.source() == PreferencesStore.Source.FILE && spacedRead.reportLanguage() == EN, "valid file of 1 024 bytes " + spacedRead);

        // P9: a symbolic link or a folder in place of the file: invalid on read, refused on write, target untouched.
        Path d9 = fresh(), outside = fresh();
        Path target = outside.resolve("elsewhere.json");
        Files.writeString(target, VALID);
        boolean links = true;
        try { Files.createSymbolicLink(d9.resolve("preferences.json"), target); } catch (UnsupportedOperationException | IOException ex) { links = false; }
        if (links) {
            var s9 = new PreferencesStore(d9);
            check(s9.read().source() == PreferencesStore.Source.DEFAULT_INVALID, "symbolic link → invalid");
            boolean refused = false;
            try { s9.write(FR, EN); } catch (IOException ex) { refused = true; }
            check(refused && Files.readString(target).equals(VALID) && Files.isSymbolicLink(d9.resolve("preferences.json")),
                    "write through a symbolic link refused, target intact");
        }
        Path d9b = fresh();
        Files.createDirectory(d9b.resolve("preferences.json"));
        var s9b = new PreferencesStore(d9b);
        check(s9b.read().source() == PreferencesStore.Source.DEFAULT_INVALID, "folder → invalid");
        boolean dirRefused = false;
        try { s9b.write(FR, EN); } catch (IOException ex) { dirRefused = true; }
        check(dirRefused && Files.isDirectory(d9b.resolve("preferences.json")) && listing(d9b).size() == 1, "write over a folder refused, nothing left");

        // P3 write failures: injected mover failing, atomic replacement unavailable (never a silent non-atomic fallback),
        // folder read-only. The old file stays byte for byte, the served value stays the old one, no temporary file.
        for (String failure : List.of("io", "atomic", "after")) {
            Path d = fresh();
            new PreferencesStore(d).write(EN, FR);
            String before = sha(d.resolve("preferences.json"));
            AtomicBoolean called = new AtomicBoolean();
            var failing = new PreferencesStore(d, (src, dst) -> {
                called.set(true);
                if (failure.equals("atomic")) throw new AtomicMoveNotSupportedException(src.toString(), dst.toString(), "test");
                if (failure.equals("after")) { Files.delete(src); throw new IOException("disque plein (test)"); }
                throw new IOException("échec d'écriture (test)");
            });
            boolean refused = false;
            try { failing.write(FR, EN); } catch (IOException ex) { refused = true; }
            check(called.get() && refused, "write failure reported (" + failure + ")");
            check(sha(d.resolve("preferences.json")).equals(before) && listing(d).keySet().equals(Set.of("preferences.json")),
                    "old file intact, no temporary file (" + failure + ") " + listing(d));
            check(failing.read().interfaceLanguage() == EN && failing.read().reportLanguage() == FR, "old value still served (" + failure + ")");
        }
        // The production mover asks for an atomic move only (no REPLACE_EXISTING fallback): checked on the source.
        String src = Files.readString(Path.of("src/main/java/com/legacyguard/PreferencesStore.java"));
        check(src.contains("StandardCopyOption.ATOMIC_MOVE") && !src.contains("REPLACE_EXISTING"),
                "atomic move only, never REPLACE_EXISTING");
        Path dro = fresh();
        new PreferencesStore(dro).write(EN, EN);
        String roBefore = sha(dro.resolve("preferences.json"));
        if (dro.toFile().setWritable(false) && !Files.isWritable(dro)) {
            boolean refused = false;
            try { new PreferencesStore(dro).write(FR, FR); } catch (IOException ex) { refused = true; }
            dro.toFile().setWritable(true);
            check(refused && sha(dro.resolve("preferences.json")).equals(roBefore), "read-only folder: refused, old file intact");
        } else dro.toFile().setWritable(true);

        // Strict request body: the two keys, exactly, values fr|en, nothing else; refused before any write.
        for (String ok : List.of("{\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"en\"}",
                " { \"reportLanguage\":\"fr\" , \"interfaceLanguage\":\"en\" } ")) {
            var v = PreferencesStore.parseRequest(ok.getBytes(StandardCharsets.UTF_8));
            check(v.length == 2 && v[0] != null && v[1] != null, "accepted " + ok);
        }
        for (String bad : List.of("", "{}", "{\"interfaceLanguage\":\"fr\"}", "{\"reportLanguage\":\"fr\"}",
                "{\"interfaceLanguage\":\"EN\",\"reportLanguage\":\"fr\"}", "{\"interfaceLanguage\":\"de\",\"reportLanguage\":\"fr\"}",
                "{\"interfaceLanguage\":\"\",\"reportLanguage\":\"fr\"}", "{\"interfaceLanguage\":null,\"reportLanguage\":\"fr\"}",
                "{\"interfaceLanguage\":1,\"reportLanguage\":\"fr\"}", "{\"interfaceLanguage\":[\"fr\"],\"reportLanguage\":\"fr\"}",
                "{\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"fr\",\"schema\":1}",
                "{\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"fr\",\"theme\":\"dark\"}",
                "{\"interfaceLanguage\":\"fr\",\"interfaceLanguage\":\"en\",\"reportLanguage\":\"fr\"}",
                "{\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"fr\"}x", "[\"fr\",\"en\"]", "\uFEFF{\"interfaceLanguage\":\"fr\",\"reportLanguage\":\"fr\"}")) {
            boolean refused = false;
            try { PreferencesStore.parseRequest(bad.getBytes(StandardCharsets.UTF_8)); } catch (IllegalArgumentException ex) { refused = true; }
            check(refused, "refused body " + bad);
        }

        // P2 concurrent writes (one process; tests/preferences_1c2.py adds two processes) with concurrent reads:
        // the file is always complete and valid, ends equal to one of the values sent, no partial read ever seen.
        Path dc = fresh();
        var shared = new PreferencesStore(dc);
        shared.write(FR, FR);
        Set<String> seen = ConcurrentHashMap.newKeySet();
        AtomicBoolean partial = new AtomicBoolean();
        CountDownLatch go = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(24)) {
            List<java.util.concurrent.Future<?>> jobs = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                final ReportLanguage ui = i % 2 == 0 ? EN : FR, rep = i % 3 == 0 ? EN : FR;
                jobs.add(pool.submit(() -> { go.await(); new PreferencesStore(dc).write(ui, rep); return null; }));
            }
            for (int i = 0; i < 4; i++)
                jobs.add(pool.submit(() -> {
                    go.await();
                    for (int k = 0; k < 200; k++) {
                        var r = new PreferencesStore(dc).read();
                        if (r.source() != PreferencesStore.Source.FILE) partial.set(true);
                        seen.add(r.interfaceLanguage().code() + "/" + r.reportLanguage().code());
                    }
                    return null;
                }));
            go.countDown();
            for (var j : jobs) j.get();
        }
        var last = shared.read();
        check(!partial.get() && last.source() == PreferencesStore.Source.FILE, "concurrent reads never partial");
        check(listing(dc).keySet().equals(Set.of("preferences.json")), "no temporary file after 20 concurrent writes " + listing(dc));
        String body = Files.readString(dc.resolve("preferences.json"));
        check(body.equals("{\"schema\":1,\"interfaceLanguage\":\"" + last.interfaceLanguage().code() + "\",\"reportLanguage\":\""
                + last.reportLanguage().code() + "\"}\n"), "final file is one complete value " + body);

        // P12: an orphan temporary file left by a crash is ignored and does not change the value.
        Path d12 = fresh();
        new PreferencesStore(d12).write(EN, EN);
        Files.writeString(d12.resolve(".preferences-123.tmp"), "{\"schema\":1,\"interfaceLanguage\":\"fr\"");
        var r12 = new PreferencesStore(d12).read();
        check(r12.interfaceLanguage() == EN && r12.reportLanguage() == EN && r12.source() == PreferencesStore.Source.FILE, "orphan ignored");

        // Isolation guard (P1, test runs only): with LEGACYGUARD_TEST_ISOLATION=1 a preferences folder under the user's
        // folder is refused, by its real path (a symbolic link into it is caught), whatever HOME or USERPROFILE say.
        Path home = fresh().toRealPath(), elsewhere = fresh().toRealPath();
        Map<String,String> isolated = Map.of("LEGACYGUARD_TEST_ISOLATION", "1");
        boolean refusedHome = false;
        try { PreferencesStore.checkIsolation(home.resolve(".legacyguard"), isolated, home.toString()); } catch (IllegalStateException ex) { refusedHome = true; }
        check(refusedHome, "folder under user.home refused");
        boolean refusedEnv = false;
        try { PreferencesStore.checkIsolation(home.resolve("x"), Map.of("LEGACYGUARD_TEST_ISOLATION", "1", "HOME", home.toString()), elsewhere.toString()); }
        catch (IllegalStateException ex) { refusedEnv = true; }
        check(refusedEnv, "folder under HOME refused even when user.home differs");
        if (links) {
            Path link = elsewhere.resolve("lien");
            Files.createSymbolicLink(link, home);
            boolean refusedLink = false;
            try { PreferencesStore.checkIsolation(link.resolve("prefs"), isolated, home.toString()); } catch (IllegalStateException ex) { refusedLink = true; }
            check(refusedLink, "symbolic link into user.home refused (real path)");
        }
        PreferencesStore.checkIsolation(elsewhere.resolve("prefs"), isolated, home.toString());
        PreferencesStore.checkIsolation(home.resolve(".legacyguard"), Map.of(), home.toString());   // production: no guard
        checks += 2;

        System.out.println("PreferencesStoreTests: " + checks + " checks passed");
    }
}
