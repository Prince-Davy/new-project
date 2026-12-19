package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Local JSON persistence with atomic writes and strict scan ID validation. */
public final class ScanStore {
    private final Path directory;
    public ScanStore(Path directory) throws IOException {
        this.directory = directory.toAbsolutePath().normalize();
        Files.createDirectories(this.directory);
    }
    private Path file(String id) {
        try { UUID.fromString(id); }
        catch (IllegalArgumentException ex) { throw new IllegalArgumentException("Invalid scan ID"); }
        return directory.resolve(id + ".json");
    }
    public void save(Scan scan) throws IOException {
        Path target = file(scan.id());
        Path temp = Files.createTempFile(directory, "scan-", ".tmp");
        try {
            var persisted = scan.toMap(true);
            persisted.remove("dependencyAnalysis"); // derived view; regenerate when reading
            Files.writeString(temp, Json.stringify(persisted), StandardCharsets.UTF_8);
            try { Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
            catch (java.nio.file.AtomicMoveNotSupportedException ex) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally { Files.deleteIfExists(temp); }
    }
    public Optional<Scan> find(String id) throws IOException {
        Path path = file(id);
        if (!Files.isRegularFile(path)) return Optional.empty();
        return Optional.of(Scan.fromMap(Json.object(Json.parse(Files.readString(path, StandardCharsets.UTF_8)))));
    }
    public List<Scan> list() throws IOException {
        List<Scan> scans = new ArrayList<>();
        try (var files = Files.list(directory)) {
            // Newest files first (identifiers are random UUIDs, so their order says nothing), then the 500 kept.
            for (Path path : files.filter(p -> p.getFileName().toString().matches("[0-9a-fA-F-]{36}\\.json"))
                    .sorted(Comparator.comparingLong(ScanStore::modified).reversed().thenComparing(Path::getFileName)).limit(500).toList()) {
                try { scans.add(Scan.fromMap(Json.object(Json.parse(Files.readString(path, StandardCharsets.UTF_8))))); }
                catch (RuntimeException ex) { System.err.println("Skipping malformed scan file: " + path.getFileName()); }
            }
        }
        scans.sort(Comparator.comparing(Scan::createdAt).reversed());
        return List.copyOf(scans);
    }
    public boolean delete(String id) throws IOException { return Files.deleteIfExists(file(id)); }

    private static long modified(Path p) {
        try { return Files.getLastModifiedTime(p).toMillis(); } catch (IOException ex) { return 0L; }
    }
}