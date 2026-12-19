package com.legacyguard;

import com.legacyguard.ScanModel.BootEvidence;
import com.legacyguard.ScanModel.BootOption;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Semaphore;

/**
 * For an application on Spring Boot X, reads the published spring-boot-dependencies BOM of the latest
 * patch of every later release line (2.5.x, 2.6.x, 2.7.x, 3.0.x...) and the BOMs it imports, and keeps the
 * version each line would bring for the scan's vulnerable artifacts. Only public BOM POMs are requested.
 */
public final class SpringBootBomClient {
    static final String BOOT_BOM = "org.springframework.boot:spring-boot-dependencies";
    private static final int MAX_LINES = 14;
    private final MavenCentralClient central;
    private final Clock clock;

    public SpringBootBomClient(MavenCentralClient central) { this(central, Clock.systemUTC()); }
    public SpringBootBomClient(MavenCentralClient central, Clock clock) { this.central = central; this.clock = clock; }
    static SpringBootBomClient disabled() { return new SpringBootBomClient(MavenCentralClient.disabled()); }

    /** Latest release of each major.minor line at or after the installed one, excluding the installed version. */
    static List<String> candidateLines(String current, List<String> published) {
        Map<String,String> latest = new LinkedHashMap<>();
        for (String v : published) {
            if (!MavenVersion.isUsable(v) || MavenVersion.isPreRelease(v) || MavenVersion.compare(v, current) <= 0) continue;
            if (MavenVersion.compare(MavenVersion.branch(v), MavenVersion.branch(current)) < 0) continue;
            latest.merge(MavenVersion.branch(v), v, (a, b) -> MavenVersion.compare(a, b) >= 0 ? a : b);
        }
        return latest.values().stream().sorted(MavenVersion::compare).limit(MAX_LINES).toList();
    }

    public BootEvidence check(String currentBoot, Collection<String> vulnerableCoordinates) {
        if (!central.enabled() || currentBoot == null || !MavenVersion.isUsable(currentBoot)
                || vulnerableCoordinates.isEmpty()) return BootEvidence.unavailable();
        List<String> published = central.versionsOf(BOOT_BOM);
        if (published == null || published.isEmpty()) return BootEvidence.unavailable();
        List<String> wanted = vulnerableCoordinates.stream().filter(MavenCentralClient::valid).distinct().toList();
        Semaphore slots = new Semaphore(4);
        Map<String,String> importBoms = new java.util.concurrent.ConcurrentHashMap<>();
        List<CompletableFuture<BootOption>> futures = new ArrayList<>();
        for (String line : candidateLines(currentBoot, published)) {
            futures.add(CompletableFuture.supplyAsync(() -> {
                slots.acquireUninterruptibly();
                try { return option(line, wanted, importBoms); } finally { slots.release(); }
            }));
        }
        List<BootOption> options = new ArrayList<>();
        for (var future : futures) {
            try {
                BootOption option = future.get();
                if (option != null) options.add(option);
            } catch (Exception ignored) { /* an unreadable line is simply not offered */ }
        }
        if (options.isEmpty()) return BootEvidence.unavailable();
        options.sort(Comparator.comparing(BootOption::version, MavenVersion::compare));
        // Published versions of each imported BOM, so that a property such as spring-framework.version
        // is only suggested with a value that exists for spring-framework-bom.
        Map<String,List<String>> importedReleases = new LinkedHashMap<>();
        for (var e : new java.util.TreeMap<>(importBoms).entrySet()) {
            List<String> versions = central.versionsOf(e.getValue());
            if (versions != null && !versions.isEmpty()) importedReleases.put(e.getKey(), versions);
        }
        return new BootEvidence(true, clock.instant().toString(), currentBoot, options, importedReleases);
    }

    private BootOption option(String bootVersion, List<String> wanted, Map<String,String> importBoms) {
        String pom = central.pom(BOOT_BOM, bootVersion);
        List<BomReader.Managed> entries = BomReader.read(pom, bootVersion);
        if (entries.isEmpty()) return null;
        Map<String,String> direct = new LinkedHashMap<>(), directProperty = new LinkedHashMap<>();
        List<BomReader.Managed> imports = new ArrayList<>();
        for (var e : entries) {
            if (e.imported()) imports.add(e);
            else {
                direct.putIfAbsent(e.coordinate(), e.version());
                if (!e.versionProperty().isEmpty()) directProperty.putIfAbsent(e.coordinate(), e.versionProperty());
            }
        }
        // Most specific imported BOM first (com.fasterxml.jackson before com.fasterxml).
        imports.sort(Comparator.comparingInt((BomReader.Managed m) -> m.groupId().length()).reversed());
        Map<String, Map<String,String>> importedCache = new LinkedHashMap<>();
        Map<String,String> managed = new LinkedHashMap<>(), properties = new LinkedHashMap<>();
        for (String coordinate : wanted) {
            String version = direct.get(coordinate);
            if (version != null && directProperty.containsKey(coordinate)) properties.put(coordinate, directProperty.get(coordinate));
            if (version == null) {
                String group = coordinate.substring(0, coordinate.indexOf(':'));
                for (var imp : imports) {
                    if (!group.equals(imp.groupId()) && !group.startsWith(imp.groupId() + ".")) continue;
                    Map<String,String> content = importedCache.computeIfAbsent(imp.coordinate() + ":" + imp.version(), k -> {
                        Map<String,String> map = new LinkedHashMap<>();
                        Map<String,String> inherited = imp.versionProperty().isEmpty()
                                ? Map.of() : Map.of(imp.versionProperty(), imp.version());
                        for (var m : BomReader.read(central.pom(imp.coordinate(), imp.version()), imp.version(), inherited))
                            if (!m.imported()) map.putIfAbsent(m.coordinate(), m.version());
                        return map;
                    });
                    version = content.get(coordinate);
                    if (version != null) {
                        if (!imp.versionProperty().isEmpty()) {
                            properties.put(coordinate, imp.versionProperty());
                            importBoms.putIfAbsent(imp.versionProperty(), imp.coordinate());
                        }
                        break;
                    }
                }
            }
            if (version != null) managed.put(coordinate, version);
        }
        return new BootOption(bootVersion, managed, properties);
    }
}
