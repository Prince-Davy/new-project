package com.legacyguard;

import java.nio.file.Path;

/** Version and default locations, the same whether LegacyGuard runs from sources or from the released jar. */
public final class AppInfo {
    private AppInfo() {}

    /** Version stamped in the jar manifest at release time; "dev" when running from compiled sources. */
    public static String version() {
        String v = AppInfo.class.getPackage() == null ? null : AppInfo.class.getPackage().getImplementationVersion();
        return v == null || v.isBlank() ? "dev" : v;
    }

    /** True when running from a packaged jar (java -jar legacyguard.jar). */
    public static boolean packaged() {
        try {
            var source = AppInfo.class.getProtectionDomain().getCodeSource();
            return source != null && source.getLocation().getPath().endsWith(".jar");
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /**
     * Scans directory: LEGACYGUARD_DATA_DIR, else ~/.legacyguard/scans for the released jar (it can be launched from any
     * folder), else data/scans next to the sources. Caches (CISA KEV, Maven Central) sit next to it.
     */
    public static Path dataDir() {
        String explicit = System.getenv().getOrDefault("LEGACYGUARD_DATA_DIR", "");
        if (!explicit.isBlank()) return Path.of(explicit).toAbsolutePath().normalize();
        if (packaged()) return Path.of(System.getProperty("user.home"), ".legacyguard", "scans").toAbsolutePath().normalize();
        return Path.of("data/scans").toAbsolutePath().normalize();
    }
}
