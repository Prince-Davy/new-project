package com.legacyguard;

import static com.legacyguard.ReportText.t;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Stable persistence model. New fields have defaults so v0.1 reports remain readable. */
public final class ScanModel {
    private ScanModel() {}

    public record Component(String name, String group, String version, String purl, String type) {
        public Map<String,Object> toMap() {
            return Map.of("name", name, "group", group, "version", version, "purl", purl, "type", type);
        }
        public static Component fromMap(Map<String,Object> m) {
            return new Component(Json.string(m.get("name")), Json.string(m.get("group")),
                    Json.string(m.get("version")), Json.string(m.get("purl")), Json.string(m.get("type")));
        }
        public String coordinate() { return group.isBlank() ? name : group + ":" + name; }
    }

    /** One OSV ECOSYSTEM range for the component: affected from {@code introduced} ("0" = from the start)
     * up to {@code fixed} (excluded) or {@code lastAffected} (included); both blank = still affected. */
    public record AffectedRange(String introduced, String fixed, String lastAffected) {
        public AffectedRange {
            introduced = introduced == null || introduced.isBlank() ? "0" : introduced;
            fixed = fixed == null ? "" : fixed;
            lastAffected = lastAffected == null ? "" : lastAffected;
            if (introduced.length() > 100 || fixed.length() > 100 || lastAffected.length() > 100)
                throw new IllegalArgumentException("Range bound too long");
        }
        /** True when this range covers {@code version} (Maven ordering). */
        public boolean contains(String version) {
            if (!"0".equals(introduced) && MavenVersion.compare(version, introduced) < 0) return false;
            if (!fixed.isBlank()) return MavenVersion.compare(version, fixed) < 0;
            if (!lastAffected.isBlank()) return MavenVersion.compare(version, lastAffected) <= 0;
            return true;
        }
        public Map<String,Object> toMap() {
            Map<String,Object> m = new LinkedHashMap<>();
            m.put("introduced", introduced); m.put("fixed", fixed); m.put("lastAffected", lastAffected);
            return m;
        }
    }

    /** OSV source data only; no automatic claim that a vulnerability is exploitable or fixed. */
    public record Vulnerability(String id, String component, String version, String sourceUrl,
                                String summary, List<String> aliases, String severity,
                                String severitySource, String cvssVector, List<String> fixedVersions,
                                String published, boolean enriched, boolean withdrawn,
                                List<AffectedRange> affectedRanges) {
        public Vulnerability {
            aliases = List.copyOf(aliases);
            fixedVersions = List.copyOf(fixedVersions);
            affectedRanges = affectedRanges == null ? List.of() : List.copyOf(affectedRanges);
        }
        /** Scans and callers from before range support: no affected ranges recorded. */
        public Vulnerability(String id, String component, String version, String sourceUrl,
                             String summary, List<String> aliases, String severity,
                             String severitySource, String cvssVector, List<String> fixedVersions,
                             String published, boolean enriched, boolean withdrawn) {
            this(id, component, version, sourceUrl, summary, aliases, severity, severitySource, cvssVector,
                    fixedVersions, published, enriched, withdrawn, List.of());
        }
        public Vulnerability(String id, String component, String version, String sourceUrl) {
            this(id, component, version, sourceUrl, "", List.of(), "UNKNOWN", "", "", List.of(), "", false, false);
        }
        public String triage() {
            if (withdrawn) return "REVIEW";
            return switch (severity) {
                case "CRITICAL" -> "P0";
                case "HIGH" -> "P1";
                case "MEDIUM", "MODERATE" -> "P2";
                case "LOW" -> "P3";
                default -> "REVIEW";
            };
        }
        public Map<String,Object> toMap() {
            Map<String,Object> m = new LinkedHashMap<>();
            m.put("id", id); m.put("component", component); m.put("version", version);
            m.put("sourceUrl", sourceUrl); m.put("summary", summary); m.put("aliases", aliases);
            m.put("severity", severity); m.put("severitySource", severitySource);
            m.put("cvssVector", cvssVector);
            var parsedCvss = CvssV3.assess(cvssVector);
            m.put("cvssBaseScore", parsedCvss.map(CvssV3.Score::base).orElse(null));
            m.put("cvssVersion", parsedCvss.map(CvssV3.Score::version).orElse(""));
            m.put("fixedVersions", fixedVersions);
            m.put("published", published); m.put("enriched", enriched);
            m.put("withdrawn", withdrawn); m.put("triage", triage());
            m.put("affectedRanges", affectedRanges.stream().map(AffectedRange::toMap).toList());
            return m;
        }
        public static Vulnerability fromMap(Map<String,Object> m) {
            return new Vulnerability(Json.string(m.get("id")), Json.string(m.get("component")),
                    Json.string(m.get("version")), Json.string(m.get("sourceUrl")),
                    Json.string(m.get("summary")), strings(m.get("aliases")),
                    blankAsUnknown(Json.string(m.get("severity"))),
                    Json.string(m.get("severitySource")), Json.string(m.get("cvssVector")),
                    strings(m.get("fixedVersions")), Json.string(m.get("published")),
                    Boolean.TRUE.equals(m.get("enriched")), Boolean.TRUE.equals(m.get("withdrawn")),
                    ranges(m.get("affectedRanges")));
        }
        /** Invalid or oversized stored ranges are dropped: the planner then reports missing range data. */
        private static List<AffectedRange> ranges(Object value) {
            List<AffectedRange> out = new ArrayList<>();
            try {
                List<Object> raw = Json.arrayOrEmpty(value);
                if (raw.size() > 64) return List.of();
                for (Object x : raw) {
                    Map<String,Object> r = Json.object(x);
                    out.add(new AffectedRange(Json.string(r.get("introduced")), Json.string(r.get("fixed")),
                            Json.string(r.get("lastAffected"))));
                }
            } catch (RuntimeException ex) {
                return List.of();
            }
            return List.copyOf(out);
        }
        private static String blankAsUnknown(String value) { return value.isBlank() ? "UNKNOWN" : value; }
        private static List<String> strings(Object value) {
            List<String> out = new ArrayList<>();
            for (Object x : Json.arrayOrEmpty(value)) out.add(Json.string(x));
            return List.copyOf(out);
        }
    }

    /** OSV coverage describes confirmed query responses against SBOM inventory entries.
     * It is NOT a measure of application security or SBOM completeness. */
    public record OsvCoverage(boolean available, int total, int queried) {
        public OsvCoverage {
            if (total < 0 || total > 10_000 || queried < 0 || queried > total)
                throw new IllegalArgumentException("Invalid OSV coverage counts");
            if (!available && (total != 0 || queried != 0))
                throw new IllegalArgumentException("Unavailable OSV coverage cannot carry counts");
        }
        public static OsvCoverage unavailable() { return new OsvCoverage(false, 0, 0); }
        public Map<String,Object> toMap() {
            return Map.of("available", available, "total", total,
                    "queried", queried, "notQueried", total - queried);
        }
        public static OsvCoverage fromMap(Object value) {
            if (!(value instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available")))
                return unavailable(); // Pre-V1.3 scans lack measurements; never invent coverage.
            if (!(raw.get("total") instanceof Number t) || !(raw.get("queried") instanceof Number q))
                return unavailable();
            long total = t.longValue(), queried = q.longValue();
            if (total < 0 || total > 10_000 || queried < 0 || queried > total
                    || t.doubleValue() != total || q.doubleValue() != queried)
                return unavailable();
            return new OsvCoverage(true, (int) total, (int) queried);
        }
    }

    /** Exact per-component lookup gaps. Values come from the supplied SBOM and OSV response state.
     * "Not queried" is not synonymous with "vulnerable". */
    public record OsvGap(int index, String component, String version, String reason) {
        public OsvGap {
            if (index < 0 || index >= 10_000 || component == null || component.length() > 610
                    || version == null || version.length() > 300 || !validReason(reason))
                throw new IllegalArgumentException("Invalid OSV gap");
        }
        private static boolean validReason(String reason) {
            return switch (reason) {
                case "MISSING_COORDINATES", "MISSING_VERSION", "UNSUPPORTED_ECOSYSTEM",
                     "QUERY_LIMIT", "OSV_REQUEST_FAILED", "OSV_INVALID_RESPONSE",
                     "OSV_PAGINATION_LIMIT", "NOT_ATTEMPTED_AFTER_FAILURE", "NOT_REQUESTED" -> true;
                default -> false;
            };
        }
        public String title() {
            return switch (reason) {
                case "MISSING_COORDINATES" -> t("gap.title." + "MISSING_COORDINATES", "Coordonnées Maven incomplètes");
                case "MISSING_VERSION" -> t("gap.title." + "MISSING_VERSION", "Version absente");
                case "UNSUPPORTED_ECOSYSTEM" -> t("gap.title." + "UNSUPPORTED_ECOSYSTEM", "Écosystème non pris en charge par ce contrôle Maven");
                case "QUERY_LIMIT" -> t("gap.title." + "QUERY_LIMIT", "Limite de 1 000 requêtes atteinte");
                case "OSV_REQUEST_FAILED" -> t("gap.title." + "OSV_REQUEST_FAILED", "Requête OSV interrompue");
                case "OSV_INVALID_RESPONSE" -> t("gap.title." + "OSV_INVALID_RESPONSE", "Réponse OSV inexploitable");
                case "OSV_PAGINATION_LIMIT" -> t("gap.title." + "OSV_PAGINATION_LIMIT", "Pagination OSV inachevée");
                case "NOT_ATTEMPTED_AFTER_FAILURE" -> t("gap.title." + "NOT_ATTEMPTED_AFTER_FAILURE", "Non interrogé après une interruption");
                case "NOT_REQUESTED" -> t("gap.title." + "NOT_REQUESTED", "Recherche OSV non activée");
                default -> t("gap.title.OTHER", "Motif non déterminé");
            };
        }
        public String action() {
            return switch (reason) {
                case "MISSING_COORDINATES" -> t("gap.action." + "MISSING_COORDINATES", "Vérifier groupId/artifactId dans le SBOM et sa génération Maven.");
                case "MISSING_VERSION" -> t("gap.action." + "MISSING_VERSION", "Générer un SBOM avec les versions Maven réellement résolues.");
                case "UNSUPPORTED_ECOSYSTEM" -> t("gap.action." + "UNSUPPORTED_ECOSYSTEM", "Utiliser un analyseur compatible avec cet écosystème ; ne pas le déclarer Maven artificiellement.");
                case "QUERY_LIMIT" -> t("gap.action." + "QUERY_LIMIT", "Réaliser des contrôles par périmètre réduit ; vérifier les dépendances restantes.");
                case "OSV_REQUEST_FAILED" -> t("gap.action." + "OSV_REQUEST_FAILED", "Contrôler la connectivité et la disponibilité d’OSV, puis relancer.");
                case "OSV_INVALID_RESPONSE" -> t("gap.action." + "OSV_INVALID_RESPONSE", "Examiner la réponse OSV et réessayer la recherche.");
                case "OSV_PAGINATION_LIMIT" -> t("gap.action." + "OSV_PAGINATION_LIMIT", "Réduire le périmètre ou compléter la recherche manuellement.");
                case "NOT_ATTEMPTED_AFTER_FAILURE" -> t("gap.action." + "NOT_ATTEMPTED_AFTER_FAILURE", "Relancer l’analyse après résolution de l’erreur précédente.");
                case "NOT_REQUESTED" -> t("gap.action." + "NOT_REQUESTED", "Relancer l’analyse en activant la recherche OSV en ligne.");
                default -> t("gap.action.OTHER", "Examiner la dépendance et le périmètre de l’analyse.");
            };
        }
        public Map<String,Object> toMap() {
            return Map.of("index", index, "component", component, "version", version, "reason", reason);
        }
        public static OsvGap fromMap(Map<String,Object> value) {
            Object index = value.get("index");
            if (!(index instanceof Number n) || n.longValue() != n.doubleValue()
                    || n.longValue() < 0 || n.longValue() >= 10_000)
                throw new IllegalArgumentException("Invalid OSV gap index");
            return new OsvGap(n.intValue(), Json.string(value.get("component")),
                    Json.string(value.get("version")), Json.string(value.get("reason")));
        }
    }

    /** Old scans have no query-level evidence. Never recreate unqueried reasons from a status alone. */
    public record OsvDiagnostics(boolean available, List<OsvGap> gaps) {
        public OsvDiagnostics {
            gaps = List.copyOf(gaps);
            if (gaps.size() > 10_000 || (!available && !gaps.isEmpty()))
                throw new IllegalArgumentException("Invalid OSV diagnostics");
        }
        public static OsvDiagnostics unavailable() { return new OsvDiagnostics(false, List.of()); }
        public Map<String,Object> toMap() {
            return Map.of("available", available, "gaps", gaps.stream().map(OsvGap::toMap).toList());
        }
        public static OsvDiagnostics fromMap(Object value) {
            if (!(value instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available")))
                return unavailable();
            if (!(raw.get("gaps") instanceof List<?> entries) || entries.size() > 10_000)
                return unavailable();
            try {
                var gaps = new ArrayList<OsvGap>();
                var indices = new java.util.HashSet<Integer>();
                for (Object entry : entries) {
                    var gap = OsvGap.fromMap(Json.object(entry));
                    if (!indices.add(gap.index())) return unavailable();
                    gaps.add(gap);
                }
                return new OsvDiagnostics(true, List.copyOf(gaps));
            } catch (RuntimeException ex) {
                return unavailable(); // A malformed optional extension must not hide a historical scan.
            }
        }
    }

    /** Snapshot of KEV matches at scan time: listing != exploitation on this application. */
    public record KevEvidence(boolean available, String fetchedAt, String catalogDate,
                              Map<String,String> matchedCves) {
        public KevEvidence {
            matchedCves = Map.copyOf(matchedCves);
            if (!available && (!fetchedAt.isBlank() || !catalogDate.isBlank() || !matchedCves.isEmpty()))
                throw new IllegalArgumentException("Unverified KEV must not carry matches");
            if (matchedCves.size() > 5_000) throw new IllegalArgumentException("Too many KEV matches");
        }
        public static KevEvidence unavailable() { return new KevEvidence(false, "", "", Map.of()); }
        public Map<String,Object> toMap() {
            return Map.of("available", available, "fetchedAt", fetchedAt,
                    "catalogDate", catalogDate, "matchedCves", matchedCves);
        }
        public static KevEvidence fromMap(Object input) {
            if (!(input instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available")))
                return unavailable(); // Old scans did not check KEV.
            try {
                String fetchedAt = Json.string(raw.get("fetchedAt"));
                String catalogDate = Json.string(raw.get("catalogDate"));
                java.time.Instant.parse(fetchedAt);
                java.time.Instant.parse(catalogDate);
                Map<String,String> matches = new LinkedHashMap<>();
                Map<String,Object> stored = Json.object(raw.get("matchedCves"));
                if (stored.size() > 5_000) return unavailable();
                for (var entry : stored.entrySet()) {
                    if (!entry.getKey().matches("CVE-[0-9]{4}-[0-9]{4,19}")
                            || !(entry.getValue() instanceof String value))
                        return unavailable();
                    java.time.LocalDate.parse(value);
                    matches.put(entry.getKey(), value);
                }
                return new KevEvidence(true, fetchedAt, catalogDate, matches);
            } catch (RuntimeException ex) {
                return unavailable(); // Invalid optional evidence never hides a historical report.
            }
        }
    }

    /** FIRST EPSS estimate for one CVE: probability of exploitation activity in the next 30 days. */
    public record EpssScore(double epss, double percentile) {
        public EpssScore {
            if (!(epss >= 0 && epss <= 1) || !(percentile >= 0 && percentile <= 1))
                throw new IllegalArgumentException("EPSS values must be within [0, 1]");
        }
    }

    /** Snapshot of FIRST EPSS scores at scan time. Unavailable means "not evaluated", never "low risk".
     * A CVE absent from {@code scores} has no published EPSS score in this snapshot. */
    public record EpssEvidence(boolean available, String fetchedAt, String scoreDate,
                               Map<String,EpssScore> scores) {
        public EpssEvidence {
            scores = Map.copyOf(scores);
            if (!available && (!fetchedAt.isBlank() || !scoreDate.isBlank() || !scores.isEmpty()))
                throw new IllegalArgumentException("Unverified EPSS must not carry scores");
            if (scores.size() > 5_000) throw new IllegalArgumentException("Too many EPSS scores");
        }
        public static EpssEvidence unavailable() { return new EpssEvidence(false, "", "", Map.of()); }
        public Map<String,Object> toMap() {
            Map<String,Object> stored = new LinkedHashMap<>();
            for (var entry : new java.util.TreeMap<>(scores).entrySet())
                stored.put(entry.getKey(), Map.of("epss", entry.getValue().epss(),
                        "percentile", entry.getValue().percentile()));
            return Map.of("available", available, "fetchedAt", fetchedAt,
                    "scoreDate", scoreDate, "scores", stored);
        }
        public static EpssEvidence fromMap(Object input) {
            if (!(input instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available")))
                return unavailable(); // Scans made before EPSS support were never evaluated.
            try {
                String fetchedAt = Json.string(raw.get("fetchedAt"));
                String scoreDate = Json.string(raw.get("scoreDate"));
                java.time.Instant.parse(fetchedAt);
                java.time.LocalDate.parse(scoreDate);
                Map<String,Object> stored = Json.object(raw.get("scores"));
                if (stored.size() > 5_000) return unavailable();
                Map<String,EpssScore> scores = new LinkedHashMap<>();
                for (var entry : stored.entrySet()) {
                    if (!entry.getKey().matches("CVE-[0-9]{4}-[0-9]{4,19}")) return unavailable();
                    Map<String,Object> value = Json.object(entry.getValue());
                    if (!(value.get("epss") instanceof Number e) || !(value.get("percentile") instanceof Number pct))
                        return unavailable();
                    scores.put(entry.getKey(), new EpssScore(e.doubleValue(), pct.doubleValue()));
                }
                return new EpssEvidence(true, fetchedAt, scoreDate, scores);
            } catch (RuntimeException ex) {
                return unavailable(); // Invalid optional evidence never hides a historical report.
            }
        }
    }

    /** Versions published on Maven Central for vulnerable artifacts, read at scan time.
     * Unavailable (or an artifact absent from the map) means "not checked", never "does not exist". */
    public record ReleaseEvidence(boolean available, String fetchedAt, Map<String,List<String>> versions,
                                  List<String> unreadable) {
        public ReleaseEvidence {
            Map<String,List<String>> copy = new LinkedHashMap<>();
            for (var e : versions.entrySet()) copy.put(e.getKey(), List.copyOf(e.getValue()));
            versions = java.util.Collections.unmodifiableMap(copy);
            unreadable = unreadable == null ? List.of() : List.copyOf(unreadable);
            if (!available && (!fetchedAt.isBlank() || !versions.isEmpty() || !unreadable.isEmpty()))
                throw new IllegalArgumentException("Unverified release data must be empty");
            if (versions.size() > 300 || unreadable.size() > 300) throw new IllegalArgumentException("Too many artifacts");
        }
        public ReleaseEvidence(boolean available, String fetchedAt, Map<String,List<String>> versions) {
            this(available, fetchedAt, versions, List.of());
        }
        public static ReleaseEvidence unavailable() { return new ReleaseEvidence(false, "", Map.of()); }
        /** True when every requested artifact was read (or is known to be absent from Maven Central). */
        public boolean complete() { return available && unreadable.isEmpty(); }
        public Map<String,Object> toMap() {
            return Map.of("available", available, "fetchedAt", fetchedAt, "versions", versions, "unreadable", unreadable);
        }
        public static ReleaseEvidence fromMap(Object input) {
            if (!(input instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available")))
                return unavailable();
            try {
                String fetchedAt = Json.string(raw.get("fetchedAt"));
                java.time.Instant.parse(fetchedAt);
                Map<String,Object> stored = Json.object(raw.get("versions"));
                if (stored.size() > 300) return unavailable();
                Map<String,List<String>> versions = new LinkedHashMap<>();
                for (var e : stored.entrySet()) {
                    if (!Coordinates.valid(e.getKey())) return unavailable();
                    List<String> list = new ArrayList<>();
                    for (Object v : Json.array(e.getValue())) {
                        String value = Json.string(v);
                        if (value.isBlank() || value.length() > 100) return unavailable();
                        list.add(value);
                    }
                    if (list.size() > 5_000) return unavailable();
                    versions.put(e.getKey(), list);
                }
                List<String> unreadable = new ArrayList<>();
                for (Object v : Json.arrayOrEmpty(raw.get("unreadable"))) {
                    String value = Json.string(v);
                    if (!Coordinates.valid(value)) return unavailable();
                    unreadable.add(value);
                }
                return new ReleaseEvidence(true, fetchedAt, versions, unreadable);
            } catch (RuntimeException ex) {
                return unavailable();
            }
        }
    }

    /** Versions managed by candidate Spring Boot releases for the scan's vulnerable artifacts. */
    public record BootOption(String version, Map<String,String> managed, Map<String,String> properties) {
        public BootOption {
            managed = Map.copyOf(managed);
            properties = properties == null ? Map.of() : Map.copyOf(properties);
            if (version == null || !version.matches("[A-Za-z0-9_.\\-]{1,60}")) throw new IllegalArgumentException("Boot version");
        }
        /** Without property names (scans made before copy-ready overrides). */
        public BootOption(String version, Map<String,String> managed) { this(version, managed, Map.of()); }
    }

    /** Spring Boot BOM data read at scan time. Unavailable means "not evaluated". */
    public record BootEvidence(boolean available, String fetchedAt, String currentVersion, List<BootOption> options,
                               Map<String,List<String>> importedBomReleases) {
        public BootEvidence {
            options = List.copyOf(options);
            Map<String,List<String>> releases = new LinkedHashMap<>();
            if (importedBomReleases != null) importedBomReleases.forEach((k, v) -> releases.put(k, List.copyOf(v)));
            importedBomReleases = java.util.Collections.unmodifiableMap(releases);
            if (!available && (!fetchedAt.isBlank() || !currentVersion.isBlank() || !options.isEmpty()))
                throw new IllegalArgumentException("Unverified Boot data must be empty");
            if (options.size() > 30) throw new IllegalArgumentException("Too many Boot options");
        }
        /** Without imported-BOM release lists (scans made before copy-ready overrides). */
        public BootEvidence(boolean available, String fetchedAt, String currentVersion, List<BootOption> options) {
            this(available, fetchedAt, currentVersion, options, Map.of());
        }
        public static BootEvidence unavailable() { return new BootEvidence(false, "", "", List.of()); }
        public Map<String,Object> toMap() {
            List<Map<String,Object>> list = new ArrayList<>();
            for (BootOption o : options) list.add(Map.of("version", o.version(), "managed", new java.util.TreeMap<>(o.managed()),
                    "properties", new java.util.TreeMap<>(o.properties())));
            return Map.of("available", available, "fetchedAt", fetchedAt, "currentVersion", currentVersion, "options", list,
                    "importedBomReleases", new java.util.TreeMap<>(importedBomReleases));
        }
        public static BootEvidence fromMap(Object input) {
            if (!(input instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available"))) return unavailable();
            try {
                String fetchedAt = Json.string(raw.get("fetchedAt"));
                java.time.Instant.parse(fetchedAt);
                List<BootOption> options = new ArrayList<>();
                for (Object o : Json.array(raw.get("options"))) {
                    Map<String,Object> item = Json.object(o);
                    Map<String,String> managed = new LinkedHashMap<>();
                    for (var e : Json.object(item.get("managed")).entrySet()) {
                        String version = Json.string(e.getValue());
                        if (!Coordinates.valid(e.getKey()) || !version.matches("[A-Za-z0-9_.\\-]{1,100}"))
                            return unavailable();
                        managed.put(e.getKey(), version);
                    }
                    Map<String,String> properties = new LinkedHashMap<>();
                    for (var e : Json.objectOrEmpty(item.get("properties")).entrySet()) {
                        String property = Json.string(e.getValue());
                        if (!Coordinates.valid(e.getKey()) || !property.matches("[A-Za-z0-9_.\\-]{1,100}"))
                            return unavailable();
                        properties.put(e.getKey(), property);
                    }
                    options.add(new BootOption(Json.string(item.get("version")), managed, properties));
                }
                Map<String,List<String>> releases = new LinkedHashMap<>();
                for (var e : Json.objectOrEmpty(raw.get("importedBomReleases")).entrySet()) {
                    if (!e.getKey().matches("[A-Za-z0-9_.\\-]{1,100}")) return unavailable();
                    List<String> list = new ArrayList<>();
                    for (Object v : Json.array(e.getValue())) {
                        String value = Json.string(v);
                        if (!value.matches("[A-Za-z0-9_.\\-]{1,100}") || list.size() >= 5_000) return unavailable();
                        list.add(value);
                    }
                    releases.put(e.getKey(), list);
                }
                return new BootEvidence(true, fetchedAt, Json.string(raw.get("currentVersion")), options, releases);
            } catch (RuntimeException ex) {
                return unavailable();
            }
        }
    }

    /**
     * OSV advisories found on proposed target versions (coordinate@version probes), read at scan time so that
     * a target is never recommended while it has its own known advisories. Each advisory's ranges always cover
     * the probed version (a point range is added when OSV details were missing or inconsistent).
     */
    /**
     * A dependency that a proposed version brings into the project and that the SBOM does not contain yet
     * (read from the published POM of {@code via}, an artifact@version moved by a copy-ready block or a Spring Boot line),
     * with the advisories OSV knows for it.
     */
    public record Incoming(String coordinate, String version, String via, List<String> advisoryIds) {
        public Incoming {
            advisoryIds = List.copyOf(advisoryIds);
            if (!Coordinates.valid(coordinate) || !version.matches("[A-Za-z0-9_.\\-]{1,100}") || !validProbe(via))
                throw new IllegalArgumentException("Invalid incoming dependency");
            if (advisoryIds.size() > 500) throw new IllegalArgumentException("Too many advisories");
            for (String id : advisoryIds) if (!id.matches("[A-Za-z0-9._:\\-]{1,100}")) throw new IllegalArgumentException("Invalid advisory id");
        }
        public Map<String,Object> toMap() {
            return Map.of("coordinate", coordinate, "version", version, "via", via, "advisoryIds", advisoryIds);
        }
        static boolean validProbe(String value) {
            int at = value == null ? -1 : value.lastIndexOf('@');
            return at > 0 && Coordinates.valid(value.substring(0, at)) && value.substring(at + 1).matches("[A-Za-z0-9_.\\-]{1,100}");
        }
    }

    /**
     * OSV advisories found on proposed target versions (coordinate@version probes), read at scan time so that
     * a target is never recommended while it has its own known advisories. Each advisory's ranges always cover
     * the probed version (a point range is added when OSV details were missing or inconsistent).
     * {@code incoming}: dependencies the proposed versions bring in; {@code incomingComplete} is false when some
     * POM could not be read or a version could not be resolved, so the list may miss some of them.
     */
    public record TargetEvidence(boolean available, String fetchedAt, List<String> probed, List<Vulnerability> advisories,
                                 List<Incoming> incoming, Map<String, Map<String,String>> shifted,
                                 boolean incomingChecked, boolean incomingComplete) {
        public TargetEvidence {
            probed = List.copyOf(probed);
            advisories = List.copyOf(advisories);
            incoming = incoming == null ? List.of() : List.copyOf(incoming);
            Map<String, Map<String,String>> copy = new LinkedHashMap<>();
            if (shifted != null)
                for (var e : shifted.entrySet()) {
                    if (!e.getKey().equals("compatible") && !e.getKey().equals("extended")) throw new IllegalArgumentException("Unknown mode");
                    for (var v : e.getValue().entrySet())
                        if (!Incoming.validProbe(v.getKey() + "@" + v.getValue())) throw new IllegalArgumentException("Invalid shifted version");
                    copy.put(e.getKey(), java.util.Collections.unmodifiableMap(new LinkedHashMap<>(e.getValue())));
                }
            shifted = java.util.Collections.unmodifiableMap(copy);
            if (!available && (!fetchedAt.isBlank() || !probed.isEmpty() || !advisories.isEmpty() || !incoming.isEmpty()))
                throw new IllegalArgumentException("Unverified target data must be empty");
            if (probed.size() > 2_000 || advisories.size() > 5_000 || incoming.size() > 500) throw new IllegalArgumentException("Too many target probes");
        }
        public TargetEvidence(boolean available, String fetchedAt, List<String> probed, List<Vulnerability> advisories) {
            this(available, fetchedAt, probed, advisories, List.of(), Map.of(), false, false);
        }
        /** Versions SBOM artifacts take as a side effect of a mode (Spring Boot properties, a moved artifact's POM). */
        public Map<String,String> shiftedIn(String mode) { return shifted.getOrDefault(mode, Map.of()); }
        public static TargetEvidence unavailable() { return new TargetEvidence(false, "", List.of(), List.of()); }
        public boolean probed(String coordinate, String version) { return probed.contains(coordinate + "@" + version); }
        public TargetEvidence withIncoming(List<Incoming> found, Map<String, Map<String,String>> shiftedByMode,
                                           List<String> moreProbed, List<Vulnerability> moreAdvisories, boolean complete) {
            List<String> allProbed = new ArrayList<>(probed);
            for (String p : moreProbed) if (!allProbed.contains(p)) allProbed.add(p);
            List<Vulnerability> allAdvisories = new ArrayList<>(advisories);
            allAdvisories.addAll(moreAdvisories);
            return new TargetEvidence(available, fetchedAt, allProbed, allAdvisories, found, shiftedByMode, true, complete);
        }
        public Map<String,Object> toMap() {
            Map<String,Object> out = new LinkedHashMap<>();
            out.put("available", available); out.put("fetchedAt", fetchedAt); out.put("probed", probed);
            out.put("advisories", advisories.stream().map(Vulnerability::toMap).toList());
            out.put("incoming", incoming.stream().map(Incoming::toMap).toList());
            out.put("shifted", shifted);
            out.put("incomingChecked", incomingChecked);
            out.put("incomingComplete", incomingComplete);
            return out;
        }
        public static TargetEvidence fromMap(Object input) {
            if (!(input instanceof Map<?,?> raw) || !Boolean.TRUE.equals(raw.get("available"))) return unavailable();
            try {
                String fetchedAt = Json.string(raw.get("fetchedAt"));
                java.time.Instant.parse(fetchedAt);
                List<String> probed = new ArrayList<>();
                for (Object p : Json.array(raw.get("probed"))) {
                    String value = Json.string(p);
                    if (!Incoming.validProbe(value)) return unavailable();
                    probed.add(value);
                }
                List<Vulnerability> advisories = new ArrayList<>();
                for (Object a : Json.array(raw.get("advisories"))) advisories.add(Vulnerability.fromMap(Json.object(a)));
                List<Incoming> incoming = new ArrayList<>();
                for (Object raw2 : Json.arrayOrEmpty(raw.get("incoming"))) {
                    var m = Json.object(raw2);
                    List<String> ids = new ArrayList<>();
                    for (Object id : Json.arrayOrEmpty(m.get("advisoryIds"))) ids.add(Json.string(id));
                    incoming.add(new Incoming(Json.string(m.get("coordinate")), Json.string(m.get("version")), Json.string(m.get("via")), ids));
                }
                Map<String, Map<String,String>> shifted = new LinkedHashMap<>();
                for (var e : Json.objectOrEmpty(raw.get("shifted")).entrySet()) {
                    Map<String,String> versions = new LinkedHashMap<>();
                    for (var v : Json.object(e.getValue()).entrySet()) versions.put(v.getKey(), Json.string(v.getValue()));
                    shifted.put(e.getKey(), versions);
                }
                return new TargetEvidence(true, fetchedAt, probed, advisories, incoming, shifted,
                        Boolean.TRUE.equals(raw.get("incomingChecked")), Boolean.TRUE.equals(raw.get("incomingComplete")));
            } catch (RuntimeException ex) {
                return unavailable();
            }
        }
    }

    public record Scan(String id, String project, String createdAt, String status, Integer riskScore,
                       String springBootVersion, String javaVersion,
                       List<Component> components, List<Vulnerability> vulnerabilities,
                       List<String> recommendations, List<String> warnings,
                       DependencyGraph.Data graph, OsvCoverage osvCoverage, OsvDiagnostics osvDiagnostics,
                       KevEvidence kevEvidence, EpssEvidence epssEvidence, ReleaseEvidence releaseEvidence,
                       BootEvidence bootEvidence, TargetEvidence targetEvidence) {
        public Scan {
            graph = graph == null ? DependencyGraph.Data.empty() : graph;
            osvCoverage = osvCoverage == null ? OsvCoverage.unavailable() : osvCoverage;
            osvDiagnostics = osvDiagnostics == null ? OsvDiagnostics.unavailable() : osvDiagnostics;
            kevEvidence = kevEvidence == null ? KevEvidence.unavailable() : kevEvidence;
            epssEvidence = epssEvidence == null ? EpssEvidence.unavailable() : epssEvidence;
            releaseEvidence = releaseEvidence == null ? ReleaseEvidence.unavailable() : releaseEvidence;
            bootEvidence = bootEvidence == null ? BootEvidence.unavailable() : bootEvidence;
            targetEvidence = targetEvidence == null ? TargetEvidence.unavailable() : targetEvidence;
        }
        /** Keeps the Boot-aware constructor signature for callers that do not probe target versions. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings,
                    DependencyGraph.Data graph, OsvCoverage osvCoverage, OsvDiagnostics osvDiagnostics,
                    KevEvidence kevEvidence, EpssEvidence epssEvidence, ReleaseEvidence releaseEvidence,
                    BootEvidence bootEvidence) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, osvCoverage,
                    osvDiagnostics, kevEvidence, epssEvidence, releaseEvidence, bootEvidence, TargetEvidence.unavailable());
        }
        public Scan withTargetEvidence(TargetEvidence evidence) {
            return new Scan(id, project, createdAt, status, riskScore, springBootVersion, javaVersion, components,
                    vulnerabilities, recommendations, warnings, graph, osvCoverage, osvDiagnostics, kevEvidence,
                    epssEvidence, releaseEvidence, bootEvidence, evidence);
        }
        /** Keeps the release-aware constructor signature for callers that do not read Spring Boot BOMs. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings,
                    DependencyGraph.Data graph, OsvCoverage osvCoverage, OsvDiagnostics osvDiagnostics,
                    KevEvidence kevEvidence, EpssEvidence epssEvidence, ReleaseEvidence releaseEvidence) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, osvCoverage,
                    osvDiagnostics, kevEvidence, epssEvidence, releaseEvidence, BootEvidence.unavailable(), TargetEvidence.unavailable());
        }
        /** Keeps the EPSS-aware constructor signature for callers that do not read Maven Central. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings,
                    DependencyGraph.Data graph, OsvCoverage osvCoverage, OsvDiagnostics osvDiagnostics,
                    KevEvidence kevEvidence, EpssEvidence epssEvidence) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, osvCoverage,
                    osvDiagnostics, kevEvidence, epssEvidence, ReleaseEvidence.unavailable(), BootEvidence.unavailable());
        }
        /** Keeps the KEV-aware constructor signature for callers that do not evaluate EPSS. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings,
                    DependencyGraph.Data graph, OsvCoverage osvCoverage, OsvDiagnostics osvDiagnostics,
                    KevEvidence kevEvidence) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, osvCoverage,
                    osvDiagnostics, kevEvidence, EpssEvidence.unavailable());
        }
        /** Keeps the existing constructor signature for OSV-aware callers and historical tests. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings,
                    DependencyGraph.Data graph, OsvCoverage osvCoverage, OsvDiagnostics osvDiagnostics) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, osvCoverage,
                    osvDiagnostics, KevEvidence.unavailable());
        }
        /** Retains the V1.3 constructor signature. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings,
                    DependencyGraph.Data graph, OsvCoverage osvCoverage) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, osvCoverage,
                    OsvDiagnostics.unavailable());
        }
        /** Retains source compatibility for existing graph-aware test and scan factories. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings, DependencyGraph.Data graph) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, graph, OsvCoverage.unavailable());
        }
        /** Retains source compatibility for existing tests and legacy scan factories. */
        public Scan(String id, String project, String createdAt, String status, Integer riskScore,
                    String springBootVersion, String javaVersion,
                    List<Component> components, List<Vulnerability> vulnerabilities,
                    List<String> recommendations, List<String> warnings) {
            this(id, project, createdAt, status, riskScore, springBootVersion, javaVersion,
                    components, vulnerabilities, recommendations, warnings, DependencyGraph.Data.empty());
        }
        public Map<String,Object> toMap(boolean includeComponents) {
            Map<String,Object> data = new LinkedHashMap<>();
            data.put("id", id); data.put("project", project); data.put("createdAt", createdAt);
            data.put("status", status); data.put("riskScore", riskScore);
            data.put("springBootVersion", springBootVersion); data.put("javaVersion", javaVersion);
            data.put("componentCount", components.size()); data.put("vulnerabilityCount", vulnerabilities.size());
            data.put("vulnerabilities", vulnerabilities.stream().map(Vulnerability::toMap).toList());
            data.put("recommendations", recommendations); data.put("warnings", warnings);
            data.put("osvCoverage", osvCoverage.toMap());
            data.put("kevEvidence", kevEvidence.toMap());
            data.put("epssEvidence", epssEvidence.toMap());
            data.put("releaseEvidence", releaseEvidence.toMap());
            data.put("bootEvidence", bootEvidence.toMap());
            data.put("targetEvidence", targetEvidence.toMap());
            if (includeComponents) {
                data.put("migrationPlan", MigrationPlanner.forScan(this));
                data.put("remediationPlan", RemediationPlanner.forScan(this));
                data.put("components", components.stream().map(Component::toMap).toList());
                data.put("dependencyGraph", graph.toMap());
                data.put("dependencyAnalysis", DependencyGraph.forScan(this));
                data.put("osvDiagnostics", osvDiagnostics.toMap());
            }
            return data;
        }
        public static Scan fromMap(Map<String,Object> data) {
            var cs = new ArrayList<Component>();
            for (var x : Json.arrayOrEmpty(data.get("components"))) cs.add(Component.fromMap(Json.object(x)));
            var vs = new ArrayList<Vulnerability>();
            for (var x : Json.arrayOrEmpty(data.get("vulnerabilities"))) vs.add(Vulnerability.fromMap(Json.object(x)));
            var recs = new ArrayList<String>();
            for (var x : Json.arrayOrEmpty(data.get("recommendations"))) recs.add(Json.string(x));
            var warns = new ArrayList<String>();
            for (var x : Json.arrayOrEmpty(data.get("warnings"))) warns.add(Json.string(x));
            Object score = data.get("riskScore");
            var coverage = OsvCoverage.fromMap(data.get("osvCoverage"));
            var diagnostics = OsvDiagnostics.fromMap(data.get("osvDiagnostics"));
            if (diagnostics.available() && (!coverage.available()
                    || diagnostics.gaps().size() != coverage.total() - coverage.queried()
                    || diagnostics.gaps().stream().anyMatch(g -> g.index() >= coverage.total()))) {
                diagnostics = OsvDiagnostics.unavailable(); // Fail closed on inconsistent optional evidence.
            }
            return new Scan(Json.string(data.get("id")), Json.string(data.get("project")),
                    Json.string(data.get("createdAt")), Json.string(data.get("status")),
                    score instanceof Number n ? n.intValue() : null,
                    Json.string(data.get("springBootVersion")), Json.string(data.get("javaVersion")),
                    List.copyOf(cs), List.copyOf(vs), List.copyOf(recs), List.copyOf(warns),
                    DependencyGraph.Data.fromMap(data.get("dependencyGraph")),
                    coverage, diagnostics, KevEvidence.fromMap(data.get("kevEvidence")),
                    EpssEvidence.fromMap(data.get("epssEvidence")),
                    ReleaseEvidence.fromMap(data.get("releaseEvidence")),
                    BootEvidence.fromMap(data.get("bootEvidence")),
                    TargetEvidence.fromMap(data.get("targetEvidence")));
        }
    }
}