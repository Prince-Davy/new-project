package com.legacyguard;

import com.legacyguard.ScanModel.AffectedRange;
import com.legacyguard.ScanModel.Component;
import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.TargetEvidence;
import com.legacyguard.ScanModel.Vulnerability;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Queries OSV for every version LegacyGuard proposes (remediation targets, family targets, stay-on-major
 * options, copy-ready blocks, versions brought by the recommended Spring Boot lines), then recomputes.
 * A target that has its own known advisories is therefore never shown as clear. Up to three rounds,
 * because a new target can appear once the previous one is ruled out. Only coordinates and versions are sent.
 */
public final class TargetVerifier {
    static final int MAX_ROUNDS = 3;
    static final int MAX_PROBES = 800;

    private TargetVerifier() {}

    private static void add(Set<String> out, String coordinate, String version, Set<String> installed) {
        if (coordinate.isBlank() || version.isBlank() || !MavenCentralClient.valid(coordinate)) return;
        if (!version.matches("[A-Za-z0-9_.\\-]{1,100}") || installed.contains(coordinate + "@" + version)) return;
        out.add(coordinate + "@" + version);
    }

    /** Every coordinate@version the current results recommend, excluding installed versions. */
    @SuppressWarnings("unchecked")
    static Set<String> probes(Scan scan) {
        Set<String> installed = new HashSet<>();
        for (Component c : scan.components()) installed.add(c.group() + ":" + c.name() + "@" + c.version());
        Set<String> out = new LinkedHashSet<>();
        var plan = RemediationPlanner.forScan(scan);
        for (var p : (List<Map<String,Object>>) plan.get("plans")) {
            String component = Json.string(p.get("component"));
            add(out, component, Json.string(p.get("minimumCommonCandidate")), installed);
            add(out, component, Json.string(Json.objectOrEmpty(p.get("family")).get("familyTarget")), installed);
            add(out, component, Json.string(Json.objectOrEmpty(p.get("bestOnCurrentMajor")).get("version")), installed);
        }
        var overrides = Json.objectOrEmpty(plan.get("overrides"));
        for (String mode : List.of("compatible", "extended"))
            for (Object raw : Json.arrayOrEmpty(Json.objectOrEmpty(overrides.get(mode)).get("entries"))) {
                var e = Json.objectOrEmpty(raw);
                add(out, Json.string(e.get("coordinate")), Json.string(e.get("to")), installed);
            }
        var boot = Json.objectOrEmpty(plan.get("springBoot"));
        if (Boolean.TRUE.equals(boot.get("available"))) {
            Set<String> lines = new LinkedHashSet<>();
            for (String key : List.of("bestSameMajor", "fullFixOnBomManaged", "fewestOnBomManaged")) lines.add(Json.string(boot.get(key)));
            // Every SBOM artifact a recommended Boot line would move, vulnerable today or not.
            Map<String,String> installedVersion = new LinkedHashMap<>();
            for (Component c : scan.components()) installedVersion.putIfAbsent(c.group() + ":" + c.name(), c.version());
            for (var option : scan.bootEvidence().options())
                if (lines.contains(option.version()))
                    option.managed().forEach((coordinate, version) -> {
                        String now = installedVersion.get(coordinate);
                        if (now != null && MavenVersion.compare(version, now) > 0) add(out, coordinate, version, installed);
                    });
        }
        return out;
    }

    /** Adds a point range so that the advisory always covers the probed version, whatever OSV details said. */
    private static Vulnerability atVersion(Vulnerability source, String component, String version, Vulnerability bare) {
        Vulnerability base = source == null ? bare : source;
        List<AffectedRange> ranges = new ArrayList<>(base.affectedRanges());
        if (ranges.stream().noneMatch(r -> r.contains(version))) ranges.add(new AffectedRange(version, "", version));
        return new Vulnerability(base.id(), component, version, base.sourceUrl(), base.summary(), base.aliases(), base.severity(),
                base.severitySource(), base.cvssVector(), base.fixedVersions(), base.published(), base.enriched(), base.withdrawn(), ranges);
    }

    public static Scan verify(Scan base, OsvClient osv) {
        if (!"CHECKED".equals(base.status()) && !"PARTIAL".equals(base.status())) return base;
        if (base.vulnerabilities().isEmpty()) return base;
        Map<String, Vulnerability> details = new LinkedHashMap<>();   // component + id -> advisory with ranges
        for (Vulnerability v : base.vulnerabilities()) details.put(v.component() + "\u0000" + v.id(), v);
        Set<String> probed = new LinkedHashSet<>();
        Map<String, Vulnerability> found = new LinkedHashMap<>();
        Scan current = base;
        for (int round = 0; round < MAX_ROUNDS; round++) {
            List<String> wanted = probes(current).stream().filter(p -> !probed.contains(p))
                    .limit(Math.max(0, MAX_PROBES - probed.size())).toList();
            if (wanted.isEmpty()) break;
            List<Component> components = new ArrayList<>();
            for (String probe : wanted) {
                int at = probe.lastIndexOf('@'), colon = probe.indexOf(':');
                String group = probe.substring(0, colon), name = probe.substring(colon + 1, at), version = probe.substring(at + 1);
                components.add(new Component(name, group, version, "pkg:maven/" + group + "/" + name + "@" + version, "library"));
            }
            OsvClient.Result result = osv.checkIds(components);
            Set<Integer> gaps = new HashSet<>();
            for (var gap : result.gaps()) gaps.add(gap.index());
            List<Vulnerability> unknown = new ArrayList<>();
            for (Vulnerability v : result.vulnerabilities())
                if (!details.containsKey(v.component() + "\u0000" + v.id())) unknown.add(v);
            for (Vulnerability v : osv.enrich(unknown)) details.putIfAbsent(v.component() + "\u0000" + v.id(), v);
            for (Vulnerability v : result.vulnerabilities())
                found.put(v.component() + "@" + v.version() + "\u0000" + v.id(),
                        atVersion(details.get(v.component() + "\u0000" + v.id()), v.component(), v.version(), v));
            for (int i = 0; i < wanted.size(); i++) if (!gaps.contains(i)) probed.add(wanted.get(i));
            if (probed.isEmpty()) return base; // OSV unreachable: targets stay "not checked on OSV"
            current = base.withTargetEvidence(new TargetEvidence(true, Instant.now().toString(),
                    List.copyOf(probed), List.copyOf(found.values())));
        }
        return current;
    }
}
