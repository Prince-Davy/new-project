package com.legacyguard;

import static com.legacyguard.ReportText.t;

import com.legacyguard.ScanModel.Scan;
import com.legacyguard.ScanModel.Vulnerability;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Conservative, deterministic remediation worksheet built from a saved scan.
 * OSV 'fixed' events are reference points, NOT a proof that any one candidate
 * resolves all current vulnerabilities or is compatible with the application.
 */
public final class RemediationPlanner {
    private RemediationPlanner() {}
    private static final Pattern NUMERIC = Pattern.compile("[0-9]{1,6}(\\.[0-9]{1,6}){1,4}");
    private static final int MAX_CANDIDATES = 15;

    /** Worksheet plus copy-ready overrides. */
    public static Map<String,Object> forScan(Scan scan) {
        Map<String,Object> response = new LinkedHashMap<>(baseForScan(scan));
        response.put("overrides", OverrideSnippets.forScan(scan));
        return response;
    }

    /** Worksheet without the copy-ready overrides (which are themselves derived from it). */
    static Map<String,Object> baseForScan(Scan scan) {
        List<Map<String,Object>> plans = new ArrayList<>();
        Map<String,List<Vulnerability>> groups = new LinkedHashMap<>();
        if (!"NOT_CHECKED".equals(scan.status())) {
            for (Vulnerability v : scan.vulnerabilities()) {
                // Group by exact installed version: a single name can occur in multiple versions.
                groups.computeIfAbsent(v.component() + "\u0000" + v.version(), key -> new ArrayList<>()).add(v);
            }
        }
        Map<String,Object> graph = DependencyGraph.forScan(scan);
        Map<Map<String,Object>,List<Vulnerability>> activeByPlan = new java.util.IdentityHashMap<>();
        Map<Map<String,Object>,List<String>> releasedByPlan = new java.util.IdentityHashMap<>();
        for (List<Vulnerability> vulns : groups.values()) {
            List<String> released = scan.releaseEvidence().versions().get(vulns.get(0).component());
            Map<String,Object> p = plan(vulns, released, scan);
            p.put("dependencyImpact", DependencyGraph.impactFromAnalysis(graph,
                    Json.string(p.get("component")), Json.string(p.get("currentVersion"))));
            plans.add(p);
            activeByPlan.put(p, known(scan, vulns.get(0).component(), vulns.stream().filter(v -> !v.withdrawn()).toList()));
            releasedByPlan.put(p, released);
        }
        alignFamilies(scan, plans, activeByPlan, releasedByPlan);
        plans.sort(Comparator.comparingInt((Map<String,Object> p) -> priorityRank((String)p.get("priority")))
                .thenComparing(p -> (String)p.get("component")));
        long withCandidates = plans.stream().filter(p -> !((List<?>)p.get("candidates")).isEmpty()).count();
        long missing = plans.stream().filter(p -> !"COMPLETE_METADATA".equals(p.get("evidenceStatus"))).count();
        Map<String,Object> summary = new LinkedHashMap<>();
        summary.put("affectedDependencies", plans.size());
        summary.put("dependenciesWithCandidateHints", withCandidates);
        summary.put("dependenciesWithMissingEvidence", missing);
        summary.put("validatedRemediations", 0); // Never claimed without an independent rescan + tests.
        Map<String,Object> response = new LinkedHashMap<>();
        response.put("scanId", scan.id());
        response.put("project", scan.project());
        response.put("status", scan.status());
        response.put("method", "OSV_FIXED_EVENTS_UNVERIFIED");
        response.put("summary", summary);
        response.put("plans", plans);
        response.put("springBoot", SpringBootPlan.forScan(scan));
        response.put("notice", "Versions candidates issues des evenements fixed OSV. Aucun correctif n'est valide, "
                + "aucune compatibilite n'est garantie, aucune modification du code n'est effectuee. "
                + "Verifier le graphe Maven, les avis concernant la version cible, compiler et tester, puis rescanner.");
        return response;
    }

    private static Map<String,Object> plan(List<Vulnerability> vulns, List<String> released, Scan scan) {
        Vulnerability first = vulns.get(0);
        int highest = vulns.stream().filter(v -> !v.withdrawn())
                .mapToInt(v -> priorityRank(v.triage())).min().orElse(4);
        String priority = switch (highest) {case 0 -> "P0"; case 1 -> "P1"; case 2 -> "P2";
            case 3 -> "P3"; default -> "REVIEW";};
        int insufficient = 0;
        Map<String,Set<String>> candidateEvidence = new LinkedHashMap<>();
        for (Vulnerability v : vulns) {
            if (v.withdrawn()) continue; // Withdrawn sources require human review, never a fix claim.
            if (!v.enriched() || v.fixedVersions().isEmpty()) insufficient++;
            for (String fixed : v.fixedVersions()) {
                if (!MavenVersion.isUsable(fixed) || MavenVersion.isPreRelease(fixed)) continue;
                if (MavenVersion.compare(fixed, first.version()) <= 0) continue;
                candidateEvidence.computeIfAbsent(fixed, k -> new LinkedHashSet<>()).add(v.id());
            }
        }
        var active = known(scan, first.component(), vulns.stream().filter(v -> !v.withdrawn()).toList());
        Target target = rangeTarget(first.version(), active, released);
        String minimumCommon = target == null ? legacyThreshold(active, candidateEvidence) : target.recommended();
        String status = target != null ? target.status()
                : minimumCommon.isEmpty() ? "INSUFFICIENT_OR_AMBIGUOUS_EVIDENCE" : "FIX_EVENTS_ONLY_NOT_VERIFIED";
        List<Map<String,Object>> candidates = new ArrayList<>();
        List<String> sorted = new ArrayList<>(candidateEvidence.keySet());
        sorted.sort((a,b) -> {
            int compatibility = Integer.compare(changeRank(MavenVersion.changeKind(first.version(), a)),
                    changeRank(MavenVersion.changeKind(first.version(), b)));
            return compatibility != 0 ? compatibility : MavenVersion.compare(b, a); // recent source fix events first
        });
        for (String version : sorted.stream().limit(MAX_CANDIDATES).toList()) {
            Map<String,Object> c = new LinkedHashMap<>();
            c.put("version", version);
            c.put("changeType", MavenVersion.changeKind(first.version(), version));
            c.put("citedByCount", candidateEvidence.get(version).size());
            c.put("citedByAdvisories", List.copyOf(candidateEvidence.get(version)));
            c.put("verification", "NOT_TESTED");
            candidates.add(c);
        }
        Map<String,Object> data = new LinkedHashMap<>();
        data.put("component", first.component());
        data.put("currentVersion", first.version());
        data.put("priority", priority);
        data.put("advisoryCount", vulns.size());
        data.put("advisoryIds", vulns.stream().map(Vulnerability::id).distinct().toList());
        data.put("evidenceStatus", insufficient == 0 ? "COMPLETE_METADATA" : "INCOMPLETE_METADATA");
        data.put("candidateHint", candidates.isEmpty() ? "" : candidates.get(0).get("version"));
        data.put("minimumCommonCandidate", minimumCommon);
        data.put("minimumCommonCandidateStatus", status);
        data.put("recommendedChange", minimumCommon.isEmpty() ? "" : MavenVersion.changeKind(first.version(), minimumCommon));
        data.put("majorUpgradeRequired", !minimumCommon.isEmpty()
                && "MAJOR".equals(MavenVersion.changeKind(first.version(), minimumCommon)));
        Map<String,Object> branches = new LinkedHashMap<>();
        branches.put("currentBranch", MavenVersion.branch(first.version()));
        branches.put("sameBranch", target == null ? "" : target.patch());
        branches.put("sameMajor", target == null ? "" : target.minor());
        branches.put("nextMajor", target == null ? "" : target.major());
        data.put("branchTargets", branches);
        data.put("targetNote", targetNote(first.version(), minimumCommon, status, target));
        data.put("bestOnCurrentMajor", "MAJOR".equals(data.get("recommendedChange")) || "NO_FIX_DOCUMENTED".equals(status)
                ? bestOnCurrentMajor(first.version(), active, released) : Map.of());
        data.put("releaseCheck", released == null ? "NOT_CHECKED" : "MAVEN_CENTRAL");
        data.put("targetCheckedOnOsv", !minimumCommon.isEmpty() && scan.targetEvidence().probed(first.component(), minimumCommon));
        data.put("candidates", List.copyOf(candidates));
        data.put("verification", "NOT_TESTED");
        data.put("checklist", List.of(
                "Qualifier exploitabilite et exposition reelles (configuration, reachability, usages).",
                "Identifier la dependance directe, transitive ou geree par un BOM avec mvn dependency:tree.",
                "Consulter les advisories OSV pour toute version cible et la compatibilite framework/BOM.",
                "Creer un changement sur une branche distincte, sans modifier automatiquement le projet.",
                "Executer build, tests unitaires, integration, securite et verification runtime.",
                "Regenerer un SBOM, rescanner OSV, comparer les resultats et valider manuellement."
        ));
        data.put("warning", "RANGES_CLEAR_FOR_KNOWN_ADVISORIES".equals(status)
                ? t("remediation.warning.clear", "La cible est hors des plages affectées par les avis OSV connus pour la version installée. "
                  + "Elle n'est pas testée : d'autres avis peuvent viser la version cible. Contrôler la cible sur OSV, "
                  + "vérifier le graphe Maven/BOM, compiler, tester et rescanner.")
                : t("remediation.warning.threshold", "La première borne commune calculée depuis les événements fixed OSV n'est PAS une version minimale "
                  + "corrigée prouvée : branches, réintroductions et nouveaux avis restent possibles. Utiliser le contrôle "
                  + "OSV en direct, vérifier le graphe Maven/BOM et les tests."));
        return data;
    }

    private static String groupId(String component) {
        int colon = component.indexOf(':');
        return colon > 0 ? component.substring(0, colon) : "";
    }

    private static String artifactId(String component) {
        int colon = component.indexOf(':');
        return colon > 0 ? component.substring(colon + 1) : component;
    }

    /** "2.12.7" for "2.12.7.1": modules of one family share the first three segments, not always the fourth. */
    private static String line3(String version) {
        return MavenVersion.segment(version, 0) + "." + MavenVersion.segment(version, 1) + "." + MavenVersion.segment(version, 2);
    }

    /**
     * Modules released together (same groupId and same installed version, e.g. Spring Framework 5.3.7)
     * must move together. The family target is the highest per-module target (on three segments);
     * each module then gets the smallest version at or above it that clears its own known advisories.
     */
    private static void alignFamilies(Scan scan, List<Map<String,Object>> plans,
                                      Map<Map<String,Object>,List<Vulnerability>> activeByPlan,
                                      Map<Map<String,Object>,List<String>> releasedByPlan) {
        Map<String,List<Map<String,Object>>> families = new LinkedHashMap<>();
        for (Map<String,Object> p : plans) {
            String group = groupId(Json.string(p.get("component")));
            if (group.isEmpty()) continue;
            families.computeIfAbsent(group + "\u0000" + Json.string(p.get("currentVersion")), k -> new ArrayList<>()).add(p);
        }
        for (var family : families.values()) {
            if (family.size() < 2) continue;
            String current = Json.string(family.get(0).get("currentVersion"));
            String group = groupId(Json.string(family.get(0).get("component")));
            List<String> modules = family.stream().map(p -> artifactId(Json.string(p.get("component")))).sorted().toList();
            List<String> unaffected = scan.components().stream()
                    .filter(c -> group.equals(c.group()) && current.equals(c.version()))
                    .map(ScanModel.Component::name)
                    .filter(name -> !modules.contains(name)).distinct().sorted().toList();
            boolean allRanges = family.stream().allMatch(p ->
                    "RANGES_CLEAR_FOR_KNOWN_ADVISORIES".equals(p.get("minimumCommonCandidateStatus")));
            String baseline = "";
            if (allRanges) {
                for (var p : family) {
                    String own = line3(Json.string(p.get("minimumCommonCandidate")));
                    if (baseline.isEmpty() || MavenVersion.compare(own, baseline) > 0) baseline = own;
                }
            }
            // Option for teams that cannot change major yet: highest per-module best-on-major (three segments).
            Map<String,Object> stayOnMajor = Map.of();
            if (allRanges && family.stream().anyMatch(p -> Boolean.TRUE.equals(p.get("majorUpgradeRequired")))) {
                String floor = "";
                for (var p : family) {
                    Map<String,Object> best = Json.objectOrEmpty(p.get("bestOnCurrentMajor"));
                    String own = !best.isEmpty() ? Json.string(best.get("version"))
                            : Boolean.TRUE.equals(p.get("majorUpgradeRequired")) ? "" : Json.string(p.get("minimumCommonCandidate"));
                    if (own.isEmpty()) continue;
                    own = line3(own);
                    if (floor.isEmpty() || MavenVersion.compare(own, floor) > 0) floor = own;
                }
                if (!floor.isEmpty()) {
                    List<String> remaining = new ArrayList<>();
                    for (var p : family) {
                        List<Vulnerability> active = activeByPlan.get(p);
                        String current0 = Json.string(p.get("currentVersion"));
                        final String f0 = floor;
                        String effective = rangeCandidates(current0, active, releasedByPlan.get(p)).stream()
                                .filter(c -> MavenVersion.compare(c, f0) >= 0)
                                .filter(c -> !"MAJOR".equals(MavenVersion.changeKind(current0, c)))
                                .findFirst().orElse(floor);
                        remaining.addAll(stillAffecting(effective, active));
                    }
                    Map<String,Object> option = new LinkedHashMap<>();
                    option.put("version", floor);
                    option.put("remainingAdvisories", remaining.stream().distinct().sorted().toList());
                    stayOnMajor = option;
                }
            }
            // Fixed point: a module may only be clear above the baseline (a newer advisory can affect the
            // baseline itself), so the baseline is raised until every module lands on the same x.y.z line.
            Map<Map<String,Object>,String> alignedByPlan = new java.util.IdentityHashMap<>();
            for (int round = 0; !baseline.isEmpty() && round < 8; round++) {
                String next = baseline;
                alignedByPlan.clear();
                for (var p : family) {
                    List<Vulnerability> active = activeByPlan.get(p);
                    List<String> released = releasedByPlan.get(p);
                    Set<String> options = new LinkedHashSet<>(rangeCandidates(current, active, released));
                    if (released == null) options.add(baseline);
                    final String floor = baseline;
                    String aligned = options.stream().filter(c -> MavenVersion.compare(c, floor) >= 0)
                            .filter(c -> clearOf(c, active)).min(MavenVersion::compare).orElse("");
                    alignedByPlan.put(p, aligned);
                    if (!aligned.isEmpty() && MavenVersion.compare(line3(aligned), next) > 0) next = line3(aligned);
                }
                if (next.equals(baseline)) break;
                baseline = next;
            }
            final String settled = baseline;
            boolean consistent = !settled.isEmpty() && family.stream().allMatch(p ->
                    !Json.string(alignedByPlan.get(p)).isEmpty() && line3(alignedByPlan.get(p)).equals(settled));
            for (var p : family) {
                Map<String,Object> f = new LinkedHashMap<>();
                f.put("groupId", group);
                f.put("installedVersion", current);
                f.put("affectedModules", modules);
                f.put("otherModulesSameVersion", unaffected);
                String aligned = consistent ? alignedByPlan.get(p) : "";
                f.put("familyTarget", aligned);
                f.put("familyStayOnMajor", stayOnMajor);
                f.put("familyChange", aligned.isEmpty() ? "" : MavenVersion.changeKind(current, aligned));
                f.put("note", aligned.isEmpty()
                        ? t("remediation.family.unknown", "Cible commune non déterminable pour la famille {0} {1} : revue manuelle.", group, current)
                        : t("remediation.family.align", "Monter ensemble les modules {0} {1} ({2}{3}) : {4} → {5}. "
                          + "Vérifier l'existence de chaque module dans cette version (Maven Central / BOM).", group, current, String.join(", ", modules),
                          unaffected.isEmpty() ? "" : t("remediation.family.and", " et {0}", String.join(", ", unaffected)),
                          artifactId(Json.string(p.get("component"))), aligned));
                p.put("family", f);
            }
        }
    }

    /**
     * Known advisories for an installed component: its own active advisories plus the advisories OSV reported
     * on probed target versions (same component), ranges merged per advisory. Targets are computed against this
     * set, so a version with its own known advisories is never proposed as clear.
     */
    static List<Vulnerability> known(Scan scan, String component, List<Vulnerability> installedActive) {
        if (!scan.targetEvidence().available()) return installedActive;
        Map<String,Vulnerability> byId = new LinkedHashMap<>();
        for (Vulnerability v : installedActive) byId.put(v.id(), v);
        for (Vulnerability t : scan.targetEvidence().advisories()) {
            if (t.withdrawn() || !t.component().equals(component)) continue;
            Vulnerability existing = byId.get(t.id());
            if (existing == null) { byId.put(t.id(), t); continue; }
            List<ScanModel.AffectedRange> ranges = new ArrayList<>(existing.affectedRanges());
            for (var r : t.affectedRanges()) if (!ranges.contains(r)) ranges.add(r);
            if (ranges.size() != existing.affectedRanges().size())
                byId.put(t.id(), new Vulnerability(existing.id(), existing.component(), existing.version(), existing.sourceUrl(),
                        existing.summary(), existing.aliases(), existing.severity(), existing.severitySource(), existing.cvssVector(),
                        existing.fixedVersions(), existing.published(), existing.enriched(), existing.withdrawn(), ranges));
        }
        return List.copyOf(byId.values());
    }

    /** Smallest safe target per release line, computed from OSV affected ranges. */
    record Target(String patch, String minor, String major, String status) {
        String recommended() { return !patch.isEmpty() ? patch : !minor.isEmpty() ? minor : major; }
    }

    /** True when no active advisory's affected range contains {@code version}. */
    static boolean clearOf(String version, List<Vulnerability> active) {
        return active.stream().noneMatch(v -> v.affectedRanges().stream().anyMatch(r -> r.contains(version)));
    }

    /** Candidate versions above the installed one, release versions only: every version published on
     * Maven Central when known (OSV also cites commercial-only versions), else every OSV fixed bound. */
    static List<String> rangeCandidates(String current, List<Vulnerability> active, List<String> released) {
        Set<String> out = new LinkedHashSet<>();
        if (released != null) out.addAll(released);
        else for (Vulnerability v : active) {
            for (var range : v.affectedRanges())
                if (!range.fixed().isBlank()) out.add(range.fixed());
            out.addAll(v.fixedVersions());
        }
        // Keep the installed build flavour (guava "-jre" stays "-jre" even when OSV cites "-android").
        String flavor = MavenVersion.flavor(current);
        return out.stream().map(c -> MavenVersion.withFlavor(c, flavor))
                .filter(MavenVersion::isUsable).filter(c -> !MavenVersion.isPreRelease(c))
                .filter(c -> MavenVersion.flavor(c).equals(flavor))
                .filter(c -> MavenVersion.compare(c, current) > 0)
                .distinct().sorted(MavenVersion::compare).toList();
    }

    /** Returns null when range data is missing (older scans): the caller falls back to fixed events only. */
    static Target rangeTarget(String current, List<Vulnerability> active, List<String> released) {
        if (active.isEmpty() || !MavenVersion.isUsable(current)
                || active.stream().anyMatch(v -> v.affectedRanges().isEmpty())) return null;
        String patch = "", minor = "", major = "";
        for (String candidate : rangeCandidates(current, active, released)) {
            if (!clearOf(candidate, active)) continue;
            switch (MavenVersion.changeKind(current, candidate)) {
                case "PATCH" -> { if (patch.isEmpty()) patch = candidate; }
                case "MINOR" -> { if (minor.isEmpty()) minor = candidate; }
                case "MAJOR" -> { if (major.isEmpty()) major = candidate; }
                default -> { }
            }
        }
        boolean found = !patch.isEmpty() || !minor.isEmpty() || !major.isEmpty();
        return new Target(patch, minor, major, found ? "RANGES_CLEAR_FOR_KNOWN_ADVISORIES" : "NO_FIX_DOCUMENTED");
    }

    /** Advisories (ids) whose affected ranges still contain {@code version}. */
    static List<String> stillAffecting(String version, List<Vulnerability> active) {
        return active.stream().filter(v -> v.affectedRanges().stream().anyMatch(r -> r.contains(version)))
                .map(Vulnerability::id).distinct().sorted().toList();
    }

    /**
     * When only a major upgrade clears everything, the version on the installed major line that clears
     * the most known advisories (smallest such version), with the advisories that would remain open.
     */
    static Map<String,Object> bestOnCurrentMajor(String current, List<Vulnerability> active, List<String> released) {
        if (active.isEmpty() || active.stream().anyMatch(v -> v.affectedRanges().isEmpty())) return Map.of();
        String best = "";
        List<String> bestRemaining = stillAffecting(current, active);
        // Fewest remaining advisories; on a tie prefer the installed branch, then the latest patch of it.
        for (String candidate : rangeCandidates(current, active, released)) {
            String change = MavenVersion.changeKind(current, candidate);
            if ("MAJOR".equals(change)) continue;
            List<String> remaining = stillAffecting(candidate, active);
            if (remaining.size() >= stillAffecting(current, active).size()) continue;
            boolean better = best.isEmpty() || remaining.size() < bestRemaining.size()
                    || (remaining.size() == bestRemaining.size()
                        && (changeRank(change) < changeRank(MavenVersion.changeKind(current, best))
                            || (change.equals(MavenVersion.changeKind(current, best))
                                && MavenVersion.compare(candidate, best) > 0)));
            if (better) { best = candidate; bestRemaining = remaining; }
        }
        if (best.isEmpty()) return Map.of();
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("version", best);
        out.put("change", MavenVersion.changeKind(current, best));
        out.put("clearedAdvisories", active.stream().map(Vulnerability::id).distinct().count() - bestRemaining.size());
        out.put("remainingAdvisories", bestRemaining);
        return out;
    }

    /** Pre-range behaviour, kept for scans saved without OSV ranges. */
    private static String legacyThreshold(List<Vulnerability> active, Map<String,Set<String>> candidateEvidence) {
        boolean enoughEvidence = !active.isEmpty() && active.stream().allMatch(v ->
                v.enriched() && !v.fixedVersions().isEmpty()
                        && v.fixedVersions().stream().allMatch(value -> NUMERIC.matcher(value).matches()));
        if (!enoughEvidence) return "";
        var ascending = new ArrayList<>(candidateEvidence.keySet());
        ascending.removeIf(c -> !NUMERIC.matcher(c).matches());
        ascending.sort(RemediationPlanner::compareVersions);
        for (String candidate : ascending) {
            if (active.stream().allMatch(v -> v.fixedVersions().stream().anyMatch(fixed ->
                    NUMERIC.matcher(fixed).matches() && compareVersions(fixed, candidate) <= 0)))
                return candidate;
        }
        return "";
    }

    private static String targetNote(String current, String target, String status, Target ranges) {
        String branch = MavenVersion.branch(current);
        return switch (status) {
            case "RANGES_CLEAR_FOR_KNOWN_ADVISORIES" -> ranges.patch().isEmpty()
                    ? ("MAJOR".equals(MavenVersion.changeKind(current, target))
                         ? t("remediation.target.major", "Aucune version de la branche {0} ne couvre tous les avis connus : "
                            + "montée de version MAJEURE nécessaire (compatibilité Java, API et framework à évaluer).", branch)
                         : t("remediation.target.minor", "Aucune version de la branche {0} ne couvre tous les avis connus : montée de version mineure nécessaire.", branch))
                    : t("remediation.target.patch", "Correctif disponible sur la branche {0} pour tous les avis connus.", branch);
            case "NO_FIX_DOCUMENTED" -> t("remediation.target.noFix", "Aucune version documentée par OSV ne couvre tous les avis connus : "
                    + "remplacement, atténuation ou support commercial à étudier.");
            case "FIX_EVENTS_ONLY_NOT_VERIFIED" -> t("remediation.target.oldScan", "Seuil calculé sans plages OSV (ancien scan) : relancer l'analyse.");
            default -> t("remediation.target.insufficient", "Données OSV insuffisantes pour proposer une cible : revue manuelle.");
        };
    }

    /** Strict numeric dot-segment ordering, not a generic Maven version comparison. */
    private static int compareVersions(String a, String b) {
        if (!NUMERIC.matcher(a).matches() || !NUMERIC.matcher(b).matches()) return -1;
        String[] x = a.split("\\."), y = b.split("\\.");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            int ax = i < x.length ? Integer.parseInt(x[i]) : 0;
            int by = i < y.length ? Integer.parseInt(y[i]) : 0;
            if (ax != by) return Integer.compare(ax, by);
        }
        return 0;
    }
    private static int changeRank(String change) {
        return switch (change) {case "PATCH" -> 0; case "MINOR" -> 1; case "MAJOR" -> 2; default -> 3;};
    }
    private static int priorityRank(String priority) {
        return switch (priority) {case "P0" -> 0; case "P1" -> 1; case "P2" -> 2; case "P3" -> 3; default -> 4;};
    }
}