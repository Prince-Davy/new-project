package com.legacyguard;

import com.legacyguard.Capabilities.Profile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/**
 * 3.0, lot 1B: the modules as registered, composed and loaded. The JAR-level acceptance tests (P1 to P10) are
 * tests/isolation_1b.py and tests/browser_1b.py; these are the unit checks of the same rules.
 */
public final class ModularityTests {
    static final List<String> failures = new ArrayList<>();
    static int passed = 0;

    interface Case { void run() throws Exception; }

    static void run(String name, Case c) {
        try { c.run(); }
        catch (Throwable t) { check(name, false, t.getClass().getSimpleName() + " : " + t.getMessage()); }
    }

    static void check(String name, boolean ok, Object detail) {
        if (ok) { passed++; System.out.println("OK     " + name); }
        else { failures.add(name); System.out.println("ÉCHEC  " + name + " → " + detail); }
    }

    static final Path SRC = Path.of("src/main/java/com/legacyguard");

    static Map<String, List<String>> register() throws Exception {
        Map<String, List<String>> out = new TreeMap<>();
        try (Stream<Path> files = Files.list(Path.of("modules"))) {
            for (Path f : files.filter(p -> p.toString().endsWith(".txt")).sorted().toList()) {
                List<String> lines = Files.readAllLines(f, StandardCharsets.UTF_8);
                out.put(f.getFileName().toString().replace(".txt", ""), lines.stream()
                        .filter(l -> !l.isBlank() && !l.startsWith("#") && !l.startsWith("requires:")).map(l -> l.strip().replace(".java", "")).sorted().toList());
            }
        }
        return out;
    }

    static List<String> requiresOf(String id) throws Exception {
        for (String l : Files.readAllLines(Path.of("modules", id + ".txt"), StandardCharsets.UTF_8))
            if (l.startsWith("requires:")) return List.of(l.substring("requires:".length()).strip().split("\\s+")).stream().filter(s -> !s.isBlank()).toList();
        return List.of();
    }

    /** Every top-level class of the given modules, as a JAR built for them would hold. */
    static Set<String> classesOf(List<String> modules) {
        Set<String> out = new HashSet<>();
        for (String id : modules) out.addAll(Capabilities.module(id).classes());
        return out;
    }

    static String compositionError(Profile p, Set<String> present) {
        try { Capabilities.checkComposition(p, present::contains); return ""; }
        catch (IllegalStateException ex) { return ex.getMessage(); }
    }

    public static void main(String[] args) throws Exception {
        run("M1 registre : modules/*.txt et Capabilities.MODULES identiques ; chaque source dans un seul module", () -> {
            var reg = register();
            Map<String, List<String>> declared = new TreeMap<>();
            for (var m : Capabilities.MODULES) declared.put(m.id(), m.classes().stream().sorted().toList());
            Set<String> sources = new TreeSet<>();
            try (Stream<Path> s = Files.list(SRC)) { s.filter(p -> p.toString().endsWith(".java")).forEach(p -> sources.add(p.getFileName().toString().replace(".java", ""))); }
            List<String> all = reg.values().stream().flatMap(List::stream).toList();
            Set<String> twice = new TreeSet<>(); Set<String> seen = new HashSet<>();
            for (String c : all) if (!seen.add(c)) twice.add(c);
            boolean requiresAgree = true;
            for (var m : Capabilities.MODULES) requiresAgree &= requiresOf(m.id()).equals(m.requires());
            check("M1 registre : modules/*.txt et Capabilities.MODULES identiques ; chaque source dans un seul module",
                    reg.equals(declared) && twice.isEmpty() && new TreeSet<>(all).equals(sources) && requiresAgree,
                    "registre=" + reg + " déclaré=" + declared + " doublons=" + twice + " sources=" + sources + " requires=" + requiresAgree);
        });
        run("M2 composition des distributions : standard tout, java-patch sans GitHub, consultation le cœur seul", () -> {
            var standard = Capabilities.modulesOf(Profile.STANDARD);
            var javaPatch = Capabilities.modulesOf(Profile.JAVA_PATCH);
            var consultation = Capabilities.modulesOf(Profile.CONSULTATION);
            check("M2 composition des distributions : standard tout, java-patch sans GitHub, consultation le cœur seul",
                    standard.equals(List.of("core", "pom-model", "java-analysis", "java-patch", "java-build", "connector-github"))
                            && javaPatch.equals(List.of("core", "pom-model", "java-analysis", "java-patch", "java-build"))
                            && consultation.equals(List.of("core")), standard + " / " + javaPatch + " / " + consultation);
        });
        run("M3 composition vérifiée au démarrage : exacte acceptée, classe interdite, module partiel ou absent refusés", () -> {
            Map<String, String> cases = new LinkedHashMap<>();
            for (Profile p : Profile.values()) cases.put(p.id() + " exacte", compositionError(p, classesOf(Capabilities.modulesOf(p))));
            Set<String> withInit = classesOf(List.of("core")); withInit.add("ProjectInit");
            cases.put("consultation + ProjectInit", compositionError(Profile.CONSULTATION, withInit));
            Set<String> withGithub = classesOf(Capabilities.modulesOf(Profile.JAVA_PATCH)); withGithub.add("GitHubPullRequest");
            cases.put("java-patch + GitHub", compositionError(Profile.JAVA_PATCH, withGithub));
            Set<String> noStore = classesOf(List.of("core")); noStore.remove("ScanStore");
            cases.put("consultation − ScanStore", compositionError(Profile.CONSULTATION, noStore));
            cases.put("standard = consultation sans descripteur", compositionError(Profile.STANDARD, classesOf(List.of("core"))));
            Set<String> partial = classesOf(Capabilities.modulesOf(Profile.JAVA_PATCH)); partial.remove("InitCommand");
            cases.put("java-patch, java-build partiel", compositionError(Profile.JAVA_PATCH, partial));
            boolean ok = cases.get("standard exacte").isEmpty() && cases.get("consultation exacte").isEmpty() && cases.get("java-patch exacte").isEmpty()
                    && cases.get("consultation + ProjectInit").contains("« java-build » présent alors qu'il est exclu")
                    && cases.get("java-patch + GitHub").contains("« connector-github » présent")
                    && cases.get("consultation − ScanStore").contains("« core » incomplet (classes absentes : ScanStore)")
                    && cases.get("standard = consultation sans descripteur").contains("« java-analysis » incomplet")
                    && cases.get("java-patch, java-build partiel").contains("« java-build » incomplet");
            check("M3 composition vérifiée au démarrage : exacte acceptée, classe interdite, module partiel ou absent refusés", ok, cases);
        });
        run("M4 inventaire hors ligne : le cœur produit exactement le rapport du moteur en ligne hors ligne", () -> {
            List<String> diffs = new ArrayList<>();
            List<Path> sboms = new ArrayList<>(List.of(Path.of("samples/demo-sbom.json"), Path.of("samples/graph-demo-sbom.json")));
            try (Stream<Path> s = Files.walk(Path.of("tests/fixtures"))) {
                s.filter(p -> p.getFileName().toString().matches("(bom|sbom|.*cdx).*[.]json")).limit(6).forEach(sboms::add);
            }
            for (Path sbom : sboms) {
                String body = Files.readString(sbom);
                var a = new SbomInventory().scan(body, false);
                var b = new ScanEngine().scan(body, false);
                // Only the report's identity differs (its id, also carried by the plan, and its date).
                String core = Json.stringify(a.toMap(true)).replace(a.id(), "ID").replace(a.createdAt(), "DATE");
                String engine = Json.stringify(b.toMap(true)).replace(b.id(), "ID").replace(b.createdAt(), "DATE");
                if (!core.equals(engine)) diffs.add(sbom.toString());
            }
            check("M4 inventaire hors ligne : le cœur produit exactement le rapport du moteur en ligne hors ligne", diffs.isEmpty() && sboms.size() >= 2,
                    sboms.size() + " SBOM, différences : " + diffs);
        });
        run("M5 cœur : analyse en ligne refusée avant lecture du SBOM", () -> {
            String message = "";
            try { new SbomInventory().scan("pas du JSON", true); } catch (Capabilities.Refused ex) { message = ex.getMessage(); }
            check("M5 cœur : analyse en ligne refusée avant lecture du SBOM", message.contains("analyse en ligne"), message);
        });
        run("M6 chargement par mission : moteur en ligne seulement si la mission l'autorise ; modules refusés sans chargement", () -> {
            var consultation = Capabilities.of(Profile.STANDARD, Profile.STANDARD.capabilities(), "consultation", c -> true);
            var standard = Capabilities.of(Profile.STANDARD, Profile.STANDARD.capabilities(), null, c -> true);
            var a = Modules.analyzer(consultation);
            var b = Modules.analyzer(standard);
            String patches = "", init = "", candidates = "";
            try { Modules.patches(consultation, Capabilities.Operation.PATCH_PROJECT); } catch (Capabilities.Refused ex) { patches = ex.getMessage(); }
            try { Modules.init(consultation, Capabilities.Operation.INIT); } catch (Capabilities.Refused ex) { init = ex.getMessage(); }
            try { Modules.candidates(consultation); } catch (Capabilities.Refused ex) { candidates = ex.getMessage(); }
            boolean loadedAll = Modules.patches(standard, Capabilities.Operation.PATCH_PROJECT) instanceof PatchCommand
                    && Modules.init(standard, Capabilities.Operation.INIT) instanceof InitCommand
                    && Modules.candidates(standard) instanceof CandidateVerifier;
            check("M6 chargement par mission : moteur en ligne seulement si la mission l'autorise ; modules refusés sans chargement",
                    a instanceof SbomInventory && b instanceof ScanEngine && patches.contains("génération de patch") && init.contains("lancement du build")
                            && candidates.contains("analyse en ligne") && loadedAll, a.getClass() + " " + b.getClass() + " " + patches + " | " + init + " | " + candidates);
        });
        if (!failures.isEmpty()) throw new AssertionError(failures.size() + " cas en échec : " + failures);
        System.out.println("ModularityTests OK (" + passed + " cas)");
    }
}
