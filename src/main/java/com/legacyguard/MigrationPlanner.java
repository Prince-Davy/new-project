package com.legacyguard;

import com.legacyguard.ScanModel.Scan;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Conservative, traceable migration checklist. No code transformations or unsupported guarantees. */
public final class MigrationPlanner {
    private MigrationPlanner() {}

    public static List<Map<String,Object>> forScan(Scan scan) {
        List<Map<String,Object>> steps = new ArrayList<>();
        int major = javaMajor(scan.javaVersion());
        String boot = scan.springBootVersion();
        if (major > 0 && major < 17 && boot.startsWith("2."))
            add(steps, "Pré-requis", "Faire évoluer le JDK vers Java 17 minimum",
                    "Spring Boot 3 requiert Java 17 ; envisager Java 21 selon la compatibilité des bibliothèques et de la plateforme.",
                    "Compiler, exécuter la suite de tests et valider le runtime cible.");
        else if (major > 0 && major < 17)
            add(steps, "Diagnostic", "Vérifier la compatibilité du JDK cible",
                    "L'application indique une version Java antérieure à 17 ; confirmer les contraintes du framework avant de migrer.",
                    "Examiner Maven/Gradle, la CI, les bibliothèques et le conteneur.");
        else if (major == 0)
            add(steps, "Inventaire", "Identifier le JDK réellement utilisé",
                    "Le SBOM ne fournit pas de version Java certaine.",
                    "Contrôler les paramètres toolchain, la CI et le runtime en production.");
        if (boot.startsWith("2.")) {
            add(steps, "Framework", "Planifier une migration Spring Boot 2.x → 3.x",
                    "Examiner Jakarta EE (javax → jakarta), Spring Framework 6, Spring Security 6 et les dépendances associées.",
                    "Comparer les guides officiels de migration et tester les points d'entrée et règles de sécurité.");
            add(steps, "Validation", "Sécuriser les changements JPA, validation et sécurité",
                    "Les bibliothèques et configurations peuvent changer de comportement.",
                    "Tests d'intégration, persistance, authentification, autorisation et scénarios métiers.");
        } else if (boot.startsWith("3."))
            add(steps, "Étude", "Évaluer Spring Boot 4 sans migration automatique",
                    "Vérifier les versions de Java, la matrice de compatibilité et les breaking changes de l'écosystème.",
                    "Créer une branche de test, compiler et valider les tests avant tout changement en production.");
        else if (boot.isBlank())
            add(steps, "Inventaire", "Confirmer le framework web réellement utilisé",
                    "Aucun composant spring-boot racine n'a été détecté dans le SBOM.",
                    "Vérifier les fichiers de build et les dépendances effectivement chargées.");
        if (scan.components().stream().anyMatch(c -> c.version().contains("SNAPSHOT")))
            add(steps, "Reproductibilité", "Examiner les dépendances SNAPSHOT",
                    "Les versions non figées peuvent compromettre la reproductibilité d'un build.",
                    "Verrouiller les versions avant toute livraison et vérifier les empreintes des artefacts.");
        if (scan.vulnerabilities().stream().anyMatch(v -> !v.fixedVersions().isEmpty()))
            add(steps, "Remédiation", "Tester les versions candidates citées par OSV",
                    "Une version marquée fixed pour un avis ne garantit pas la correction d'autres vulnérabilités.",
                    "Vérifier toutes les dépendances transitives et exécuter les tests de sécurité et de non-régression.");
        add(steps, "Livraison", "Réaliser une validation complète avant fusion",
                "Toute modification d'une dépendance ou du runtime peut provoquer des régressions.",
                "Build propre, tests unitaires/intégration, analyses sécurité, revue de code et stratégie de retour arrière.");
        return List.copyOf(steps);
    }

    private static void add(List<Map<String,Object>> steps, String phase, String title, String why, String verify) {
        Map<String,Object> step = new LinkedHashMap<>();
        step.put("order", steps.size() + 1);
        step.put("phase", phase);
        step.put("title", title);
        step.put("rationale", why);
        step.put("verification", verify);
        steps.add(step);
    }
    private static int javaMajor(String value) {
        String s = value == null ? "" : value.trim();
        if (s.startsWith("1.")) s = s.substring(2);
        String[] parts = s.split("[.\\-+_]", 2);
        try { return Integer.parseInt(parts[0]); }
        catch (NumberFormatException e) { return 0; }
    }
}