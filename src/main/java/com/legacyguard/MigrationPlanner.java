package com.legacyguard;

import static com.legacyguard.ReportText.t;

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
            add(steps, t("migration.1.phase", "Pré-requis"), t("migration.1.title", "Faire évoluer le JDK vers Java 17 minimum"),
                    t("migration.1.rationale", "Spring Boot 3 requiert Java 17 ; envisager Java 21 selon la compatibilité des bibliothèques et de la plateforme."),
                    t("migration.1.verification", "Compiler, exécuter la suite de tests et valider le runtime cible."));
        else if (major > 0 && major < 17)
            add(steps, t("migration.2.phase", "Diagnostic"), t("migration.2.title", "Vérifier la compatibilité du JDK cible"),
                    t("migration.2.rationale", "L'application indique une version Java antérieure à 17 ; confirmer les contraintes du framework avant de migrer."),
                    t("migration.2.verification", "Examiner Maven/Gradle, la CI, les bibliothèques et le conteneur."));
        else if (major == 0)
            add(steps, t("migration.3.phase", "Inventaire"), t("migration.3.title", "Identifier le JDK réellement utilisé"),
                    t("migration.3.rationale", "Le SBOM ne fournit pas de version Java certaine."),
                    t("migration.3.verification", "Contrôler les paramètres toolchain, la CI et le runtime en production."));
        if (boot.startsWith("2.")) {
            add(steps, t("migration.4.phase", "Framework"), t("migration.4.title", "Planifier une migration Spring Boot 2.x → 3.x"),
                    t("migration.4.rationale", "Examiner Jakarta EE (javax → jakarta), Spring Framework 6, Spring Security 6 et les dépendances associées."),
                    t("migration.4.verification", "Comparer les guides officiels de migration et tester les points d'entrée et règles de sécurité."));
            add(steps, t("migration.5.phase", "Validation"), t("migration.5.title", "Sécuriser les changements JPA, validation et sécurité"),
                    t("migration.5.rationale", "Les bibliothèques et configurations peuvent changer de comportement."),
                    t("migration.5.verification", "Tests d'intégration, persistance, authentification, autorisation et scénarios métiers."));
        } else if (boot.startsWith("3."))
            add(steps, t("migration.6.phase", "Étude"), t("migration.6.title", "Évaluer Spring Boot 4 sans migration automatique"),
                    t("migration.6.rationale", "Vérifier les versions de Java, la matrice de compatibilité et les breaking changes de l'écosystème."),
                    t("migration.6.verification", "Créer une branche de test, compiler et valider les tests avant tout changement en production."));
        else if (boot.isBlank())
            add(steps, t("migration.7.phase", "Inventaire"), t("migration.7.title", "Confirmer le framework web réellement utilisé"),
                    t("migration.7.rationale", "Aucun composant spring-boot racine n'a été détecté dans le SBOM."),
                    t("migration.7.verification", "Vérifier les fichiers de build et les dépendances effectivement chargées."));
        if (scan.components().stream().anyMatch(c -> c.version().contains("SNAPSHOT")))
            add(steps, t("migration.8.phase", "Reproductibilité"), t("migration.8.title", "Examiner les dépendances SNAPSHOT"),
                    t("migration.8.rationale", "Les versions non figées peuvent compromettre la reproductibilité d'un build."),
                    t("migration.8.verification", "Verrouiller les versions avant toute livraison et vérifier les empreintes des artefacts."));
        if (scan.vulnerabilities().stream().anyMatch(v -> !v.fixedVersions().isEmpty()))
            add(steps, t("migration.9.phase", "Remédiation"), t("migration.9.title", "Tester les versions candidates citées par OSV"),
                    t("migration.9.rationale", "Une version marquée fixed pour un avis ne garantit pas la correction d'autres vulnérabilités."),
                    t("migration.9.verification", "Vérifier toutes les dépendances transitives et exécuter les tests de sécurité et de non-régression."));
        add(steps, t("migration.10.phase", "Livraison"), t("migration.10.title", "Réaliser une validation complète avant fusion"),
                t("migration.10.rationale", "Toute modification d'une dépendance ou du runtime peut provoquer des régressions."),
                t("migration.10.verification", "Build propre, tests unitaires/intégration, analyses sécurité, revue de code et stratégie de retour arrière."));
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