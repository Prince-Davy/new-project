package com.legacyguard;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Lot 1C-1: the report catalogue. Every label written in French where it is used must exist in English with the same
 * placeholders and the same HTML tags; every sentence the engine stores must translate back with its values unchanged;
 * the language is scoped to one report and only fr/en are accepted. The full end-to-end checks (byte identity of French
 * outputs against main, business data FR = EN, CSV, PDF, three distributions) are tests/report_i18n_1c1.py.
 */
public final class ReportI18nTests {
    private static int checks;
    private static void ok(boolean condition, String message) {
        checks++;
        if (!condition) throw new AssertionError(message);
    }

    private static final String LIT = "\"(?:[^\"\\\\]|\\\\.)*\"";
    private static final String CONCAT = LIT + "(?:\\s*\\+\\s*" + LIT + ")*";
    private static final Pattern T_CALL = Pattern.compile("\\bt\\(\\s*(" + CONCAT + ")\\s*,\\s*(" + CONCAT + ")");
    /** Keys built at run time from a code: their sources are listed here so that a new code cannot go untranslated. */
    private static final Set<String> DYNAMIC = Set.of("snippets.breaking.ch.qos.logback", "snippets.breaking.org.slf4j");

    public static void main(String[] args) throws Exception {
        Map<String, String> french = frenchLabels();
        ok(french.size() >= 150, "catalogue de libellés extrait trop petit : " + french.size());
        Map<String, String> english = ReportCatalog.englishCatalogue();

        // 1. Parity: every French label has an English one with the same placeholders and tags, and nothing is orphaned.
        for (var e : french.entrySet()) {
            String en = english.get(e.getKey());
            ok(en != null, "clé sans anglais : " + e.getKey());
            ok(placeholders(e.getValue()).equals(placeholders(en)), "paramètres différents pour " + e.getKey());
            ok(count(e.getValue(), '<') == count(en, '<'), "balises différentes pour " + e.getKey());
            if (e.getKey().startsWith("csv.") && e.getKey().endsWith(".header"))
                ok(e.getValue().split(",", -1).length == en.split(",", -1).length, "colonnes CSV différentes pour " + e.getKey());
        }
        for (String key : english.keySet())
            ok(french.containsKey(key) || DYNAMIC.contains(key), "clé anglaise inutilisée : " + key);

        // 2. French stays the source: outside a report in another language, t() returns the French as written.
        ok(ReportText.t("report.metric.components", "Composants").equals("Composants"), "français modifié hors rendu");
        ok(ReportLanguage.render(ReportLanguage.EN, () -> ReportText.t("report.metric.components", "Composants")).equals("Components"),
                "anglais non appliqué");
        ok(ReportLanguage.render(ReportLanguage.EN, () -> ReportText.t("report.inconnue", "Texte {0}", "x")).equals("Texte x"),
                "clé absente : repli sur le français attendu");

        // 3. Stored sentences: written in French, translated back with values unchanged (special characters included).
        Object[] values = {"7", "3", "a:b, c<d>&\"e\"…"};
        for (String key : ReportCatalog.storedKeys()) {
            String stored = ReportText.stored(key, values);
            ok(!stored.contains("{0}"), "paramètre non remplacé : " + key);
            var fr = ReportText.fromReport(stored);
            ok(fr.text().equals(stored) && !fr.original(), "français modifié : " + key);
            var en = ReportLanguage.render(ReportLanguage.EN, () -> ReportText.fromReport(stored));
            ok(!en.original() && !en.text().equals(stored), "phrase enregistrée non traduite : " + key);
            for (String p : placeholders(ReportCatalog.storedFrench(key)))
                ok(en.text().contains(String.valueOf(values[p.charAt(0) - '0'])), "valeur perdue dans " + key + " : " + en.text());
        }

        // 4. Older reports: known English passes through; unknown French is kept and flagged; nothing is rewritten.
        ReportLanguage.render(ReportLanguage.EN, () -> {
            var english22 = ReportText.fromReport("OSV query failed; results may be incomplete");
            ok(!english22.original() && english22.text().equals("OSV query failed; results may be incomplete"), "anglais historique modifié");
            var unknown = ReportText.fromReport("Avertissement inconnu d’une version future : à vérifier.");
            ok(unknown.original() && unknown.text().equals("Avertissement inconnu d’une version future : à vérifier.")
                    && unknown.lang().equals("fr"), "texte inconnu non signalé ou modifié");
            // Contre-audit PR #55: French with no accent and no listed word is flagged too, never taken for English.
            for (String plain : List.of("Rapport incomplet", "Analyse impossible", "Action requise", "Attention au risque")) {
                var r = ReportText.fromReport(plain);
                ok(r.original() && r.text().equals(plain), "texte sans accent non signalé : " + plain);
            }
            var unknownEnglish = ReportText.fromReport("Some future English warning nobody listed");
            ok(unknownEnglish.original() && unknownEnglish.lang().isEmpty(), "texte de langue inconnue non signalé ou langue devinée");
            for (String technical : List.of("OSV database_specific", "OSV ecosystem_specific", "OSV affected.database_specific")) {
                var r = ReportText.fromReport(technical);
                ok(!r.original() && r.text().equals(technical), "valeur technique modifiée ou signalée : " + technical);
            }
            var historic = ReportText.fromReport("12 components were not checked against OSV (unsupported or incomplete coordinates)");
            ok(!historic.original(), "message anglais historique signalé à tort");
            return null;
        });

        // 5. Language selection: absent = French; fr/en only; scoped and always restored, even on failure.
        ok(ReportLanguage.parse(null) == ReportLanguage.FR, "absence de langue : français attendu");
        ok(ReportLanguage.parse("en") == ReportLanguage.EN && ReportLanguage.parse("fr") == ReportLanguage.FR, "fr/en refusés");
        for (String refused : List.of("", " ", "de", "EN", "fr-FR", "en_GB", "xx", " en", "en;fr", "%20en"))
            ok(refuses(refused), "langue acceptée à tort : " + refused);
        ok(ReportLanguage.EN.fileSuffix().equals("-en") && ReportLanguage.FR.fileSuffix().isEmpty(), "suffixe de fichier");

        // 6. Plural forms (other languages only): 2 or 3 forms, # = the number; French templates never use them.
        String forms = "{0#all components were queried|# component was not queried|# components were not queried}";
        ok(ReportText.format(forms, 0).equals("all components were queried"), "pluriel zéro");
        ok(ReportText.format(forms, 1).equals("1 component was not queried"), "pluriel un");
        ok(ReportText.format(forms, 7L).equals("7 components were not queried"), "pluriel plusieurs");
        ok(ReportText.format("{0## dependency|# dependencies} left", "2").equals("2 dependencies left"), "pluriel depuis une valeur texte");
        ok(ReportLanguage.render(ReportLanguage.EN, () -> ReportText.t("boot.summary.outside", "x {0}", 1)).contains("1 dependency outside"),
                "pluriel du catalogue");
        for (var e : french.entrySet()) ok(!e.getValue().matches("(?s).*\\{\\d#.*"), "forme plurielle dans le français : " + e.getKey());
        try {
            ReportLanguage.render(ReportLanguage.EN, () -> { throw new IllegalStateException("échec simulé"); });
        } catch (IllegalStateException expected) { }
        ok(ReportLanguage.current() == ReportLanguage.FR, "langue non restaurée après une erreur");

        System.out.println("ReportI18nTests : " + checks + " vérifications réussies (" + french.size() + " libellés, "
                + ReportCatalog.storedKeys().size() + " phrases enregistrées)");
    }

    private static boolean refuses(String value) {
        try { ReportLanguage.parse(value); return false; } catch (IllegalArgumentException e) { return true; }
    }

    private static Map<String, String> frenchLabels() throws Exception {
        Map<String, String> out = new HashMap<>();
        try (Stream<Path> files = Files.list(Path.of("src/main/java/com/legacyguard"))) {
            for (Path f : files.filter(p -> p.toString().endsWith(".java")).toList()) {
                Matcher m = T_CALL.matcher(Files.readString(f));
                while (m.find()) out.putIfAbsent(literal(m.group(1)), literal(m.group(2)));
            }
        }
        return out;
    }

    private static String literal(String expr) {
        StringBuilder b = new StringBuilder();
        Matcher m = Pattern.compile(LIT).matcher(expr);
        while (m.find()) {
            String s = m.group();
            b.append(s, 1, s.length() - 1);
        }
        return b.toString().replace("\\\"", "\"").replace("\\\\", "\\");
    }

    /** Indices of {n} and {n#forms} placeholders: the same values must be used in every language. */
    private static Set<String> placeholders(String text) {
        Set<String> out = new TreeSet<>();
        Matcher m = Pattern.compile("\\{(\\d)[}#]").matcher(text);
        while (m.find()) out.add(m.group(1));
        return out;
    }

    private static long count(String text, char c) { return text.chars().filter(x -> x == c).count(); }
}
