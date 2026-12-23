package com.legacyguard;

import java.util.regex.Pattern;

/**
 * Core (3.0, lot 1C-1): words of the client report in the report's language ({@link ReportLanguage#current()}).
 *
 * Two kinds of text:
 * - labels and sentences computed when the report is produced: {@link #t}, French written at the call site (the source
 *   language, so a French report stays byte for byte what it was), other languages from {@link ReportCatalog} by key;
 * - sentences the analysis stored in a report (warnings, recommendations): always written in French by the engine
 *   ({@link #stored}), from templates kept in {@link ReportCatalog} so that the same templates translate them back when
 *   an English report is produced ({@link #fromReport}). Text the catalogue does not know (an older wording, a future
 *   version) is never guessed: it is shown as recorded and marked as untranslated.
 *
 * Placeholders are {0}, {1}…; their values (counts, coordinates, versions, dates) are inserted unchanged in every language.
 */
public final class ReportText {
    private ReportText() {}

    /** A label or a computed sentence; {@code french} is the text itself in the source language. */
    public static String t(String key, String french, Object... args) {
        String template = ReportLanguage.current() == ReportLanguage.FR ? french : ReportCatalog.english(key, french);
        return format(template, args);
    }

    /** A sentence the engine stores in a report, always in French (analysis results never depend on a report language). */
    public static String stored(String key, Object... args) {
        return format(ReportCatalog.storedFrench(key), args);
    }

    /**
     * Stored text in the report's language. {@code original}: shown as recorded because the catalogue does not know it;
     * {@code lang}: its language when it can be told ("fr"), else "" (undetermined, as HTML allows), never guessed as English.
     */
    public record Rendered(String text, boolean original, String lang) {}

    /**
     * Only what the catalogue knows explicitly is shown unmarked in another language: a stored sentence it translates,
     * or a known English or technical text (≤ 2.2 messages, OSV client, severity sources). Everything else, with or
     * without accents ("Rapport incomplet", "Action requise"), is kept as recorded and flagged as untranslated.
     */
    public static Rendered fromReport(String text) {
        if (text == null) return new Rendered("", false, "");
        if (ReportLanguage.current() == ReportLanguage.FR) return new Rendered(text, false, "fr");
        String translated = ReportCatalog.translateStored(text);
        if (translated != null) return new Rendered(translated, false, ReportLanguage.current().code());
        if (ReportCatalog.knownAsIs(text)) return new Rendered(text, false, "en");
        return new Rendered(text, true, looksFrench(text) ? "fr" : "");
    }

    /** Only to label the language of an untranslated text; never used to decide whether a text is known. */
    private static final Pattern FRENCH = Pattern.compile(
            "[éèêàùâîôûçœÉÈÊÀÇ]|(?<![\\w'’-])(les|des|une|aucun|aucune|avec|pour|dans|sont|leur|cette|selon|être)(?![\\w'’-])",
            Pattern.CASE_INSENSITIVE);
    static boolean looksFrench(String text) { return FRENCH.matcher(text).find(); }

    /**
     * {0}, {1}… replaced by String.valueOf of each value, exactly as string concatenation would print it.
     * Other languages may choose a form by count: {0#one|other} or {0#zero|one|other}, # standing for the number
     * ("{2#all components were queried|# component was not queried|# components were not queried}"). French templates
     * never use it, so French output is unchanged.
     */
    static String format(String template, Object... args) {
        if (args.length == 0) return template;
        StringBuilder out = new StringBuilder(template.length() + 32);
        for (int i = 0; i < template.length(); i++) {
            char c = template.charAt(i);
            if (c == '{' && i + 2 < template.length() && Character.isDigit(template.charAt(i + 1))) {
                int end = template.indexOf('}', i);
                if (end > i) {
                    String body = template.substring(i + 1, end);
                    int hash = body.indexOf('#');
                    int n = Integer.parseInt(hash < 0 ? body : body.substring(0, hash));
                    if (n < args.length) {
                        out.append(hash < 0 ? String.valueOf(args[n]) : plural(body.substring(hash + 1), args[n]));
                        i = end; continue;
                    }
                }
            }
            out.append(c);
        }
        return out.toString();
    }

    private static String plural(String forms, Object value) {
        String[] f = forms.split("\\|", -1);
        long count = value instanceof Number number ? number.longValue() : Long.parseLong(String.valueOf(value).trim());
        String chosen = f.length == 3 ? (count == 0 ? f[0] : count == 1 ? f[1] : f[2]) : (count == 1 ? f[0] : f[f.length - 1]);
        return chosen.replace("#", String.valueOf(value));
    }
}
