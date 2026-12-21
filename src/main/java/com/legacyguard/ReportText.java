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

    /** Stored text in the report's language: translated when the catalogue knows it, else as recorded and marked. */
    public record Rendered(String text, boolean original) {}

    public static Rendered fromReport(String text) {
        if (text == null) return new Rendered("", false);
        if (ReportLanguage.current() == ReportLanguage.FR) return new Rendered(text, false);
        String english = ReportCatalog.translateStored(text);
        if (english != null) return new Rendered(english, false);
        if (ReportCatalog.knownEnglish(text) || !looksFrench(text)) return new Rendered(text, false);
        return new Rendered(text, true);
    }

    private static final Pattern FRENCH = Pattern.compile(
            "[éèêàùâîôûçœÉÈÊÀÇ]|(?<![\\w'’-])(les|des|une|aucun|aucune|avec|pour|dans|sont|leur|cette|selon|être)(?![\\w'’-])",
            Pattern.CASE_INSENSITIVE);
    static boolean looksFrench(String text) { return FRENCH.matcher(text).find(); }

    /** {0}, {1}… replaced by String.valueOf of each value, exactly as string concatenation would print it. */
    static String format(String template, Object... args) {
        if (args.length == 0) return template;
        StringBuilder out = new StringBuilder(template.length() + 32);
        for (int i = 0; i < template.length(); i++) {
            char c = template.charAt(i);
            if (c == '{' && i + 2 < template.length() && Character.isDigit(template.charAt(i + 1))) {
                int end = template.indexOf('}', i);
                if (end > i) {
                    int n = Integer.parseInt(template.substring(i + 1, end));
                    if (n < args.length) { out.append(args[n]); i = end; continue; }
                }
            }
            out.append(c);
        }
        return out.toString();
    }
}
