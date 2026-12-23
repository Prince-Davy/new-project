package com.legacyguard;

import java.util.Locale;
import java.util.function.Supplier;

/**
 * Core (3.0, lot 1C-1): the language of a client report (HTML, printed PDF, CSV exports), chosen per download and
 * independently of the interface. French is the source language and the default: without a choice, every report and
 * export is byte for byte what it was before. The language only changes words meant for people; identifiers, versions,
 * scores, statuses, commands and code are never translated.
 */
public enum ReportLanguage {
    FR("fr", Locale.FRANCE),
    EN("en", Locale.UK);

    private final String code;
    private final Locale locale;
    ReportLanguage(String code, Locale locale) { this.code = code; this.locale = locale; }
    public String code() { return code; }
    public Locale locale() { return locale; }
    /** Added to a downloaded file's name so that both languages can sit side by side; none for French (as before). */
    public String fileSuffix() { return this == FR ? "" : "-" + code; }

    private static final ThreadLocal<ReportLanguage> CURRENT = ThreadLocal.withInitial(() -> FR);

    /** ?lang= of a report or export route: absent (null) means French; fr and en only, exactly; anything else, empty included, is refused. */
    public static ReportLanguage parse(String value) {
        if (value == null) return FR;
        for (ReportLanguage l : values()) if (l.code.equals(value)) return l;
        throw new IllegalArgumentException("Langue de rapport non prise en charge. Langues disponibles : fr, en.");
    }

    /** The language of the report being produced on this thread (French outside {@link #render}). */
    public static ReportLanguage current() { return CURRENT.get(); }

    /**
     * Produces one report or export in a language. Scoped to this call only: the analysis, the stored reports and the
     * interface's own data are never produced in another language, and the previous language is always restored.
     */
    public static <T> T render(ReportLanguage language, Supplier<T> work) {
        ReportLanguage before = CURRENT.get();
        CURRENT.set(language);
        try { return work.get(); }
        finally { CURRENT.set(before); }
    }
}
