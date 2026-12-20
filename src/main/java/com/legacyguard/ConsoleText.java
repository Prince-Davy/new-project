package com.legacyguard;

import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.Charset;
import java.nio.charset.CharsetEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Console output that stays readable when the terminal's code page lacks some typographic characters (Windows
 * PowerShell 5.1 uses CP850 or CP1252): em dash, ellipsis, arrows and curly quotes are written as their plain ASCII
 * equivalents instead of « ? ». Accented letters the code page has are kept as they are.
 */
final class ConsoleText {
    private ConsoleText() {}

    private static final Map<Character,String> PLAIN = Map.ofEntries(
            Map.entry('—', "-"), Map.entry('–', "-"), Map.entry('…', "..."), Map.entry('→', "->"), Map.entry('←', "<-"),
            Map.entry('’', "'"), Map.entry('‘', "'"), Map.entry('“', "\""), Map.entry('”', "\""), Map.entry('«', "\""),
            Map.entry('»', "\""), Map.entry('\u00a0', " "), Map.entry('\u202f', " "), Map.entry('✓', "OK"), Map.entry('≥', ">="),
            Map.entry('≤', "<="), Map.entry('×', "x"), Map.entry('·', "-"), Map.entry('•', "-"));

    /** The text with every character the charset cannot encode replaced by its plain equivalent (« ? » only as a last resort). */
    static String fit(String text, CharsetEncoder encoder) {
        if (text == null || encoder.canEncode(text)) return text;
        StringBuilder out = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (encoder.canEncode(c)) out.append(c);
            else {
                String plain = PLAIN.get(c);
                out.append(plain != null && encoder.canEncode(plain) ? plain : "?");
                if (Character.isHighSurrogate(c) && i + 1 < text.length() && Character.isLowSurrogate(text.charAt(i + 1))) i++;
            }
        }
        return out.toString();
    }

    /** A print stream for the console: UTF-8 untouched, other code pages with plain equivalents. */
    static PrintStream stream(OutputStream out, Charset charset) {
        if (StandardCharsets.UTF_8.equals(charset)) return new PrintStream(out, true, charset);
        CharsetEncoder encoder = charset.newEncoder();
        return new PrintStream(out, true, charset) {
            @Override public void print(String s) { super.print(fit(s, encoder)); }
            @Override public void print(Object o) { print(String.valueOf(o)); }
            @Override public void println(String s) { synchronized (this) { print(s); println(); } }
            @Override public void println(Object o) { println(String.valueOf(o)); }
            @Override public PrintStream append(CharSequence csq) { print(String.valueOf(csq)); return this; }
        };
    }
}
