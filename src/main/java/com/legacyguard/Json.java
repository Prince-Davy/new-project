package com.legacyguard;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Dependency-free JSON parser/writer. Rejects invalid JSON and deeply nested inputs. */
public final class Json {
    private Json() {}

    public static Object parse(String text) {
        if (text == null) throw new IllegalArgumentException("JSON body is missing");
        Parser p = new Parser(text);
        Object result = p.value(0);
        p.whitespace();
        if (p.pos != text.length()) throw new IllegalArgumentException("Unexpected trailing JSON data");
        return result;
    }

    public static Map<String, Object> object(Object v) {
        if (!(v instanceof Map<?, ?> m)) throw new IllegalArgumentException("Expected JSON object");
        Map<String, Object> out = new LinkedHashMap<>();
        m.forEach((k, val) -> { if (!(k instanceof String)) throw new IllegalArgumentException("Nonstring JSON key"); out.put((String) k, val); });
        return out;
    }

    public static Map<String, Object> objectOrEmpty(Object v) {
        return v instanceof Map<?, ?> ? object(v) : Map.of();
    }

    public static List<Object> array(Object v) {
        if (!(v instanceof List<?> list)) throw new IllegalArgumentException("Expected JSON array");
        return new ArrayList<>(list);
    }

    public static List<Object> arrayOrEmpty(Object v) {
        return v instanceof List<?> ? array(v) : List.of();
    }

    public static String string(Object v) {
        return v == null ? "" : String.valueOf(v);
    }

    public static String stringify(Object value) {
        StringBuilder b = new StringBuilder();
        write(value, b);
        return b.toString();
    }

    private static void write(Object v, StringBuilder b) {
        if (v == null) { b.append("null"); return; }
        if (v instanceof Boolean || v instanceof Number) { b.append(v); return; }
        if (v instanceof Map<?, ?> map) {
            b.append('{'); boolean first = true;
            for (var entry : map.entrySet()) {
                if (!first) b.append(',');
                first = false;
                write(String.valueOf(entry.getKey()), b); b.append(':'); write(entry.getValue(), b);
            }
            b.append('}'); return;
        }
        if (v instanceof Iterable<?> values) {
            b.append('['); boolean first = true;
            for (var item : values) {
                if (!first) b.append(',');
                first = false; write(item, b);
            }
            b.append(']'); return;
        }
        b.append('"');
        for (char c : String.valueOf(v).toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> { if (c < 0x20) b.append(String.format("\\u%04x", (int) c)); else b.append(c); }
            }
        }
        b.append('"');
    }

    private static final class Parser {
        private final String s;
        private int pos;
        private Parser(String s) { this.s = s; }
        private void whitespace() { while (pos < s.length() && " \r\n\t".indexOf(s.charAt(pos)) >= 0) pos++; }
        private boolean take(char c) { whitespace(); if (pos < s.length() && s.charAt(pos) == c) { pos++; return true; } return false; }
        private char next() { if (pos >= s.length()) throw new IllegalArgumentException("Unexpected end of JSON"); return s.charAt(pos++); }
        private Object value(int depth) {
            if (depth > 64) throw new IllegalArgumentException("JSON nesting is too deep");
            whitespace();
            if (pos >= s.length()) throw new IllegalArgumentException("Unexpected end of JSON");
            char c = s.charAt(pos);
            if (c == '"') return stringValue();
            if (c == '{') {
                pos++; Map<String, Object> m = new LinkedHashMap<>();
                if (take('}')) return m;
                do {
                    whitespace(); if (pos >= s.length() || s.charAt(pos) != '"') throw new IllegalArgumentException("Expected JSON object key");
                    String key = stringValue();
                    if (!take(':')) throw new IllegalArgumentException("Expected ':' after key");
                    if (m.containsKey(key)) throw new IllegalArgumentException("Duplicate JSON key: " + key);
                    m.put(key, value(depth + 1));
                    if (take('}')) return m;
                    if (!take(',')) throw new IllegalArgumentException("Expected ',' or '}'");
                } while (true);
            }
            if (c == '[') {
                pos++; List<Object> list = new ArrayList<>();
                if (take(']')) return list;
                do {
                    list.add(value(depth + 1));
                    if (take(']')) return list;
                    if (!take(',')) throw new IllegalArgumentException("Expected ',' or ']'");
                } while (true);
            }
            if (s.startsWith("true", pos)) { pos += 4; return true; }
            if (s.startsWith("false", pos)) { pos += 5; return false; }
            if (s.startsWith("null", pos)) { pos += 4; return null; }
            if (c == '-' || (c >= '0' && c <= '9')) return number();
            throw new IllegalArgumentException("Invalid JSON at position " + pos);
        }
        private String stringValue() {
            if (next() != '"') throw new IllegalArgumentException("Expected JSON string");
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = next();
                if (c == '"') return b.toString();
                if (c < 0x20) throw new IllegalArgumentException("Control character in JSON string");
                if (c != '\\') { b.append(c); continue; }
                char e = next();
                switch (e) {
                    case '"', '\\', '/' -> b.append(e);
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'n' -> b.append('\n');
                    case 'r' -> b.append('\r');
                    case 't' -> b.append('\t');
                    case 'u' -> {
                        if (pos + 4 > s.length()) throw new IllegalArgumentException("Invalid unicode escape");
                        try { b.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16)); }
                        catch (NumberFormatException ex) { throw new IllegalArgumentException("Invalid unicode escape"); }
                        pos += 4;
                    }
                    default -> throw new IllegalArgumentException("Invalid JSON escape");
                }
            }
        }
        private Number number() {
            int start = pos;
            if (s.charAt(pos) == '-') pos++;
            if (pos >= s.length()) throw new IllegalArgumentException("Invalid number");
            if (s.charAt(pos) == '0') pos++;
            else {
                if (s.charAt(pos) < '1' || s.charAt(pos) > '9') throw new IllegalArgumentException("Invalid number");
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
            }
            if (pos < s.length() && s.charAt(pos) == '.') {
                pos++; int startFrac = pos;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
                if (pos == startFrac) throw new IllegalArgumentException("Invalid decimal");
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
                int expStart = pos;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
                if (expStart == pos) throw new IllegalArgumentException("Invalid exponent");
            }
            try { return new BigDecimal(s.substring(start, pos)); }
            catch (NumberFormatException ex) { throw new IllegalArgumentException("Invalid JSON number"); }
        }
    }
}