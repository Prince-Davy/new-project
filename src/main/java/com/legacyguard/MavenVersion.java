package com.legacyguard;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Maven version ordering close to Maven's ComparableVersion, without external dependencies.
 * Handles release qualifiers ("5.2.20.RELEASE" == "5.2.20"), pre-releases
 * (alpha &lt; beta &lt; milestone &lt; rc &lt; snapshot &lt; release &lt; sp) and other qualifiers
 * such as "29.0-jre", which sort after the plain release.
 */
public final class MavenVersion {
    private MavenVersion() {}

    private static final int MAX_LENGTH = 100;

    /** One parsed token: a number (text holds digits without leading zeros) or a qualifier. */
    private record Item(boolean number, String text) {}

    private static List<Item> parse(String raw) {
        String v = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (v.length() > MAX_LENGTH) v = v.substring(0, MAX_LENGTH);
        List<Item> items = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        Boolean digits = null;
        for (int i = 0; i <= v.length(); i++) {
            char c = i < v.length() ? v.charAt(i) : '.';
            boolean separator = c == '.' || c == '-' || c == '_' || c == '+';
            boolean isDigit = Character.isDigit(c);
            if (separator || (digits != null && isDigit != digits)) {
                if (current.length() > 0) items.add(item(current.toString(), digits));
                current.setLength(0);
                digits = null;
                if (separator) continue;
            }
            current.append(c);
            digits = isDigit;
        }
        // Trailing zeros and release qualifiers do not change the version: 1.0 == 1 == 1.0.RELEASE.
        while (!items.isEmpty()) {
            Item last = items.get(items.size() - 1);
            if ((last.number() && last.text().equals("0")) || (!last.number() && qualifierRank(last.text()) == RELEASE))
                items.remove(items.size() - 1);
            else break;
        }
        return items;
    }

    private static Item item(String text, Boolean digits) {
        if (Boolean.TRUE.equals(digits)) {
            String trimmed = text.replaceFirst("^0+(?=.)", "");
            return new Item(true, trimmed);
        }
        return new Item(false, text);
    }

    private static final int RELEASE = 5;

    private static int qualifierRank(String q) {
        return switch (q) {
            case "alpha", "a" -> 0;
            case "beta", "b" -> 1;
            case "milestone", "m" -> 2;
            case "rc", "cr" -> 3;
            case "snapshot" -> 4;
            case "", "ga", "final", "release" -> RELEASE;
            case "sp" -> 6;
            default -> 7;
        };
    }

    private static int compareNumbers(String a, String b) {
        if (a.length() != b.length()) return Integer.compare(a.length(), b.length());
        return a.compareTo(b);
    }

    private static int compareItems(Item a, Item b) {
        if (a == null && b == null) return 0;
        if (a == null) return -compareItems(b, null);
        if (b == null) {
            if (a.number()) return a.text().equals("0") ? 0 : 1;
            return Integer.compare(qualifierRank(a.text()), RELEASE);
        }
        if (a.number() && b.number()) return compareNumbers(a.text(), b.text());
        if (a.number()) return 1;   // 1.0.1 > 1.0-rc1 : a number outranks a qualifier.
        if (b.number()) return -1;
        int ra = qualifierRank(a.text()), rb = qualifierRank(b.text());
        if (ra != rb) return Integer.compare(ra, rb);
        return ra == 7 ? a.text().compareTo(b.text()) : 0;
    }

    /** Negative, zero or positive like {@link java.util.Comparator}. */
    public static int compare(String a, String b) {
        List<Item> x = parse(a), y = parse(b);
        for (int i = 0; i < Math.max(x.size(), y.size()); i++) {
            int c = compareItems(i < x.size() ? x.get(i) : null, i < y.size() ? y.get(i) : null);
            if (c != 0) return c;
        }
        return 0;
    }

    /** True when the version starts with a number (Maven-like) and is not a snapshot. */
    public static boolean isUsable(String v) {
        if (v == null || v.isBlank() || v.length() > MAX_LENGTH) return false;
        List<Item> items = parse(v);
        if (items.isEmpty() || !items.get(0).number()) return false;
        return items.stream().noneMatch(i -> !i.number() && qualifierRank(i.text()) == 4);
    }

    /** True for alpha, beta, milestone, rc or snapshot versions. */
    public static boolean isPreRelease(String v) {
        return parse(v).stream().anyMatch(i -> !i.number() && qualifierRank(i.text()) < RELEASE);
    }

    /** Leading numeric segments, padded with "0": segment(v, 0) is the major, segment(v, 1) the minor. */
    public static String segment(String v, int index) {
        List<Item> items = parse(v);
        int seen = 0;
        for (Item item : items) {
            if (!item.number()) break;
            if (seen == index) return item.text();
            seen++;
        }
        return "0";
    }

    /** "PATCH" (same major.minor), "MINOR" (same major), "MAJOR" or "UNKNOWN". */
    public static String changeKind(String current, String target) {
        if (!isUsable(current) || !isUsable(target)) return "UNKNOWN";
        if (!segment(current, 0).equals(segment(target, 0))) return "MAJOR";
        if (!segment(current, 1).equals(segment(target, 1))) return "MINOR";
        return "PATCH";
    }

    /** Build flavour such as "jre" in "29.0-jre" or "android" in "32.0.0-android"; "" when none. */
    public static String flavor(String v) {
        if (v == null) return "";
        int dash = v.lastIndexOf('-');
        if (dash < 0 || dash == v.length() - 1) return "";
        String tail = v.substring(dash + 1).toLowerCase(Locale.ROOT);
        if (!tail.chars().allMatch(Character::isLetter)) return "";
        return qualifierRank(tail) == 7 ? tail : "";
    }

    /** Same version with the installed flavour: withFlavor("33.7.2-android", "jre") is "33.7.2-jre". */
    public static String withFlavor(String v, String flavor) {
        String current = flavor(v);
        if (current.isEmpty() || flavor.isEmpty()) return v;
        return v.substring(0, v.length() - current.length()) + flavor;
    }

    /** "5.3" for "5.3.7": the release line used to prefer same-branch fixes. */
    public static String branch(String v) {
        return segment(v, 0) + "." + segment(v, 1);
    }
}
