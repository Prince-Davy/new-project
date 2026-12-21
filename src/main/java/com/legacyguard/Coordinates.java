package com.legacyguard;

import java.util.regex.Pattern;

/**
 * Core (3.0, lot 1B): the syntax of a Maven coordinate {@code groupId:artifactId}, a pure check shared by the report
 * model, the remediation snippets, the patch generators and the online clients. No network, no module.
 */
public final class Coordinates {
    private Coordinates() {}
    private static final Pattern PART = Pattern.compile("[A-Za-z0-9_.\\-]{1,120}");

    /** groupId:artifactId, each made of safe characters, never with "..". */
    public static boolean valid(String coordinate) {
        String[] parts = coordinate == null ? new String[0] : coordinate.split(":");
        return parts.length == 2 && PART.matcher(parts[0]).matches()
                && PART.matcher(parts[1]).matches() && !parts[0].contains("..") && !parts[1].contains("..");
    }
}
