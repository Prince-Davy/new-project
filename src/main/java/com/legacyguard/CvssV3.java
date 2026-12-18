package com.legacyguard;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Strict CVSS v3.0/v3.1 BASE metric calculator.
 * Formula and rounding: FIRST CVSS v3.1 specification sections 7.1, 7.4 and Appendix A.
 * Does not calculate temporal/environmental scores or contextual exploitability.
 * Invalid/incomplete vectors are not rated.
 */
public final class CvssV3 {
    private CvssV3() {}
    private static final Set<String> REQUIRED = Set.of("AV", "AC", "PR", "UI", "S", "C", "I", "A");
    private static final Set<String> OPTIONAL = Set.of("E", "RL", "RC", "CR", "IR", "AR",
            "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA");

    public record Score(String version, double base, String severity) {}

    public static Optional<Score> assess(String vector) {
        if (vector == null || vector.isBlank() || vector.length() > 250) return Optional.empty();
        String normalized = vector.strip();
        if (normalized.endsWith("/")) normalized = normalized.substring(0, normalized.length() - 1);
        String[] parts = normalized.split("/", -1);
        if (parts.length < 9 || parts.length > 35 ||
                (!"CVSS:3.1".equals(parts[0]) && !"CVSS:3.0".equals(parts[0])))
            return Optional.empty();
        Map<String,String> base = new HashMap<>();
        for (int i = 1; i < parts.length; i++) {
            String[] part = parts[i].split(":", -1);
            if (part.length != 2 || !part[0].matches("[A-Z]{1,3}")
                    || !part[1].matches("[A-Z]{1,3}")
                    || (!REQUIRED.contains(part[0]) && !OPTIONAL.contains(part[0]))
                    || (OPTIONAL.contains(part[0]) && !validOptional(part[0], part[1])))
                return Optional.empty();
            if (base.putIfAbsent(part[0], part[1]) != null) return Optional.empty();
        }
        if (!base.keySet().containsAll(REQUIRED)) return Optional.empty();
        boolean changed = "C".equals(base.get("S"));
        if (!changed && !"U".equals(base.get("S"))) return Optional.empty();

        double av = weight(base.get("AV"), Map.of("N", .85, "A", .62, "L", .55, "P", .2));
        double ac = weight(base.get("AC"), Map.of("L", .77, "H", .44));
        double pr = weight(base.get("PR"), changed
                ? Map.of("N", .85, "L", .68, "H", .5)
                : Map.of("N", .85, "L", .62, "H", .27));
        double ui = weight(base.get("UI"), Map.of("N", .85, "R", .62));
        Map<String,Double> impactWeights = Map.of("H", .56, "L", .22, "N", 0.0);
        double confidentiality = weight(base.get("C"), impactWeights);
        double integrity = weight(base.get("I"), impactWeights);
        double availability = weight(base.get("A"), impactWeights);
        if (av < 0 || ac < 0 || pr < 0 || ui < 0 || confidentiality < 0
                || integrity < 0 || availability < 0) return Optional.empty();

        double iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability);
        double impact = changed
                ? 7.52 * (iss - .029) - 3.25 * Math.pow(iss - .02, 15)
                : 6.42 * iss;
        double exploitability = 8.22 * av * ac * pr * ui;
        double unrounded = changed ? Math.min(1.08 * (impact + exploitability), 10.0)
                : Math.min(impact + exploitability, 10.0);
        double score = impact <= 0 ? 0.0 : roundup(unrounded);
        String severity = score == 0 ? "NONE" : score < 4 ? "LOW"
                : score < 7 ? "MEDIUM" : score < 9 ? "HIGH" : "CRITICAL";
        return Optional.of(new Score(parts[0].substring("CVSS:".length()), score, severity));
    }

    private static boolean validOptional(String metric, String value) {
        return switch (metric) {
            case "E" -> Set.of("X","H","F","P","U").contains(value);
            case "RL" -> Set.of("X","U","W","T","O").contains(value);
            case "RC" -> Set.of("X","C","R","U").contains(value);
            case "CR", "IR", "AR" -> Set.of("X","H","M","L").contains(value);
            case "MAV" -> Set.of("X","N","A","L","P").contains(value);
            case "MAC" -> Set.of("X","L","H").contains(value);
            case "MPR" -> Set.of("X","N","L","H").contains(value);
            case "MUI" -> Set.of("X","N","R").contains(value);
            case "MS" -> Set.of("X","U","C").contains(value);
            case "MC", "MI", "MA" -> Set.of("X","H","L","N").contains(value);
            default -> false;
        };
    }

    private static double weight(String key, Map<String,Double> mapping) {
        return mapping.getOrDefault(key, -1.0);
    }

    // FIRST v3.1 Appendix A avoids rounding tiny floating-point errors up a full tenth.
    private static double roundup(double input) {
        long scaled = Math.round(input * 100000);
        if (scaled % 10000 == 0) return scaled / 100000.0;
        return (scaled / 10000 + 1) / 10.0;
    }
}
