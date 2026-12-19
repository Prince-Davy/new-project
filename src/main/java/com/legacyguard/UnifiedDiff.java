package com.legacyguard;

import java.util.ArrayList;
import java.util.List;

/**
 * Unified diff (3 lines of context) for small text files such as pom.xml, in the exact format accepted by
 * {@code git apply} and {@code patch -p1}: a missing final newline is marked "\ No newline at end of file".
 */
public final class UnifiedDiff {
    private UnifiedDiff() {}

    private static final int MAX_LINES = 6_000;
    private static final String NO_EOL = "\u0000";

    /** Lines of the text; the last one carries NO_EOL when the file does not end with a newline. */
    private static String[] lines(String text) {
        if (text.isEmpty()) return new String[0];
        boolean eol = text.endsWith("\n");
        String[] parts = (eol ? text.substring(0, text.length() - 1) : text).split("\n", -1);
        if (!eol) parts[parts.length - 1] += NO_EOL;
        return parts;
    }

    public static String of(String name, String before, String after) {
        if (before.equals(after)) return "";
        String[] a = lines(before), b = lines(after);
        if (a.length > MAX_LINES || b.length > MAX_LINES) return "(diff non affiché : fichier de plus de " + MAX_LINES + " lignes)";
        int[][] lcs = new int[a.length + 1][b.length + 1];
        for (int i = a.length - 1; i >= 0; i--)
            for (int j = b.length - 1; j >= 0; j--)
                lcs[i][j] = a[i].equals(b[j]) ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
        record Op(char kind, String line, int oldNo, int newNo) {}
        List<Op> ops = new ArrayList<>();
        int i = 0, j = 0;
        while (i < a.length || j < b.length) {
            if (i < a.length && j < b.length && a[i].equals(b[j])) { ops.add(new Op(' ', a[i], i, j)); i++; j++; }
            else if (i < a.length && (j == b.length || lcs[i + 1][j] >= lcs[i][j + 1])) { ops.add(new Op('-', a[i], i, j)); i++; }
            else { ops.add(new Op('+', b[j], i, j)); j++; }
        }
        StringBuilder out = new StringBuilder("--- a/" + name + "\n+++ b/" + name + "\n");
        int k = 0;
        while (k < ops.size()) {
            if (ops.get(k).kind() == ' ') { k++; continue; }
            int start = Math.max(0, k - 3);
            int last = k;
            for (int x = k; x < ops.size(); x++) {
                if (ops.get(x).kind() != ' ') last = x;
                else if (x - last > 6) break;
            }
            int end = Math.min(ops.size(), last + 4);
            int oldStart = ops.get(start).oldNo(), newStart = ops.get(start).newNo();
            int oldCount = 0, newCount = 0;
            StringBuilder hunk = new StringBuilder();
            for (int x = start; x < end; x++) {
                Op op = ops.get(x);
                boolean noEol = op.line().endsWith(NO_EOL);
                hunk.append(op.kind()).append(noEol ? op.line().substring(0, op.line().length() - 1) : op.line()).append('\n');
                if (noEol) hunk.append("\\ No newline at end of file\n");
                if (op.kind() != '+') oldCount++;
                if (op.kind() != '-') newCount++;
            }
            out.append("@@ -").append(oldCount == 0 ? oldStart : oldStart + 1).append(',').append(oldCount)
               .append(" +").append(newCount == 0 ? newStart : newStart + 1).append(',').append(newCount)
               .append(" @@\n").append(hunk);
            k = end;
        }
        return out.toString();
    }
}
