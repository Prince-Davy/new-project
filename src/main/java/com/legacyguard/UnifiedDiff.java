package com.legacyguard;

import java.util.ArrayList;
import java.util.List;

/** Minimal unified diff (3 lines of context) for small text files such as pom.xml. */
public final class UnifiedDiff {
    private UnifiedDiff() {}

    private static final int MAX_LINES = 6_000;

    public static String of(String name, String before, String after) {
        String[] a = before.split("\n", -1), b = after.split("\n", -1);
        if (a.length > MAX_LINES || b.length > MAX_LINES) return "(diff non affiché : fichier de plus de " + MAX_LINES + " lignes)";
        // Longest common subsequence on lines.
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
        boolean any = false;
        while (k < ops.size()) {
            if (ops.get(k).kind() == ' ') { k++; continue; }
            int start = Math.max(0, k - 3), end = k;
            // Extend the hunk while changes are separated by at most 6 unchanged lines.
            int last = k;
            for (int x = k; x < ops.size(); x++) {
                if (ops.get(x).kind() != ' ') last = x;
                else if (x - last > 6) break;
            }
            end = Math.min(ops.size(), last + 4);
            int oldStart = ops.get(start).oldNo(), newStart = ops.get(start).newNo();
            int oldCount = 0, newCount = 0;
            StringBuilder hunk = new StringBuilder();
            for (int x = start; x < end; x++) {
                Op op = ops.get(x);
                hunk.append(op.kind()).append(op.line()).append('\n');
                if (op.kind() != '+') oldCount++;
                if (op.kind() != '-') newCount++;
            }
            out.append("@@ -").append(oldStart + 1).append(',').append(oldCount).append(" +").append(newStart + 1).append(',')
               .append(newCount).append(" @@\n").append(hunk);
            any = true;
            k = end;
        }
        return any ? out.toString() : "";
    }
}
