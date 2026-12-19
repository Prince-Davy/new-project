#!/usr/bin/env bash
# Corpus de référence : analyse en ligne des SBOM réels de benchmarks/sboms et contrôle des règles qualité.
# Usage : benchmarks/run.sh [rapport.md]
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf build/bench-classes && mkdir -p build/bench-classes
javac --release 21 -encoding UTF-8 -d build/bench-classes $(find src/main/java src/test/java -name '*.java')
cp -r web build/bench-classes/ 2>/dev/null || true
export LEGACYGUARD_DATA_DIR="$(mktemp -d)/scans"
REPORT="${1:-build/corpus-report.md}"
status=0
java -cp build/bench-classes com.legacyguard.CorpusBenchmark benchmarks/sboms "$REPORT" || status=$?

# R11 Encodage : la sortie JSON de la ligne de commande reste en UTF-8 même dans un terminal non UTF-8.
out="$(LC_ALL=C LANG=C java -cp build/bench-classes com.legacyguard.Main --scan benchmarks/sboms/plain-java-batch.cdx.json 2>/dev/null)"
if printf '%s' "$out" | grep -q 'vuln?rabilit\|d?pendance\|?valuer'; then
  echo "R11 ÉCHEC : caractères accentués corrompus en sortie CLI (locale C)" | tee -a "$REPORT"
  status=1
else
  printf '\n- R11 Encodage UTF-8 de la ligne de commande en locale C : OK\n' >> "$REPORT"
fi
exit "$status"
