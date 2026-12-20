#!/usr/bin/env bash
# The released jar must work alone, from an empty folder: version, offline scan, web interface and demo SBOM
# served from inside the jar, data written under the user's home (~/.legacyguard), never next to the jar.
set -euo pipefail
cd "$(dirname "$0")/.."
JAR="$(pwd)/$(bash ./package.sh 0.0.0-smoke | tail -1)"
WORK="$(mktemp -d)"; HOMEDIR="$WORK/home"; mkdir -p "$HOMEDIR" "$WORK/run"
cleanup() { [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
cd "$WORK/run"
J=(java -Duser.home="$HOMEDIR" -jar "$JAR")
[[ "$("${J[@]}" --version)" == "LegacyGuard 0.0.0-smoke" ]] || { echo "JAR: version"; exit 1; }
"${J[@]}" --scan "$OLDPWD/samples/demo-sbom.json" | grep -q '"components"' || { echo "JAR: offline scan"; exit 1; }
# --scan PROJECT_DIR finds the SBOM the build wrote (Spring Boot: build/reports/cyclonedx/application.cdx.json).
mkdir -p "$WORK/proj/build/reports/cyclonedx" && cp "$OLDPWD/samples/demo-sbom.json" "$WORK/proj/build/reports/cyclonedx/application.cdx.json"
(cd "$WORK/proj" && "${J[@]}" --scan . 2>/dev/null) | grep -q '"components"' || { echo "JAR: --scan PROJECT_DIR"; exit 1; }
# A missing SBOM is a readable error with the commands that generate one, exit code 1, no Java stack trace.
set +e; missing="$("${J[@]}" --scan build/reports/bom.json --online 2>&1)"; code=$?; set -e
[[ $code == 1 && "$missing" == *"fichier ou dossier introuvable"* && "$missing" == *"cyclonedxBom"* && "$missing" != *"Exception in thread"* ]] \
  || { echo "JAR: missing SBOM error ($code): $missing"; exit 1; }
"${J[@]}" --server 0 > "$WORK/server.log" 2>&1 & PID=$!
for _ in $(seq 1 50); do grep -q "running on" "$WORK/server.log" 2>/dev/null && break; sleep 0.2; done
PORT="$(grep -o 'running on http://127.0.0.1:[0-9]*' "$WORK/server.log" | grep -o '[0-9]*$')"
[[ -n "$PORT" ]] || { echo "JAR: server did not start"; cat "$WORK/server.log"; exit 1; }
for path in / /app.js /decision.js /styles.css /access.js /locale-fr.js /sample; do
  code="$(curl -s -o "$WORK/body" -w '%{http_code}' --noproxy 127.0.0.1 "http://127.0.0.1:$PORT$path")"
  [[ "$code" == 200 && -s "$WORK/body" ]] || { echo "JAR: $path -> $code"; exit 1; }
done
grep -q "Data: $HOMEDIR/.legacyguard/scans" "$WORK/server.log" || { echo "JAR: data directory"; cat "$WORK/server.log"; exit 1; }
[[ -z "$(ls -A "$WORK/run")" ]] || { echo "JAR: files written next to the jar: $(ls -A "$WORK/run")"; exit 1; }
echo "PASS: released jar (version, offline scan, embedded web interface and demo, data under ~/.legacyguard)"
