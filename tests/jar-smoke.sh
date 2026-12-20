#!/usr/bin/env bash
# The released jar must work alone, from an empty folder: version, offline scan, web interface and demo SBOM
# served from inside the jar, data written under the user's home (~/.legacyguard), never next to the jar.
set -euo pipefail
[[ -n "${SMOKE_TRACE:-}" ]] && set -x
cd "$(dirname "$0")/.."
REPO="$(pwd)"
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
for _ in $(seq 1 50); do grep -q "démarré : " "$WORK/server.log" 2>/dev/null && break; sleep 0.2; done
PORT="$(grep -o 'démarré : http://127.0.0.1:[0-9]*' "$WORK/server.log" | grep -o '[0-9]*$')"
[[ -n "$PORT" ]] || { echo "JAR: server did not start"; cat "$WORK/server.log"; exit 1; }
for path in / /app.js /decision.js /styles.css /access.js /locale-fr.js /sample; do
  code="$(curl -s -o "$WORK/body" -w '%{http_code}' --noproxy 127.0.0.1 "http://127.0.0.1:$PORT$path")"
  [[ "$code" == 200 && -s "$WORK/body" ]] || { echo "JAR: $path -> $code"; exit 1; }
done
grep -q "Données : $HOMEDIR/.legacyguard/scans" "$WORK/server.log" || { echo "JAR: data directory"; cat "$WORK/server.log"; exit 1; }
grep -q "LegacyGuard 0.0.0-smoke : codes d'accès local" "$WORK/server.log" && ! grep -q "V1\.2" "$WORK/server.log" \
  || { echo "JAR: version in the access codes banner"; cat "$WORK/server.log"; exit 1; }
# A busy port is one readable sentence with a free port to use instead, exit code 1, no stack trace.
set +e; busy="$("${J[@]}" --server "$PORT" 2>&1)"; code=$?; set -e
[[ $code == 1 && "$busy" == *"le port $PORT n'est pas disponible sur 127.0.0.1"* && "$busy" == *"Port libre proposé"* \
   && "$busy" == *"--server 0"* && "$busy" != *"Exception"* ]] || { echo "JAR: busy port ($code): $busy"; exit 1; }
kill "$PID"; wait "$PID" 2>/dev/null || true; PID=""

# The commands printed name the real jar, quoted, even in a folder with spaces.
mkdir -p "$WORK/Mes outils" && cp "$JAR" "$WORK/Mes outils/legacyguard.jar"
S=(java -Duser.home="$HOMEDIR" -jar "$WORK/Mes outils/legacyguard.jar")
"${S[@]}" --help | grep -qF "java -jar \"$WORK/Mes outils/legacyguard.jar\" --server 0" || { echo "JAR: --help command with spaces"; "${S[@]}" --help; exit 1; }
# Maven offline, launched from another folder: refused before anything runs (a stand-in wrapper proves it, no Maven needed),
# and the fallback command names that project's own SBOM by absolute path.
mkdir -p "$WORK/maven proj" && printf '<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>\n' > "$WORK/maven proj/pom.xml"
printf '#!/bin/sh\ntouch "%s/maven-ran"\nexit 9\n' "$WORK" > "$WORK/maven proj/mvnw" && chmod +x "$WORK/maven proj/mvnw"
set +e; offline="$("${S[@]}" init "$WORK/maven proj" --offline 2>&1)"; code=$?; set -e
[[ $code == 1 && "$offline" == *"java -jar \"$WORK/Mes outils/legacyguard.jar\" --scan \"$WORK/maven proj/target/bom.json\""* \
   && ! -e "$WORK/maven-ran" ]] || { echo "JAR: init offline Maven command ($code): $offline"; exit 1; }

# A Maven project with neither mvnw nor Maven installed, named from another folder: offline is refused with that project's
# own SBOM path; online, the « Maven introuvable » advice names that project by absolute path, never « . ».
mkdir -p "$WORK/maven nu" && printf '<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>nu</artifactId><version>1</version></project>\n' > "$WORK/maven nu/pom.xml"
NOMVN="$(printf '%s' "$PATH" | tr ':' '\n' | while IFS= read -r d; do [[ -x "$d/mvn" ]] || printf '%s\n' "$d"; done | paste -sd: -)"
set +e; bare="$(cd "$WORK/run" && PATH="$NOMVN" "${S[@]}" init "$WORK/maven nu" --offline 2>&1)"; code=$?; set -e
[[ $code == 1 && "$bare" == *"--scan \"$WORK/maven nu/target/bom.json\""* && "$bare" != *"--online"* ]] \
  || { echo "JAR: Maven offline without mvn nor mvnw ($code): $bare"; exit 1; }
set +e; bare="$(cd "$WORK/run" && PATH="$NOMVN" "${S[@]}" init "$WORK/maven nu" 2>&1)"; code=$?; set -e
[[ $code == 1 && "$bare" == *"Maven introuvable"* && "$bare" == *"--scan \"$WORK/maven nu\" --online --patch-pom \"$WORK/maven nu\""* \
   && "$bare" != *"--scan . "* ]] || { echo "JAR: Maven missing advice ($code): $bare"; exit 1; }

# init --open, launched from project A with project B's folder after the option: B is analysed (its stand-in Gradle runs,
# A's never), then its report is served on a free 127.0.0.1 port; no browser in CI.
for p in "projet A" "projet B"; do
  mkdir -p "$WORK/$p" && cd "$WORK/$p"
  printf "rootProject.name = '%s'\n" "${p// /-}" > settings.gradle
  printf "plugins { id 'java' }\n" > build.gradle
  # Each run writes a new SBOM (a new run marker), as a real build does, and leaves a trace of which project ran.
  printf '#!/bin/sh\ntouch "%s/ran-%s"\nmkdir -p build/reports/cyclonedx\nprintf '"'"'{"smokeRun":"%%s",'"'"' "$$" > build/reports/cyclonedx/bom.json\ntail -c +2 "%s" >> build/reports/cyclonedx/bom.json\n' "$WORK" "${p// /-}" "$REPO/samples/demo-sbom.json" > gradlew && chmod +x gradlew
done
cd "$WORK/projet A"
LEGACYGUARD_NO_BROWSER=1 "${S[@]}" init --open "$WORK/projet B" --offline > "$WORK/open.log" 2>&1 & PID=$!
for _ in $(seq 1 100); do grep -q "dans votre navigateur" "$WORK/open.log" 2>/dev/null && break; sleep 0.2; done
OPORT="$(grep -o 'démarré : http://127.0.0.1:[0-9]*' "$WORK/open.log" | grep -o '[0-9]*$' || true)"
[[ -n "$OPORT" ]] && grep -qF "Ouvrez http://127.0.0.1:$OPORT/ dans votre navigateur" "$WORK/open.log" \
  && grep -qF "projet Gradle : $WORK/projet B" "$WORK/open.log" && grep -q "L'interface web s'ouvre à la fin de l'analyse." "$WORK/open.log" \
  || { echo "JAR: init --open"; cat "$WORK/open.log"; exit 1; }
[[ -e "$WORK/ran-projet-B" && ! -e "$WORK/ran-projet-A" ]] || { echo "JAR: wrong project built: $(ls "$WORK" | grep ran-)"; exit 1; }
code="$(curl -s -o /dev/null -w '%{http_code}' --noproxy 127.0.0.1 "http://127.0.0.1:$OPORT/api/v1/health")"
[[ "$code" == 200 ]] || { echo "JAR: init --open server -> $code"; exit 1; }
grep -Eq "127\.0\.0\.1:$OPORT/[?#]" "$WORK/open.log" && { echo "JAR: parameters in the address"; exit 1; }
kill "$PID"; wait "$PID" 2>/dev/null || true; PID=""
# Two project folders, or an unknown option: refused before any build.
set +e; two="$("${S[@]}" init "$WORK/projet A" "$WORK/projet B" 2>&1)"; code=$?; set -e
[[ $code == 1 && "$two" == *"un seul dossier de projet"* && ! -e "$WORK/ran-projet-A" ]] || { echo "JAR: two folders ($code): $two"; exit 1; }
# The report cannot be saved: init --open stops with exit code 1 instead of serving another report.
printf 'not a folder' > "$WORK/not-a-folder"
set +e; unsaved="$(LEGACYGUARD_DATA_DIR="$WORK/not-a-folder" LEGACYGUARD_NO_BROWSER=1 "${S[@]}" init --open "$WORK/projet B" --offline 2>&1)"; code=$?; set -e
[[ $code == 1 && "$unsaved" == *"analyse non enregistrée"* && "$unsaved" == *"pour ne pas présenter un autre rapport"* \
   && "$unsaved" != *"démarré : "* && "$unsaved" != *"s'ouvre à la fin"* ]] || { echo "JAR: unsaved report with --open ($code): $unsaved"; exit 1; }
cd "$WORK/run"
[[ -z "$(ls -A "$WORK/run")" ]] || { echo "JAR: files written next to the jar: $(ls -A "$WORK/run")"; exit 1; }
echo "PASS: released jar (version, offline scan, embedded web interface and demo, data under ~/.legacyguard, busy port, paths with spaces, init --open on the requested project and report)"
