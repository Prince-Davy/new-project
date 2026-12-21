#!/usr/bin/env bash
# 3.0 lot 1: the three distributions, as packaged JARs (package.sh), run from a folder with spaces, offline.
#   - contents: java-patch = standard minus the GitHub connector classes; consultation = the core alone (lot 1B);
#     plus their descriptor;
#   - --version, --capabilities, unknown profile (exit 1), standard mission on a restricted JAR (exit 4);
#   - server on a free port, a report saved by 2.3.2 read back, exports, and every restricted route refused (403) with
#     no NoClassDefFoundError although the connector classes are physically absent;
#   - java-patch: Maven patch produced; GitHub refused; standard: the connector loads (invalid repository, no network).
# Writes a summary to $1 (default build/profile-smoke.md).
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$REPO/build/profile-smoke.md}"
WORK="$(mktemp -d)/profils LegacyGuard"
mkdir -p "$WORK/Mes outils" "$WORK/run"
cd "$REPO"
for p in standard consultation java-patch; do bash package.sh 0.0.0-smoke --profile "$p" > /dev/null; done
cp build/dist/legacyguard-0.0.0-smoke.jar "$WORK/Mes outils/standard.jar"
cp build/dist-consultation/legacyguard-0.0.0-smoke-consultation.jar "$WORK/Mes outils/consultation.jar"
cp build/dist-java-patch/legacyguard-0.0.0-smoke-java-patch.jar "$WORK/Mes outils/java-patch.jar"
unset JAVA_TOOL_OPTIONS LEGACYGUARD_PROFILE
export LEGACYGUARD_NO_BROWSER=1
fail() { echo "PROFILS : $*" >&2; exit 1; }

# 1. Contents (3.0 lot 1B: java-patch = standard minus the GitHub connector; consultation = the core alone, by
#    top-level class; tests/isolation_1b.py checks them further, from clean source copies).
EXPECTED_REMOVED_consultation="BomReader CandidateVerifier Compatibility EpssClient GitHubPullRequest GradlePatcher IncomingDependencies InitCommand KevClient MavenCentralClient OsvClient OsvEnrichment PatchCommand PomModel PomPatcher ProjectInit ProjectPatcher ScanEngine SpringBootBomClient TargetVerifier UnifiedDiff "
EXPECTED_REMOVED_java_patch="GitHubPullRequest "
for p in standard consultation java-patch; do jar tf "$WORK/Mes outils/$p.jar" | sort > "$WORK/$p.list"; done
for p in consultation java-patch; do
  removed="$(comm -23 "$WORK/standard.list" "$WORK/$p.list" | sed -n 's#^com/legacyguard/\([^$.]*\).*[.]class$#\1#p' | sort -u | tr '\n' ' ')"
  other="$(comm -23 "$WORK/standard.list" "$WORK/$p.list" | grep -v '^com/legacyguard/.*[.]class$' | tr '\n' ' ' || true)"
  added="$(comm -13 "$WORK/standard.list" "$WORK/$p.list" | tr '\n' ' ')"
  want="EXPECTED_REMOVED_${p//-/_}"
  [[ "$removed" == "${!want}" && -z "$other" ]] || fail "$p : classes retirées inattendues : $removed $other"
  [[ "$added" == "META-INF/legacyguard/ META-INF/legacyguard/distribution.properties " ]] || fail "$p : ajouts inattendus : $added"
  (cd "$WORK" && mkdir -p "x-$p" && cd "x-$p" && jar xf "$WORK/Mes outils/$p.jar" web META-INF/legacyguard)
  [[ "$(cat "$WORK/x-$p/META-INF/legacyguard/distribution.properties")" == "distribution=$p" ]] || fail "$p : descripteur"
done
(cd "$WORK" && mkdir -p x-standard && cd x-standard && jar xf "$WORK/Mes outils/standard.jar" web)
diff -r "$WORK/x-standard/web" "$WORK/x-consultation/web" > /dev/null || fail "ressources web différentes"

# 2. Command line, from a folder with spaces, on each JAR.
cd "$WORK/run"
# JVM notices ("Picked up _JAVA_OPTIONS…", set by some environments) are not LegacyGuard output.
# Bounded: a server started by mistake shows as exit 124 instead of blocking the test.
run() { local jar="$1"; shift; set +e; RESULT="$(LEGACYGUARD_DATA_DIR="$WORK/data-cli" timeout 40 java -jar "$WORK/Mes outils/$jar.jar" "$@" 2>&1)"; CODE=$?; set -e
        RESULT="$(printf '%s\n' "$RESULT" | grep -v '^Picked up ' || true)"; }
for p in standard consultation java-patch; do
  run "$p" --version; [[ $CODE == 0 && "$RESULT" == "LegacyGuard 0.0.0-smoke" ]] || fail "$p --version ($CODE) : $RESULT"
  run "$p" --capabilities; [[ $CODE == 0 && "$RESULT" == *"\"distribution\":\"$p\""* ]] || fail "$p --capabilities ($CODE) : $RESULT"
  case "$p" in
    standard) [[ "$RESULT" == *'"id":"connector-github"'*'"installed":true'* ]] || fail "standard : connecteur GitHub installé" ;;
    *) python3 -c 'import json,sys; m={x["id"]:x for x in json.loads(sys.argv[1])["modules"]}; assert m["connector-github"]["installed"] is False and "GITHUB_PR" not in json.loads(sys.argv[1])["effective"]' "$RESULT" \
         || fail "$p : connecteur GitHub absent" ;;
  esac
  run "$p" --profile inconnu --capabilities; [[ $CODE == 1 && "$RESULT" == *"Profil inconnu : inconnu"* ]] || fail "$p profil inconnu ($CODE) : $RESULT"
done
run consultation --profile standard --capabilities; [[ $CODE == 4 && "$RESULT" == *"« standard »"* ]] || fail "consultation + mission standard ($CODE) : $RESULT"
run java-patch --profile standard --capabilities; [[ $CODE == 4 ]] || fail "java-patch + mission standard ($CODE) : $RESULT"
run standard --profile consultation --capabilities; [[ $CODE == 0 && "$RESULT" == *'"mission":"consultation"'* ]] || fail "standard + mission consultation : $RESULT"
run consultation --scan "$REPO/samples/demo-sbom.json"; [[ $CODE == 0 && "$RESULT" == *'"status":"NOT_CHECKED"'* ]] || fail "consultation : inventaire hors ligne ($CODE)"
LEGACYGUARD_GITHUB_TOKEN="ghp_$(printf 'z%.0s' {1..36})" run java-patch --scan "$REPO/samples/demo-sbom.json" --github-pr acme/erp
[[ $CODE == 4 && "$RESULT" != *"NoClassDefFound"* && "$RESULT" != *"ghp_"* ]] || fail "java-patch --github-pr ($CODE) : $RESULT"
run consultation init "$WORK/run"; [[ $CODE == 4 ]] || fail "consultation init ($CODE) : $RESULT"

# 3. Server on a free port, a report saved by 2.3.2 read back, routes decided by the distribution.
python3 - "$WORK" "$REPO" <<'PY' || fail "serveur (voir ci-dessus)"
import gzip, json, os, re, subprocess, sys, time, urllib.request, urllib.error, shutil
work, repo = sys.argv[1], sys.argv[2]
scan = json.loads(gzip.open(f"{repo}/tests/fixtures/petclinic-28ea39c/scan.json.gz").read())
pom = open(f"{repo}/tests/fixtures/petclinic-28ea39c/pom.xml", encoding="utf-8").read()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def call(base, method, path, body=None, ctype=None, cookie=None, csrf=None):
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("Origin", base)
    if ctype: req.add_header("Content-Type", ctype)
    if cookie: req.add_header("Cookie", cookie)
    if csrf: req.add_header("X-CSRF-Token", csrf)
    try:
        with opener.open(req, timeout=20) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
rows = []
for profile in ["consultation", "java-patch", "standard"]:
    data = f"{work}/données {profile}/scans"
    os.makedirs(data)
    json.dump(scan, open(f"{data}/{scan['id']}.json", "w"))
    before = sorted(os.listdir(data))
    env = dict(os.environ, LEGACYGUARD_DATA_DIR=data)
    proc = subprocess.Popen(["java", "-jar", f"{work}/Mes outils/{profile}.jar", "--server", "0"], cwd=f"{work}/run", env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    log = []
    try:
        port = None
        for _ in range(100):
            line = proc.stdout.readline(); log.append(line)
            m = re.search(r"démarré : http://127\.0\.0\.1:(\d+)", line)
            if m: port = m.group(1); break
        assert port, "".join(log)
        codes = dict(re.findall(r"(LECTEUR|VALIDATEUR|ADMIN) : (\S+)", "".join(log)))
        base = f"http://127.0.0.1:{port}"
        def login(role, code):
            req = urllib.request.Request(base + "/api/v1/session", data=json.dumps({"role": role, "code": code}).encode(), method="POST",
                                         headers={"Origin": base, "Content-Type": "application/json"})
            with opener.open(req, timeout=20) as r:
                return r.headers["Set-Cookie"].split(";")[0], json.loads(r.read())
        cookie, session = login("ADMIN", codes["ADMIN"])
        csrf = session["csrfToken"]
        assert session["distribution"] == profile, session
        A = lambda m, p, b=None, t=None: call(base, m, p, b, t, cookie, csrf if m != "GET" else None)
        sid = scan["id"]
        listed = A("GET", "/api/v1/scans"); report = A("GET", f"/api/v1/scans/{sid}/report"); csv = A("GET", f"/api/v1/scans/{sid}/vulnerabilities.csv")
        patch = A("POST", f"/api/v1/scans/{sid}/project-patch?mode=extended", json.dumps({"files": [{"path": "pom.xml", "content": pom}]}), "application/json")
        pr = A("POST", f"/api/v1/scans/{sid}/github-pr", json.dumps({"repository": "pas un dépôt", "token": "ghp_" + "q" * 36}), "application/json")
        imported = A("POST", "/api/v1/scans", open(f"{repo}/samples/demo-sbom.json").read(), "application/json")
        assert listed[0] == 200 and sid in listed[1] and report[0] == 200 and csv[0] == 200, (listed[0], report[0], csv[0])
        if profile == "consultation":
            assert patch[0] == 403 and '"reason":"UNAVAILABLE"' in patch[1], patch
            assert pr[0] == 403 and '"reason":"UNAVAILABLE"' in pr[1], pr
            assert imported[0] == 403 and sorted(os.listdir(data)) == before, (imported[0], os.listdir(data))
        elif profile == "java-patch":
            assert patch[0] == 200 and "mysql-connector-j" in patch[1] and "diff --git a/pom.xml" in patch[1], patch[0]
            assert pr[0] == 403 and '"reason":"UNAVAILABLE"' in pr[1], pr
            assert imported[0] == 201, imported[0]
        else:
            assert patch[0] == 200 and pr[0] == 400 and "Dépôt invalide" in pr[1], (patch[0], pr)
            assert imported[0] == 201, imported[0]
        assert "ghp_" not in pr[1]
        rows.append(f"| {profile} | {listed[0]} | {report[0]} | {csv[0]} | {patch[0]} | {pr[0]} | {imported[0]} |")
    finally:
        proc.terminate()
        rest = proc.communicate(timeout=20)[0]
    full = "".join(log) + rest
    full = "\n".join(l for l in full.splitlines() if not l.startswith("Picked up "))
    assert "NoClassDefFound" not in full and "Exception" not in full, full[-2000:]
open(f"{work}/server-rows.md", "w").write("\n".join(rows) + "\n")
PY

# 4. Counter-audit of PR 46 (18f40d1), on the real JARs.
# 4a. Argument order never changes the outcome; --version never starts a server; a profile selection is never ignored.
cd "$WORK/run"
for p in standard consultation java-patch; do
  run "$p" --profile consultation --version; [[ $CODE == 0 && "$RESULT" == "LegacyGuard 0.0.0-smoke" ]] || fail "$p --profile consultation --version ($CODE) : ${RESULT:0:200}"
  run "$p" --version --profile inconnu; [[ $CODE == 1 && "$RESULT" == *"Profil inconnu : inconnu"* ]] || fail "$p --version --profile inconnu ($CODE) : ${RESULT:0:200}"
  run "$p" --capabilities --profile=consultation; [[ $CODE == 0 && "$RESULT" == *'"mission":"consultation"'* ]] || fail "$p --capabilities --profile=consultation ($CODE) : ${RESULT:0:200}"
  run "$p" --profile= --capabilities; [[ $CODE == 1 ]] || fail "$p --profile= ($CODE)"
  run "$p" --profile consultation --profile consultation --capabilities; [[ $CODE == 1 ]] || fail "$p --profile répété ($CODE)"
  run "$p" --profiles consultation --capabilities; [[ $CODE == 1 ]] || fail "$p --profiles ($CODE)"
done
run consultation --version --profile=standard; [[ $CODE == 4 ]] || fail "consultation --version --profile=standard ($CODE)"

# 4b. Relaunch commands keep the mission, checked by running them (busy port; init --offline then the report command).
python3 - "$WORK" "$REPO" <<'PY' || fail "commandes de relance (voir ci-dessus)"
import json, os, re, socket, subprocess, sys, urllib.request
work, repo = sys.argv[1], sys.argv[2]
jar = f"{work}/Mes outils/standard.jar"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def clean(text): return "\n".join(l for l in text.splitlines() if not l.startswith("Picked up "))
def session_of(command, data):
    """Runs a suggested command for real (a server on a free port) and returns its session as an administrator."""
    proc = subprocess.Popen(["bash", "-c", "exec " + command], cwd=f"{work}/run", env=dict(os.environ, LEGACYGUARD_DATA_DIR=data),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        log = []
        for _ in range(100):
            line = proc.stdout.readline(); log.append(line)
            m = re.search(r"démarré : http://127\.0\.0\.1:(\d+)", line)
            if m: break
        assert m, "".join(log)
        code = re.search(r"ADMIN : (\S+)", "".join(log)).group(1)
        base = f"http://127.0.0.1:{m.group(1)}"
        req = urllib.request.Request(base + "/api/v1/session", data=json.dumps({"role": "ADMIN", "code": code}).encode(), method="POST",
                                     headers={"Origin": base, "Content-Type": "application/json"})
        with opener.open(req, timeout=20) as r: return json.loads(r.read())
    finally:
        proc.terminate(); proc.communicate(timeout=20)
def suggestions(text): return [l.strip() for l in clean(text).splitlines() if l.strip().startswith("java ")]
rows = []
busy = socket.socket(); busy.bind(("127.0.0.1", 0)); busy.listen(1); port = busy.getsockname()[1]
for how, args, env in [("--profile consultation", ["--profile", "consultation"], {}), ("LEGACYGUARD_PROFILE=consultation", [], {"LEGACYGUARD_PROFILE": "consultation"})]:
    out = subprocess.run(["java", "-jar", jar, *args, "--server", str(port)], cwd=f"{work}/run", capture_output=True, text=True, timeout=60,
                         env=dict(os.environ, LEGACYGUARD_DATA_DIR=f"{work}/relance", **env))
    found = suggestions(out.stdout + out.stderr)
    assert out.returncode == 1 and len(found) == 2 and all(" --profile consultation --server " in c for c in found), (how, out.returncode, found)
    s = session_of(found[1], f"{work}/relance")
    assert s["mission"] == "consultation" and s["operations"]["PATCH_PROJECT"]["reason"] == "UNAVAILABLE", s
    rows.append(f"| standard + {how}, port occupé | `{re.sub(r'^.*?[.]jar\"?[ ]*', '', found[1])}` | consultation |")
busy.close()
# init --offline (Gradle, build double) with the java-patch mission: the report command keeps it.
project = f"{work}/projet gradle"
os.makedirs(project)
open(f"{project}/settings.gradle", "w").write("rootProject.name = 'demo'\n")
open(f"{project}/build.gradle", "w").write("plugins { id 'java' }\n")
sbom = open(f"{repo}/samples/demo-sbom.json").read()
open(f"{project}/gradlew", "w").write("#!/bin/sh\nmkdir -p build/reports/cyclonedx\ncat > build/reports/cyclonedx/bom.json <<'EOF'\n" + sbom + "\nEOF\n")
os.chmod(f"{project}/gradlew", 0o755)
out = subprocess.run(["java", "-jar", jar, "--profile", "java-patch", "init", "--offline"], cwd=project, capture_output=True, text=True, timeout=120,
                     env=dict(os.environ, LEGACYGUARD_DATA_DIR=f"{work}/init"))
text = clean(out.stdout + out.stderr)
found = [c for c in re.findall(r"(java -jar \S+(?: \S+)*?) puis ouvrez", text)] or [c for c in suggestions(text) if "--server" in c]
assert found and all("--profile java-patch" in c for c in re.findall(r"java -jar [^\n]*", text)), (out.returncode, text[-1500:])
s = session_of(found[0], f"{work}/init")
assert s["mission"] == "java-patch" and s["operations"]["GITHUB_PR"]["reason"] == "UNAVAILABLE", s
rows.append(f"| standard + --profile java-patch, init --offline | `{re.sub(r'^.*?[.]jar\"?[ ]*', '', found[0])}` | java-patch |")
open(f"{work}/relaunch-rows.md", "w").write("\n".join(rows) + "\n")
PY

# 4c. package.sh refuses ambiguous syntax before touching any output folder, and checks the profile it produced.
cd "$REPO"
mkdir -p build/dist build/dist-consultation build/dist-java-patch
touch build/dist/.témoin build/dist-consultation/.témoin build/dist-java-patch/.témoin
for bad in "qa --profile invalid --profile standard" "qa --profile consultation --profile consultation" "qa --profile=invalid" \
           "qa --profile=" "qa --profile" "qa --bogus" "qa extra" "qa --profile consultation extra" "--profile" "qa -p consultation"; do
  set +e; out="$(bash package.sh $bad 2>&1)"; code=$?; set -e
  [[ $code != 0 ]] || fail "package.sh $bad accepté"
  for d in build/dist build/dist-consultation build/dist-java-patch; do [[ -e "$d/.témoin" ]] || fail "package.sh $bad a modifié $d"; done
done
out="$(bash package.sh qa --profile=consultation 2>&1)" || fail "package.sh qa --profile=consultation : $out"
[[ "$out" == *"build/dist-consultation/legacyguard-qa-consultation.jar"* && "$out" == *"Distribution vérifiée : consultation"* ]] || fail "package.sh --profile=consultation : $out"
[[ -e build/dist/.témoin && -e build/dist-java-patch/.témoin ]] || fail "package.sh --profile=consultation a touché un autre profil"
rm -f build/dist/.témoin build/dist-java-patch/.témoin build/dist-consultation/.témoin

{
  echo "## Distributions empaquetées (profile-smoke.sh)"
  echo
  echo "| JAR | Octets | Entrées |"
  echo "|---|---:|---:|"
  for p in standard consultation java-patch; do echo "| $p | $(stat -c %s "$WORK/Mes outils/$p.jar") | $(wc -l < "$WORK/$p.list") |"; done
  echo
  echo "Retirées de java-patch : les classes de \`GitHubPullRequest\`. Retirées de consultation (lot 1B, par classe de premier niveau) : ${EXPECTED_REMOVED_consultation}. Ajouté : \`META-INF/legacyguard/distribution.properties\`. Ressources web identiques."
  echo
  echo "| Serveur (Administrateur, rapport 2.3.2 repris) | GET scans | rapport HTML | CSV | project-patch | github-pr | import SBOM |"
  echo "|---|---|---|---|---|---|---|"
  cat "$WORK/server-rows.md"
  echo
  echo "| Relance (exécutée réellement) | Commande proposée (après le JAR) | Mission de la session relancée |"
  echo "|---|---|---|"
  cat "$WORK/relaunch-rows.md"
} > "$OUT"
echo "PASS: distributions standard, consultation et java-patch (contenu, CLI, serveur, rapport repris, refus sans classe absente)"
