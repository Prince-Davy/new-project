#!/usr/bin/env bash
# 3.0 lot 1: the three distributions, as packaged JARs (package.sh), run from a folder with spaces, offline.
#   - contents: consultation and java-patch = standard minus the GitHub connector classes, plus their descriptor;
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

# 1. Contents.
for p in standard consultation java-patch; do jar tf "$WORK/Mes outils/$p.jar" | sort > "$WORK/$p.list"; done
for p in consultation java-patch; do
  removed="$(comm -23 "$WORK/standard.list" "$WORK/$p.list" | tr '\n' ' ')"
  added="$(comm -13 "$WORK/standard.list" "$WORK/$p.list" | tr '\n' ' ')"
  [[ "$removed" == "com/legacyguard/GitHubPullRequest\$GitHubException.class com/legacyguard/GitHubPullRequest\$Request.class com/legacyguard/GitHubPullRequest\$Session.class com/legacyguard/GitHubPullRequest.class " ]] \
    || fail "$p : classes retirées inattendues : $removed"
  [[ "$added" == "META-INF/legacyguard/ META-INF/legacyguard/distribution.properties " ]] || fail "$p : ajouts inattendus : $added"
  (cd "$WORK" && mkdir -p "x-$p" && cd "x-$p" && jar xf "$WORK/Mes outils/$p.jar" web META-INF/legacyguard)
  [[ "$(cat "$WORK/x-$p/META-INF/legacyguard/distribution.properties")" == "distribution=$p" ]] || fail "$p : descripteur"
done
(cd "$WORK" && mkdir -p x-standard && cd x-standard && jar xf "$WORK/Mes outils/standard.jar" web)
diff -r "$WORK/x-standard/web" "$WORK/x-consultation/web" > /dev/null || fail "ressources web différentes"

# 2. Command line, from a folder with spaces, on each JAR.
cd "$WORK/run"
# JVM notices ("Picked up _JAVA_OPTIONS…", set by some environments) are not LegacyGuard output.
run() { local jar="$1"; shift; set +e; RESULT="$(LEGACYGUARD_DATA_DIR="$WORK/data-cli" java -jar "$WORK/Mes outils/$jar.jar" "$@" 2>&1)"; CODE=$?; set -e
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

{
  echo "## Distributions empaquetées (profile-smoke.sh)"
  echo
  echo "| JAR | Octets | Entrées |"
  echo "|---|---:|---:|"
  for p in standard consultation java-patch; do echo "| $p | $(stat -c %s "$WORK/Mes outils/$p.jar") | $(wc -l < "$WORK/$p.list") |"; done
  echo
  echo "Retirées de consultation et java-patch : \`GitHubPullRequest.class\`, \`GitHubPullRequest\$GitHubException.class\`, \`GitHubPullRequest\$Request.class\`, \`GitHubPullRequest\$Session.class\`. Ajouté : \`META-INF/legacyguard/distribution.properties\`. Ressources web identiques."
  echo
  echo "| Serveur (Administrateur, rapport 2.3.2 repris) | GET scans | rapport HTML | CSV | project-patch | github-pr | import SBOM |"
  echo "|---|---|---|---|---|---|---|"
  cat "$WORK/server-rows.md"
} > "$OUT"
echo "PASS: distributions standard, consultation et java-patch (contenu, CLI, serveur, rapport repris, refus sans classe absente)"
