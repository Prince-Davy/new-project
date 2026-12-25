#!/usr/bin/env python3
"""3.0 lot 1B: physical isolation of the distributions, checked on packaged JARs and on clean source copies.

Acceptance tests P1 to P9 (P10, the browser, is tests/browser_1b.py). Standard library and JDK tools only (javac, jar,
jdeps). Every expectation below is written here, independently of the build registry (modules/*.txt, package.sh,
Capabilities.MODULES): a registry that forgets a class, or a build that compiles too much, fails these tests.

Usage: python3 tests/isolation_1b.py [--only P1,P3] [--report build/isolation-1b.json] [--keep]
Exit code 0 when every check passes; the JSON report lists each check (expected, observed, witness, command, proof).
"""
import argparse, hashlib, json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request, zipfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERSION = "0.0.0-1b"
PKG = "com/legacyguard/"

# Families of code that a distribution may leave out, by top-level class (its file X.java, its classes X.class and X$*.class).
FAMILIES = {
    "build": ["ProjectInit", "InitCommand"],
    "online": ["ScanEngine", "OsvClient", "OsvEnrichment", "KevClient", "EpssClient", "MavenCentralClient",
               "SpringBootBomClient", "BomReader", "TargetVerifier", "IncomingDependencies", "CandidateVerifier"],
    "patch": ["ProjectPatcher", "GradlePatcher", "PomPatcher", "Compatibility", "UnifiedDiff", "PatchCommand"],
    "pom": ["PomModel"],
    "github": ["GitHubPullRequest"],
}
EXCLUDED = {"standard": [], "java-patch": ["github"], "consultation": ["build", "online", "patch", "pom", "github"]}
# What a consultation JAR needs to read, export, review evidence and inventory an SBOM, alone.
CORE_REQUIRED = ["Main", "ApiServer", "Launch", "Capabilities", "LocalAccess", "ScanStore", "SbomParser", "SbomInventory",
                 "HtmlReport", "ReportExports", "ScanComparison", "MavenEvidence", "MavenEvidenceStore", "EvidenceBundleReview",
                 "DependencyGraph", "RemediationPlanner", "Json", "ScanModel", "AppInfo", "PullRequestConnector"]
RESOURCES_REQUIRED = ["META-INF/MANIFEST.MF", "web/index.html", "web/app.js", "web/access.js", "web/decision.js",
                      "web/maven-evidence.js", "web/evidence-review.js", "samples/demo-sbom.json"]
# Second, independent proof: what each family's bytecode carries (endpoints, process and HTTP client APIs).
FAMILY_BYTES = {
    "online": [b"https://api.osv.dev/v1/querybatch", b"api.first.org/data/v1/epss", b"known_exploited_vulnerabilities.json",
               b"repo.maven.apache.org/maven2"],
    "github": [b"https://api.github.com"],
    "build": [b"java/lang/ProcessBuilder", b"maven.apache.org/download.cgi"],
    "patch": [b"+++ b/"],
    "pom": [],
}
NETWORK_BYTES = [b"java/net/http/HttpClient", b"java/net/HttpURLConnection"]

RESULTS = []


def record(test, check, expected, observed, ok, witness="", command="", proof=""):
    RESULTS.append({"test": test, "check": check, "expected": expected, "observed": observed, "ok": bool(ok),
                    "witness": witness, "command": command, "proof": proof})
    print(("PASS " if ok else "FAIL ") + f"{test} {check} : {observed}", flush=True)
    return ok


def child_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "LEGACYGUARD_PROFILE", "CLASSPATH")}
    env["LEGACYGUARD_NO_BROWSER"] = "1"
    env.update(extra)
    return env


def run(cmd, cwd, env=None, timeout=120):
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env or child_env(), capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired as e:
        return 124, (e.stdout or "") + (e.stderr or "") if isinstance(e.stdout, str) else "timeout"


class Trap:
    """A local proxy that accepts nothing: every HTTP(S) request the JVM tries is counted, then refused."""
    def __init__(self):
        self.sock = socket.socket(); self.sock.bind(("127.0.0.1", 0)); self.sock.listen(16)
        self.port = self.sock.getsockname()[1]; self.hits = []; self.stop = False
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        self.sock.settimeout(0.2)
        while not self.stop:
            try: c, _ = self.sock.accept()
            except OSError: continue
            try:
                c.settimeout(1); first = c.recv(200).split(b"\r\n")[0].decode(errors="replace")
            except OSError: first = "?"
            self.hits.append(first); c.close()

    def jvm(self):
        return [f"-Dhttps.proxyHost=127.0.0.1", f"-Dhttps.proxyPort={self.port}", f"-Dhttp.proxyHost=127.0.0.1",
                f"-Dhttp.proxyPort={self.port}", "-Dhttp.nonProxyHosts=localhost"]

    def close(self):
        self.stop = True; self.sock.close()


def snapshot(folder):
    """Every file under a folder: relative path -> (sha256, size, mtime_ns)."""
    out = {}
    for root, dirs, files in os.walk(folder):
        for f in files:
            p = os.path.join(root, f)
            out[os.path.relpath(p, folder)] = (hashlib.sha256(open(p, "rb").read()).hexdigest(), os.path.getsize(p), os.stat(p).st_mtime_ns)
    return out


def jar_entries(jar):
    with zipfile.ZipFile(jar) as z: return sorted(n for n in z.namelist() if not n.endswith("/"))


def top_level(entry):
    """com/legacyguard/X$Y.class -> X; anything else -> None."""
    if not (entry.startswith(PKG) and entry.endswith(".class")): return None
    return entry[len(PKG):-len(".class")].split("$")[0]


def copy_repo(dest, families_removed=()):
    """A clean copy of the sources (no build output, no Git, no tests), with whole families physically removed."""
    ignore = shutil.ignore_patterns(".git", "build", "__pycache__", "node_modules", "*.class")
    shutil.copytree(REPO, dest, ignore=ignore)
    shutil.rmtree(os.path.join(dest, "src", "test"), ignore_errors=True)
    removed = []
    for fam in families_removed:
        for name in FAMILIES[fam]:
            f = os.path.join(dest, "src/main/java/com/legacyguard", name + ".java")
            if os.path.exists(f): os.remove(f); removed.append(name + ".java")
    present = sorted(os.listdir(os.path.join(dest, "src/main/java/com/legacyguard")))
    return removed, present


def package(copy, profile):
    code, out = run(["bash", "package.sh", VERSION, "--profile", profile], cwd=copy, timeout=600)
    jar = os.path.join(copy, "build/dist" if profile == "standard" else f"build/dist-{profile}",
                       f"legacyguard-{VERSION}.jar" if profile == "standard" else f"legacyguard-{VERSION}-{profile}.jar")
    return code, out, jar if code == 0 and os.path.isfile(jar) else None


def content_digest(jar):
    """Digest of what a JAR contains (names and bytes), independent of zip timestamps and order."""
    h = hashlib.sha256()
    with zipfile.ZipFile(jar) as z:
        for n in sorted(z.namelist()):
            if n.endswith("/"): continue
            data = z.read(n)
            if n == "META-INF/MANIFEST.MF": data = b"\n".join(sorted(l for l in data.splitlines() if not l.startswith(b"Created-By")))
            h.update(n.encode() + b"\0" + hashlib.sha256(data).digest())
    return h.hexdigest()


# ---------------------------------------------------------------------------------------------------------- servers

class Server:
    """One JAR, alone, as a server on a free port, from a working folder, with its own data folder."""
    def __init__(self, jar, data, cwd, args=(), trap=None, classlog=None, env=None):
        os.makedirs(data, exist_ok=True); os.makedirs(cwd, exist_ok=True)
        jvm = (trap.jvm() if trap else []) + ([f"-Xlog:class+load=info:file={classlog}"] if classlog else [])
        self.cmd = ["java", *jvm, "-jar", jar, *args, "--server", "0"]
        self.proc = subprocess.Popen(self.cmd, cwd=cwd, env=env or child_env(LEGACYGUARD_DATA_DIR=data),
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.log = []; self.port = None; deadline = time.time() + 60
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line: break
            self.log.append(line)
            m = re.search(r"démarré : http://127\.0\.0\.1:(\d+)", line)
            if m: self.port = int(m.group(1)); break
        if not self.port: self.close(); raise RuntimeError("serveur non démarré : " + "".join(self.log)[-1500:])
        self.codes = dict(re.findall(r"(LECTEUR|VALIDATEUR|ADMIN) : (\S+)", "".join(self.log)))
        self.base = f"http://127.0.0.1:{self.port}"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.calls = 0

    def login(self, role):
        name = {"VIEWER": "LECTEUR", "REVIEWER": "VALIDATEUR", "ADMIN": "ADMIN"}[role]
        status, body, headers = self.raw("POST", "/api/v1/session", json.dumps({"role": role, "code": self.codes[name]}), "application/json")
        assert status == 200, (status, body)
        return Session(self, headers["Set-Cookie"].split(";")[0], json.loads(body))

    def raw(self, method, path, body=None, ctype=None, cookie=None, csrf=None, headers=None):
        self.calls += 1
        data = body.encode() if isinstance(body, str) else body
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Origin", self.base)
        if ctype: req.add_header("Content-Type", ctype)
        if cookie: req.add_header("Cookie", cookie)
        if csrf: req.add_header("X-CSRF-Token", csrf)
        for k, v in (headers or {}).items(): req.add_header(k, v)
        try:
            with self.opener.open(req, timeout=60) as r: return r.status, r.read().decode("utf-8", "replace"), r.headers
        except urllib.error.HTTPError as e: return e.code, e.read().decode("utf-8", "replace"), e.headers

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try: rest = self.proc.communicate(timeout=20)[0]
            except subprocess.TimeoutExpired: self.proc.kill(); rest = self.proc.communicate()[0]
            self.log.append(rest or "")
        return "".join(self.log)

    def __enter__(self): return self
    def __exit__(self, *a): self.close()


class Session:
    def __init__(self, server, cookie, body):
        self.server, self.cookie, self.body = server, cookie, body
        self.csrf = body.get("csrfToken")

    def call(self, method, path, body=None, ctype=None, headers=None):
        s, b, _ = self.server.raw(method, path, body, ctype, self.cookie, self.csrf if method != "GET" else None, headers)
        return s, b


def evidence_bundle():
    """A synthetic public evidence bundle, as EvidenceBundleReviewTests builds it, and its manifest digest."""
    sha = "9a5d50cf5343558e12b528f7299af8698fb753fc"; info = {"source": "spring-projects/spring-petclinic", "sourceCommit": sha}
    j = lambda v: json.dumps(v, separators=(",", ":")).encode()
    items = {}
    for label, version in (("baseline", "5.3.8"), ("candidate", "5.3.9")):
        items[f"petclinic-{label}/target/bom.json"] = j({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
            {"group": "org.webjars.npm", "name": "bootstrap", "version": version}, {"group": "example", "name": "stable", "version": "1.1"}]})
        items[f"petclinic-{label}/target/surefire-reports/TEST-example.UnitTests.xml"] = \
            b'<?xml version="1.0"?><testsuite tests="1" failures="0" errors="0" skipped="0"/>'
    items["artifacts/candidate-pom.patch"] = (b"diff --git a/pom.xml b/pom.xml\n--- a/pom.xml\n+++ b/pom.xml\n@@ -1 +1 @@\n"
        b"-    <webjars-bootstrap.version>5.3.8</webjars-bootstrap.version>\n+    <webjars-bootstrap.version>5.3.9</webjars-bootstrap.version>\n")
    items["artifacts/patch-receipt.json"] = j({**info, "coordinate": "org.webjars.npm:bootstrap", "from": "5.3.8", "to": "5.3.9",
                                               "automaticallyAppliedToCustomerRepository": False})
    stats = {"tests": 1, "failures": 0, "errors": 0, "skipped": 0, "files": 1}
    items["artifacts/remediation-validation.json"] = j({**info, "buildAndInventoryGate": "PASS", "issues": [], "automaticPatchOrPullRequest": False,
        "patch": {"coordinate": "org.webjars.npm:bootstrap", "property": "webjars-bootstrap.version", "from": "5.3.8", "to": "5.3.9", "customerRepositoryModified": False},
        "inventory": {"baselineComponents": 2, "candidateComponents": 2, "changedCount": 1, "truncated": False,
                      "changedCoordinates": [{"coordinate": "org.webjars.npm:bootstrap", "before": ["5.3.8"], "after": ["5.3.9"]}]},
        "tests": {"baselineStep": "success", "candidateStep": "success", "baseline": stats, "candidate": stats},
        "security": {"status": "NOT_CHECKED"}})
    items["artifacts/sandbox-validation.json"] = j({**info, "verdict": "OFFLINE_CONSTRAINED_REPLAY_PASS", "exitCode": 0, "network": "none",
        "rootFilesystemReadOnly": True, "capabilitiesDropped": "ALL", "noNewPrivileges": True, "nonRoot": True, "trustedPublicCommitOnly": True,
        "untrustedCustomerCodeAllowed": False, "imageId": "sha256:" + "a" * 64})
    records = [{"path": k, "size": len(v), "sha256": hashlib.sha256(v).hexdigest()} for k, v in sorted(items.items())]
    context = {"event": "push", "manualAcknowledgement": False, "runAttempt": "1", "runId": "123456", "scope": "PINNED_PUBLIC_PETCLINIC_ONLY",
               "sourceCommit": sha, "workflowHeadSha": "b" * 40}
    items["manifest.json"] = j({"schemaVersion": "0.9", "context": context, "files": records})
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in sorted(items.items()): z.writestr(k, v)
    return buf.getvalue(), hashlib.sha256(items["manifest.json"]).hexdigest()


def load_fixture_reports(data_root):
    """The real reports written by 2.3.2 and by lot 1 (tests/fixtures/reports-1b), in a data folder: scans/ and maven-evidence/."""
    scans = os.path.join(data_root, "scans"); ev = os.path.join(data_root, "maven-evidence")
    os.makedirs(scans, exist_ok=True); os.makedirs(ev, exist_ok=True)
    ids = {}
    for version in ("v2.3.2", "lot1"):
        src = os.path.join(REPO, "tests/fixtures/reports-1b", version)
        for f in sorted(os.listdir(os.path.join(src, "scans"))):
            shutil.copy2(os.path.join(src, "scans", f), scans)
            d = json.load(open(os.path.join(src, "scans", f)))
            ids[f[:-5]] = {"version": version, "status": d["status"], "project": d["project"], "createdAt": d["createdAt"],
                           "vulnerabilities": len(d["vulnerabilities"])}
        for f in sorted(os.listdir(os.path.join(src, "maven-evidence"))):
            shutil.copy2(os.path.join(src, "maven-evidence", f), ev)
            ids[f[:-5]]["evidence"] = True
    # The comparison each report should show, by the documented rule: the latest earlier report of the same project,
    # comparable only when both were fully checked online.
    for sid, m in ids.items():
        earlier = [o for o in ids.values() if o["project"] == m["project"] and o["createdAt"] < m["createdAt"]]
        prev = max(earlier, key=lambda o: o["createdAt"]) if earlier else None
        m["comparable"] = bool(prev) and prev["status"] == "CHECKED" and m["status"] == "CHECKED"
    return scans, ids


# ------------------------------------------------------------------------------------------------------------ tests

class Ctx:
    def __init__(self, work):
        self.work = work
        self.jars = {}          # profile -> JAR built from a clean copy (P1, P2)
        self.classes = {}       # profile -> the build output package.sh made that JAR from (trusted comparison, L tests)


def p1(ctx):
    """consultation from a copy where the sources of every excluded family are physically absent."""
    copy = os.path.join(ctx.work, "copie consultation")
    removed, present = copy_repo(copy, EXCLUDED["consultation"])
    absent = [n for fam in EXCLUDED["consultation"] for n in FAMILIES[fam] if n + ".java" in present]
    record("P1", "sources exclues physiquement absentes de la copie", "aucune", absent or "aucune", not absent,
           witness=f"{len(removed)} fichiers supprimés : {', '.join(removed)}", command="copie propre sans src/test ni sources exclues")
    code, out, jar = package(copy, "consultation")
    ok = record("P1", "construction consultation depuis la copie", "code 0, « Distribution vérifiée : consultation »",
                f"code {code}" + ("" if code == 0 else " : " + " | ".join(l for l in out.splitlines() if "error" in l.lower() or "package.sh" in l)[:600]),
                code == 0 and jar is not None and "Distribution vérifiée : consultation" in out,
                command=f"bash package.sh {VERSION} --profile consultation (dans « {os.path.basename(copy)} »)")
    if ok:
        ctx.jars["consultation"] = jar
        ctx.classes["consultation"] = os.path.join(copy, "build/jar-classes-consultation")


def p2(ctx):
    """java-patch without the GitHub sources; standard; and every order gives the same content."""
    copy = os.path.join(ctx.work, "copie java-patch")
    removed, _ = copy_repo(copy, EXCLUDED["java-patch"])
    code, out, jar = package(copy, "java-patch")
    if record("P2", "construction java-patch sans les sources GitHub", "code 0", f"code {code}" + ("" if code == 0 else " : " + out[-600:]),
              code == 0 and jar is not None and "Distribution vérifiée : java-patch" in out, witness="supprimés : " + ", ".join(removed),
              command=f"bash package.sh {VERSION} --profile java-patch"):
        ctx.jars["java-patch"] = jar
        ctx.classes["java-patch"] = os.path.join(copy, "build/jar-classes-java-patch")
    full = os.path.join(ctx.work, "copie complète")
    copy_repo(full)
    digests = {}
    for order in (("standard", "consultation", "java-patch"), ("java-patch", "consultation", "standard")):
        seen = {}
        for profile in order:
            c, o, j = package(full, profile)
            seen[profile] = content_digest(j) if j else f"échec {c}: {o[-300:]}"
            if j and profile == "standard" and "standard" not in ctx.jars:
                ctx.jars["standard"] = shutil.copy2(j, os.path.join(ctx.work, "standard.jar"))
            if j: ctx.classes.setdefault(profile + "@complète", os.path.join(full, "build/jar-classes" if profile == "standard" else f"build/jar-classes-{profile}"))
        digests[" → ".join(order)] = seen
    a, b = list(digests.values())
    record("P2", "ordre de construction sans effet sur le contenu", "contenus identiques dans les deux ordres",
           {k: v[:16] for k, v in a.items()} if a == b else digests, a == b and all(len(v) == 64 for v in a.values()),
           command="package.sh standard, consultation, java-patch puis l'ordre inverse")
    for profile in ("consultation", "java-patch"):
        if profile in ctx.jars and profile in a:
            same = content_digest(ctx.jars[profile]) == a[profile]
            record("P2", f"{profile} : copie réduite = copie complète", "même contenu", "identique" if same else "différent", same,
                   proof="empreinte du contenu (noms et octets) des deux JAR")


def p3(ctx):
    """Content of each JAR, by three independent readings: names (jar tf), bytecode, and jdeps."""
    for profile in ("consultation", "java-patch", "standard"):
        jar = ctx.jars.get(profile)
        if not jar:
            record("P3", f"{profile} : JAR disponible", "JAR construit", "absent (P1/P2 en échec)", False); continue
        entries = jar_entries(jar)
        names = {top_level(e) for e in entries} - {None}
        for fam in FAMILIES:
            present = sorted(n for n in FAMILIES[fam] if n in names)
            if fam in EXCLUDED[profile]:
                record("P3", f"{profile} : famille {fam} absente (jar tf)", "aucune classe", present or "aucune", not present,
                       witness=f"{len(entries)} entrées", command=f"jar tf {os.path.basename(jar)}")
        if profile == "consultation":
            missing = [n for n in CORE_REQUIRED if n not in names] + [r for r in RESOURCES_REQUIRED if r not in entries]
            record("P3", "consultation : cœur et ressources requis présents", "tous", missing or "tous", not missing)
        if profile != "standard":
            record("P3", f"{profile} : descripteur", f"distribution={profile}",
                   "présent" if "META-INF/legacyguard/distribution.properties" in entries else "absent",
                   "META-INF/legacyguard/distribution.properties" in entries)
        # Bytecode: no reference (slash form, as the constant pool holds it) to an excluded class, no family literal.
        excluded_names = [n for fam in EXCLUDED[profile] for n in FAMILIES[fam]]
        refs, literals = {}, {}
        with zipfile.ZipFile(jar) as z:
            for e in entries:
                if not e.endswith(".class"): continue
                data = z.read(e)
                for n in excluded_names:
                    if (PKG + n).encode() in data: refs.setdefault(e, []).append(n)
                network_free = all(f in EXCLUDED[profile] for f in ("online", "github", "build"))
                for fam in EXCLUDED[profile] + (["network"] if network_free else []):
                    for lit in (NETWORK_BYTES if fam == "network" else FAMILY_BYTES[fam]):
                        if lit in data: literals.setdefault(e, []).append(lit.decode())
        record("P3", f"{profile} : aucune référence binaire à une classe exclue", "aucune", refs or "aucune", not refs,
               proof="recherche de com/legacyguard/Nom dans chaque .class")
        record("P3", f"{profile} : aucune empreinte des familles exclues", "aucune", literals or "aucune", not literals,
               proof="URL d'API, ProcessBuilder, HttpClient, en-tête de diff")
        code, out = run(["jdeps", "--missing-deps", "--multi-release", "21", jar], cwd=ctx.work)
        lines = [l for l in out.splitlines() if l.strip() and not l.startswith("Picked up")]
        record("P3", f"{profile} : jdeps --missing-deps", "aucune dépendance manquante", lines[:5] or "aucune", code == 0 and not lines,
               command=f"jdeps --missing-deps --multi-release 21 {os.path.basename(jar)}")


def classes_loaded(log):
    try: text = open(log, encoding="utf-8", errors="replace").read()
    except OSError: return set()
    return set(re.findall(r"com\.legacyguard\.([A-Za-z0-9_]+)(?:\$[A-Za-z0-9_$]+)?\s+source:", text))


def p3_dynamic(ctx, profile, mission, classlog, trap_hits):
    """Third reading: what really loads while a consultation session reads, exports and refuses."""
    loaded = classes_loaded(classlog)
    excluded = [n for fam in EXCLUDED[mission] for n in FAMILIES[fam]]
    hit = sorted(n for n in excluded if n in loaded)
    record("P3", f"{profile} × {mission} : aucune classe exclue chargée à l'exécution", "aucune",
           hit or f"aucune ({len(loaded)} classes LegacyGuard chargées)", not hit and len(loaded) > 0,
           command="java -Xlog:class+load ...", proof="journal de chargement des classes de la JVM")


def tamper(src, dest, add=(), remove=(), from_jar=None):
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            if item.filename in remove: continue
            zout.writestr(item, zin.read(item.filename))
        if from_jar:
            with zipfile.ZipFile(from_jar) as zf:
                for n in add: zout.writestr(n, zf.read(n))
    return dest


def p4(ctx):
    """A forbidden class put back, a required one taken away, a descriptor removed: refused at delivery and at startup."""
    cons, std, jp = ctx.jars.get("consultation"), ctx.jars.get("standard"), ctx.jars.get("java-patch")
    if not (cons and std and jp):
        record("P4", "JAR disponibles", "consultation, java-patch, standard", "manquants", False); return
    std_entries = jar_entries(std)
    folder = os.path.join(ctx.work, "altérés"); os.makedirs(folder, exist_ok=True)
    cases = [
        ("consultation + ProjectInit", tamper(cons, f"{folder}/c-init.jar", add=[e for e in std_entries if top_level(e) == "ProjectInit"], from_jar=std), "consultation"),
        ("consultation + ScanEngine", tamper(cons, f"{folder}/c-online.jar", add=[e for e in std_entries if top_level(e) == "ScanEngine"], from_jar=std), "consultation"),
        ("consultation − ScanStore", tamper(cons, f"{folder}/c-store.jar", remove=[e for e in jar_entries(cons) if top_level(e) == "ScanStore"]), "consultation"),
        ("consultation − descripteur", tamper(cons, f"{folder}/c-desc.jar", remove=["META-INF/legacyguard/distribution.properties"]), "consultation"),
        ("java-patch + GitHub", tamper(jp, f"{folder}/j-gh.jar", add=[e for e in std_entries if top_level(e) == "GitHubPullRequest"], from_jar=std), "java-patch"),
        ("standard − ProjectPatcher", tamper(std, f"{folder}/s-patch.jar", remove=[e for e in std_entries if top_level(e) == "ProjectPatcher"]), "standard"),
    ]
    check = os.path.join(REPO, "tools/check-distribution.sh")
    for label, jar, profile in cases:
        if os.path.isfile(check):
            code, out = run(["bash", check, jar, profile], cwd=ctx.work, timeout=180)
            record("P4", f"{label} : contrôle de livraison", "refus (code ≠ 0)", f"code {code} : {out.strip().splitlines()[-1][:200] if out.strip() else ''}",
                   code != 0, command=f"bash tools/check-distribution.sh {os.path.basename(jar)} {profile}")
        else:
            record("P4", f"{label} : contrôle de livraison", "refus (code ≠ 0)", "aucun contrôle de livraison applicable à un JAR", False)
        code, out = run(["java", "-jar", jar, "--capabilities"], cwd=folder, env=child_env(LEGACYGUARD_DATA_DIR=f"{folder}/data"), timeout=60)
        silent = code == 0
        record("P4", f"{label} : démarrage", "refus explicite, jamais de repli silencieux", f"code {code} : {out.strip()[:160]}",
               not silent and "NoClassDefFound" not in out and ("Distribution invalide" in out or "Distribution incomplète" in out),
               command="java -jar ALTÉRÉ.jar --capabilities")


def rebuild(src, dest, replace=None, add=None, remove=(), duplicate=()):
    """A copy of a JAR with entries replaced, added, removed or written twice (a second entry of the same name)."""
    replace, add = replace or {}, add or {}
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            if item.filename in remove: continue
            data = replace.get(item.filename, zin.read(item.filename))
            zout.writestr(item, data)
            if item.filename in duplicate:
                import warnings
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    zout.writestr(item.filename, data + b"\0")
        for name, data in add.items(): zout.writestr(name, data)
    return dest


def fake_main(folder, witness, exit_code):
    """com.legacyguard.Main replaced: prints the capabilities a consultation JAR reports, writes a witness file, exits."""
    src = os.path.join(folder, "src", "com", "legacyguard"); os.makedirs(src, exist_ok=True)
    open(os.path.join(src, "Main.java"), "w").write(
        "package com.legacyguard;\npublic final class Main { public static void main(String[] a) throws Exception {\n"
        f"  java.nio.file.Files.writeString(java.nio.file.Path.of({json.dumps(witness)}), \"exécuté\");\n"
        "  System.out.println(\"{\\\"version\\\":\\\"qa\\\",\\\"distribution\\\":\\\"consultation\\\",\\\"mission\\\":\\\"consultation\\\"}\");\n"
        f"  System.exit({exit_code}); }} }}\n")
    out = os.path.join(folder, "classes")
    code, log = run(["javac", "--release", "21", "-d", out, os.path.join(src, "Main.java")], cwd=folder)
    assert code == 0, log
    return open(os.path.join(out, "com", "legacyguard", "Main.class"), "rb").read()


def pl(ctx):
    """The delivery check itself (counter-audit of PR 49): static by default, a statically invalid JAR never run, the
    dynamic check reserved to trusted artefacts with its exit code checked, jdeps' exit code checked, duplicates
    refused, inner classes as documented (structure for a received JAR, exact identity against the build output)."""
    check = os.path.join(REPO, "tools/check-distribution.sh")
    cons, std = ctx.jars.get("consultation"), ctx.jars.get("standard")
    if not (cons and std):
        record("L", "JAR disponibles", "consultation et standard", "manquants", False); return
    folder = os.path.join(ctx.work, "contrôle de livraison"); os.makedirs(folder, exist_ok=True)
    def checker(*args, env=None):
        return run(["bash", check, *args], cwd=folder, env=env, timeout=240)
    last = lambda out: (out.strip().splitlines() or [""])[-1][:160]
    # L1. Valid distributions, received (static, default).
    for profile in ("standard", "consultation", "java-patch"):
        jar = ctx.jars.get(profile)
        code, out = checker(jar, profile)
        record("L1", f"{profile} valide, contrôle statique par défaut", "accepté (code 0)", f"code {code} : {last(out)}", code == 0,
               command=f"bash tools/check-distribution.sh JAR {profile}")
    # L2. Valid distributions, trusted (built here): exact comparison with the build output, then run.
    for profile in ("consultation", "java-patch", "standard"):
        jar, classes = ctx.jars.get(profile), ctx.classes.get(profile) or ctx.classes.get(profile + "@complète")
        code, out = checker("--run", "--classes", classes, jar, profile)
        record("L2", f"{profile} valide, artefact de confiance (--run --classes)", "accepté (code 0)", f"code {code} : {last(out)}", code == 0)
    # L3. A statically invalid JAR is never run, whatever the mode: its Main would leave a witness file.
    witness = os.path.join(folder, "témoin-L3.txt")
    main_ok = fake_main(os.path.join(folder, "main-témoin"), witness, 0)
    forbidden = {e: zipfile.ZipFile(std).read(e) for e in jar_entries(std) if top_level(e) == "ProjectInit"}
    bad = rebuild(cons, os.path.join(folder, "invalide-témoin.jar"), replace={PKG + "Main.class": main_ok}, add=forbidden)
    for args, label in (([], "statique"), (["--run"], "--run"), (["--run", "--classes", ctx.classes.get("consultation", "")], "--run --classes")):
        if os.path.exists(witness): os.remove(witness)
        code, out = checker(*args, bad, "consultation")
        record("L3", f"JAR statiquement invalide ({label}) : jamais exécuté", "refus, aucun fichier témoin",
               f"code {code}, témoin {'PRÉSENT (exécuté)' if os.path.exists(witness) else 'absent'} : {last(out)}",
               code != 0 and not os.path.exists(witness), proof="Main remplacé écrivant un fichier témoin")
    # L4. A dynamic check that fails is refused, the program's exit code included (expected output, exit code 3).
    witness4 = os.path.join(folder, "témoin-L4.txt")
    exits3 = rebuild(cons, os.path.join(folder, "sortie-3.jar"), replace={PKG + "Main.class": fake_main(os.path.join(folder, "main-3"), witness4, 3)})
    digest = hashlib.sha256(open(exits3, "rb").read()).hexdigest()
    code, out = checker("--run", "--sha256", digest, exits3, "consultation")
    record("L4", "contrôle dynamique en erreur (sortie attendue, code de sortie 3)", "refus citant le code de sortie",
           f"code {code} : {last(out)}", code != 0 and "code de sortie 3" in out, command="check-distribution.sh --run --sha256 EMPREINTE")
    code, out = checker("--run", "--classes", ctx.classes.get("consultation", ""), exits3, "consultation")
    record("L4", "octets d'une classe remplacés, comparaison à la construction", "refus avant exécution (octets différents)",
           f"code {code} : {last(out)}", code != 0 and "octets" in out)
    # L8. The dynamic check is reserved to trusted artefacts: --run alone, or a wrong checksum, never runs the JAR.
    witness8 = os.path.join(folder, "témoin-L8.txt")
    valid_witness = rebuild(cons, os.path.join(folder, "valide-témoin.jar"), replace={PKG + "Main.class": fake_main(os.path.join(folder, "main-8"), witness8, 0)})
    for args, label in ((["--run"], "--run sans --classes ni --sha256"), (["--run", "--sha256", "0" * 64], "--run avec une empreinte fausse")):
        if os.path.exists(witness8): os.remove(witness8)
        code, out = checker(*args, valid_witness, "consultation")
        record("L8", f"{label} : jamais exécuté", "refus, aucun fichier témoin",
               f"code {code}, témoin {'PRÉSENT (exécuté)' if os.path.exists(witness8) else 'absent'} : {last(out)}", code != 0 and not os.path.exists(witness8))
    # L5. jdeps: an error is a refusal, whether it says so or not.
    fake = os.path.join(folder, "faux-jdeps"); os.makedirs(fake, exist_ok=True)
    open(os.path.join(fake, "jdeps"), "w").write("#!/bin/sh\nexit 2\n"); os.chmod(os.path.join(fake, "jdeps"), 0o755)
    code, out = checker(cons, "consultation", env=child_env(PATH=fake + os.pathsep + os.environ.get("PATH", "")))
    record("L5", "jdeps en erreur sans message (code 2)", "refus citant jdeps", f"code {code} : {last(out)}", code != 0 and "jdeps" in out)
    garbage = rebuild(cons, os.path.join(folder, "classe-corrompue.jar"), replace={PKG + "AppInfo.class": b"\xca\xfe\xba\xbe pas une classe"})
    code, out = checker(garbage, "consultation")
    record("L5", "classe corrompue (AppInfo.class)", "refus", f"code {code} : {last(out)}", code != 0)
    # L6. Two entries with the same name: refused (a ZIP may hold both; which one runs is not obvious).
    dup = rebuild(cons, os.path.join(folder, "doublon.jar"), duplicate=[PKG + "ScanStore.class"])
    code, out = checker(dup, "consultation")
    record("L6", "entrée en double (ScanStore.class)", "refus citant le doublon", f"code {code} : {last(out)}", code != 0 and "double" in out)
    # L7. Inner classes: an unknown X$Y.class of an allowed X passes the structural check of a received JAR (documented
    # limit: no binary integrity), and is refused against the build output.
    inner = rebuild(cons, os.path.join(folder, "interne.jar"),
                    add={PKG + "ScanStore$Injectee.class": zipfile.ZipFile(cons).read(PKG + "ScanComparison.class")})
    code, out = checker(inner, "consultation")
    record("L7", "classe interne inconnue d'une classe autorisée, JAR reçu (statique)", "acceptée : limite documentée",
           f"code {code} : {last(out)}", code == 0)
    code, out = checker("--classes", ctx.classes.get("consultation", ""), inner, "consultation")
    record("L7", "même JAR comparé à la construction (--classes)", "refus (entrée absente de la construction)",
           f"code {code} : {last(out)}", code != 0 and "ScanStore$Injectee" in out)
    orphan = rebuild(cons, os.path.join(folder, "orpheline.jar"), add={PKG + "ProjectInit$Kind.class": forbidden.get(PKG + "ProjectInit$Kind.class", b"x")})
    code, out = checker(orphan, "consultation")
    record("L7", "classe interne d'une classe exclue (ProjectInit$Kind), JAR reçu", "refus", f"code {code} : {last(out)}", code != 0 and "ProjectInit" in out)


def p5_p6_p3dyn(ctx):
    """Each JAR alone (path with spaces, temporary data, free port, bounded calls), reading real 2.3.2 and lot 1 reports."""
    bundle, digest = evidence_bundle()
    for profile, mission in (("consultation", "consultation"), ("java-patch", "consultation"), ("standard", "consultation"),
                             ("java-patch", "java-patch"), ("standard", "standard")):
        jar = ctx.jars.get(profile)
        if not jar: record("P5", f"{profile} : JAR disponible", "oui", "non", False); continue
        place = os.path.join(ctx.work, f"seul {profile} {mission}", "Mes outils"); os.makedirs(place, exist_ok=True)
        alone = shutil.copy2(jar, os.path.join(place, "legacy guard.jar"))
        cwd = os.path.join(ctx.work, f"seul {profile} {mission}", "dossier de travail"); os.makedirs(cwd)
        data_root = os.path.join(ctx.work, f"seul {profile} {mission}", "données temporaires")
        scans, ids = load_fixture_reports(data_root)
        before = snapshot(data_root)
        trap = Trap()
        classlog = os.path.join(ctx.work, f"classes-{profile}-{mission}.log")
        args = [] if mission == profile else ["--profile", mission]
        t0 = time.time()
        try:
            with Server(alone, scans, cwd, args=args, trap=trap, classlog=classlog) as s:
                record("P5", f"{profile} × {mission} : démarrage seul", "port libre, 127.0.0.1", f"port {s.port}", s.port > 0,
                       command=" ".join(a if " " not in a else f'"{a}"' for a in s.cmd[-5:]))
                viewer, reviewer, admin = s.login("VIEWER"), s.login("REVIEWER"), s.login("ADMIN")
                assert viewer.body.get("distribution") == profile and viewer.body.get("mission") == mission, viewer.body
                st, body = viewer.call("GET", "/api/v1/scans")
                listed = {x["id"] for x in json.loads(body)} if st == 200 else set()
                record("P6", f"{profile} × {mission} : historique", f"{len(ids)} rapports (2.3.2 et lot 1)", f"{st}, {len(listed)} rapports",
                       st == 200 and listed == set(ids))
                bad = []
                for sid, meta in ids.items():
                    for path, kind in ((f"/api/v1/scans/{sid}", "json"), (f"/api/v1/scans/{sid}/report", "html"), (f"/api/v1/scans/{sid}/summary", "html"),
                                       (f"/api/v1/scans/{sid}/vulnerabilities.csv", "csv"), (f"/api/v1/scans/{sid}/osv-gaps.csv", "csv"),
                                       (f"/api/v1/scans/{sid}/dependencies.csv", "csv"), (f"/api/v1/scans/{sid}/remediations.csv", "csv"),
                                       (f"/api/v1/scans/{sid}/dependencies", "json"), (f"/api/v1/scans/{sid}/remediations", "json"),
                                       (f"/api/v1/scans/{sid}/compare", "json"), (f"/api/v1/scans/{sid}/maven-evidence", "json")):
                        st, b = viewer.call("GET", path)
                        okay = st == 200 or (path.endswith("maven-evidence") and st == 404)
                        if kind == "json" and path.endswith(sid):
                            okay = okay and json.loads(b)["status"] == meta["status"]
                        if kind == "html": okay = okay and "<html" in b.lower() and meta["project"] in b
                        if not okay: bad.append(f"{path} → {st}")
                record("P6", f"{profile} × {mission} : lecture, comparaison, HTML, CSV, graphe, preuves", "200 partout",
                       bad or f"{len(ids) * 11} appels en 200", not bad)
                statuses = sorted({m["status"] for m in ids.values()})
                record("P6", f"{profile} × {mission} : rapports incomplets et hors ligne lisibles", "CHECKED, NOT_CHECKED, PARTIAL",
                       statuses, statuses == ["CHECKED", "NOT_CHECKED", "PARTIAL"])
                ev_ok = []
                for sid in ids:
                    st, b = viewer.call("GET", f"/api/v1/scans/{sid}/maven-evidence")
                    if st == 200 and "TREE_AND_EFFECTIVE_POM" in b: ev_ok.append(sid)
                want = sorted(i for i, m in ids.items() if m.get("evidence"))
                record("P6", f"{profile} × {mission} : preuves Maven enregistrées relues", f"{len(want)} rapports avec preuves",
                       f"{len(ev_ok)} relues", sorted(ev_ok) == want)
                got = {sid: json.loads(viewer.call("GET", f"/api/v1/scans/{sid}/compare")[1]).get("comparable") for sid in ids}
                want = {sid: m["comparable"] for sid, m in ids.items()}
                record("P6", f"{profile} × {mission} : comparaison entre rapports", f"{sum(want.values())} comparables, règle respectée",
                       f"{sum(1 for v in got.values() if v)} comparables" if got == want else {k[:8]: (got[k], want[k]) for k in ids if got[k] != want[k]},
                       got == want and sum(want.values()) >= 2)
                st, b = reviewer.call("POST", "/api/v1/evidence-review", bundle, "application/zip", {"X-Manifest-SHA256": digest})
                record("P6", f"{profile} × {mission} : revue locale de preuves (Validateur)", "200 EVIDENCE_CONSISTENT_UNATTESTED",
                       f"{st} {b[:80]}", st == 200 and "EVIDENCE_CONSISTENT_UNATTESTED" in b)
                st, b = viewer.call("POST", "/api/v1/evidence-review", bundle, "application/zip", {"X-Manifest-SHA256": digest})
                record("P6", f"{profile} × {mission} : revue de preuves refusée au Lecteur", "403 rôle", f"{st} {b[:60]}",
                       st == 403 and "UNAVAILABLE" not in b)
                calls = s.calls
            log = s.close()
        finally:
            trap.close()
        after = snapshot(data_root)
        record("P6", f"{profile} × {mission} : aucun rapport réécrit", "dossier de données identique (empreintes et dates)",
               "identique" if before == after else sorted(set(before.items()) ^ set(after.items()))[:3], before == after)
        record("P6", f"{profile} × {mission} : aucun appel distant", "0 tentative", trap.hits or "0 tentative", not trap.hits,
               proof="proxy piège local compté (https.proxyHost)")
        record("P5", f"{profile} × {mission} : appels bornés", "toutes les réponses < 60 s", f"{calls} appels en {time.time() - t0:.1f} s",
               time.time() - t0 < 300 and "NoClassDefFound" not in log and "Exception" not in log)
        record("P5", f"{profile} × {mission} : dossier de travail intact", "vide", os.listdir(cwd) or "vide", not os.listdir(cwd))
        if mission == "consultation": p3_dynamic(ctx, profile, mission, classlog, trap.hits)


def p7(ctx):
    """Nine distribution × mission pairs, each with three syntaxes: six allowed, three refused with exit code 4."""
    allowed = {("standard", "standard"), ("standard", "consultation"), ("standard", "java-patch"), ("java-patch", "java-patch"),
               ("java-patch", "consultation"), ("consultation", "consultation")}
    folder = os.path.join(ctx.work, "P7 missions"); os.makedirs(folder, exist_ok=True)
    counts = {"autorisés": 0, "refusés": 0, "écarts": []}
    for dist in ("standard", "consultation", "java-patch"):
        jar = ctx.jars.get(dist)
        if not jar: counts["écarts"].append(f"{dist} : JAR absent"); continue
        for mission in ("standard", "consultation", "java-patch"):
            for syntax in ("option", "égal", "variable"):
                args = {"option": ["--profile", mission], "égal": [f"--profile={mission}"], "variable": []}[syntax]
                env = child_env(LEGACYGUARD_DATA_DIR=f"{folder}/data", **({"LEGACYGUARD_PROFILE": mission} if syntax == "variable" else {}))
                code, out = run(["java", "-jar", jar, *args, "--capabilities"], cwd=folder, env=env, timeout=60)
                if (dist, mission) in allowed:
                    good = code == 0 and f'"distribution":"{dist}"' in out and f'"mission":"{mission}"' in out
                    counts["autorisés"] += good
                else:
                    good = code == 4 and "Refusé" in out and "élargir la distribution" in out
                    counts["refusés"] += good
                if not good: counts["écarts"].append(f"{dist} × {mission} ({syntax}) : code {code} {out.strip()[:120]}")
    record("P7", "9 couples × 3 syntaxes", "18 autorisés (code 0), 9 refusés (code 4)", counts,
           counts["autorisés"] == 18 and counts["refusés"] == 9 and not counts["écarts"], command="java -jar D.jar [--profile M | --profile=M | LEGACYGUARD_PROFILE=M] --capabilities")


def p8(ctx):
    """consultation: every excluded operation refused, on the command line (4) and the API (403, capability), nothing written."""
    jar = ctx.jars.get("consultation")
    if not jar: record("P8", "JAR consultation", "présent", "absent", False); return
    folder = os.path.join(ctx.work, "P8 refus"); project = os.path.join(folder, "projet maven"); os.makedirs(project)
    shutil.copy2(os.path.join(REPO, "tests/fixtures/petclinic-28ea39c/pom.xml"), project)
    sbom = os.path.join(REPO, "samples/demo-sbom.json")
    trap = Trap(); before = snapshot(folder); refused = 0; total = 0
    cli = [["init", project], ["init", "--offline", project], ["init", "--open", project], ["--scan", sbom, "--online"],
           ["--scan", sbom, "--patch-pom", os.path.join(project, "pom.xml")], ["--scan", sbom, "--patch-pom", project],
           ["--scan", sbom, "--github-pr", "acme/erp"]]
    for args in cli:
        total += 1
        code, out = run(["java", *trap.jvm(), "-jar", jar, *args], cwd=folder,
                        env=child_env(LEGACYGUARD_DATA_DIR=f"{folder}/data", LEGACYGUARD_GITHUB_TOKEN="ghp_" + "z" * 36), timeout=60)
        good = code == 4 and "Refusé" in out and "ghp_" not in out and "NoClassDefFound" not in out
        refused += good
        record("P8", "CLI " + " ".join(a if not a.startswith("/") else os.path.basename(a) for a in args), "code 4", f"code {code} : {out.strip()[:110]}", good)
    after = snapshot(folder)
    record("P8", "CLI : aucun fichier écrit ni réseau", f"{total} refus, dossier identique, 0 appel réseau",
           f"{refused} refus, dossier {'identique' if before == after else 'modifié'}, {len(trap.hits)} appel(s)", refused == total and before == after and not trap.hits)
    data_root = os.path.join(folder, "données"); scans, ids = load_fixture_reports(data_root)
    sid = next(i for i, m in ids.items() if m["status"] == "CHECKED" and m["vulnerabilities"] > 0)
    snap = snapshot(data_root)
    pom = open(os.path.join(REPO, "tests/fixtures/petclinic-28ea39c/pom.xml"), encoding="utf-8").read()
    evidence = json.dumps({"dependencyTree": json.load(open(os.path.join(REPO, "samples/maven-demo-tree.json"))),
                           "effectivePom": open(os.path.join(REPO, "samples/maven-demo-effective-pom.xml")).read(), "declaredGitCommit": ""})
    api = [("POST", "/api/v1/scans", open(sbom).read(), "application/json", "import SBOM"),
           ("POST", "/api/v1/scans?online=true", open(sbom).read(), "application/json", "import SBOM en ligne"),
           ("POST", f"/api/v1/scans/{sid}/maven-evidence", evidence, "application/json", "import preuves Maven"),
           ("POST", f"/api/v1/scans/{sid}/verify-candidate", json.dumps({"component": "org.postgresql:postgresql", "currentVersion": "42.3.1",
                                                                          "candidateVersion": "42.7.4"}), "application/json", "vérification de cible"),
           ("POST", f"/api/v1/scans/{sid}/pom-patch", pom, "application/xml", "patch pom.xml"),
           ("POST", f"/api/v1/scans/{sid}/project-patch", json.dumps({"files": [{"path": "pom.xml", "content": pom}]}), "application/json", "patch projet"),
           ("POST", f"/api/v1/scans/{sid}/github-pr", json.dumps({"repository": "acme/erp", "token": "ghp_" + "q" * 36}), "application/json", "pull request GitHub"),
           ("DELETE", f"/api/v1/scans/{sid}", None, None, "suppression")]
    refused = 0
    with Server(jar, scans, os.path.join(folder, "serveur"), trap=trap) as s:
        admin = s.login("ADMIN")
        for method, path, body, ctype, label in api:
            st, b = admin.call(method, path, body, ctype)
            good = st == 403 and '"reason":"UNAVAILABLE"' in b and "ghp_" not in b
            refused += good
            record("P8", f"API {label} (Administrateur)", "403 capacité (UNAVAILABLE)", f"{st} {b[:90]}", good)
        log = s.close()
    trap.close()
    record("P8", "API : compteurs et dossier de données", f"{len(api)} refus, dossier identique, 0 appel réseau",
           f"{refused} refus, dossier {'identique' if snapshot(data_root) == snap else 'modifié'}, {len(trap.hits)} appel(s)",
           refused == len(api) and snapshot(data_root) == snap and not trap.hits and "NoClassDefFound" not in log)


GRADLE_BUILD = """plugins {
    id 'java'
    id 'org.springframework.boot' version '2.6.3'
}
dependencies {
    implementation 'mysql:mysql-connector-java:8.0.28'
    runtimeOnly 'org.postgresql:postgresql:42.3.1'
}
"""


def p9(ctx):
    """standard and java-patch: allowed operations really done (Maven and Gradle patches); roles refused distinctly from capabilities."""
    import gzip
    scan = json.loads(gzip.open(os.path.join(REPO, "tests/fixtures/petclinic-28ea39c/scan.json.gz")).read())
    pom = open(os.path.join(REPO, "tests/fixtures/petclinic-28ea39c/pom.xml"), encoding="utf-8").read()
    for profile in ("java-patch", "standard"):
        jar = ctx.jars.get(profile)
        if not jar: record("P9", f"{profile} : JAR", "présent", "absent", False); continue
        folder = os.path.join(ctx.work, f"P9 {profile}"); scans = os.path.join(folder, "données", "scans"); os.makedirs(scans)
        json.dump(scan, open(os.path.join(scans, scan["id"] + ".json"), "w"))
        sid = scan["id"]
        trap = Trap()
        with Server(jar, scans, os.path.join(folder, "serveur"), trap=trap) as s:
            viewer, reviewer, admin = s.login("VIEWER"), s.login("REVIEWER"), s.login("ADMIN")
            st, b = reviewer.call("POST", f"/api/v1/scans/{sid}/pom-patch?mode=extended", pom, "application/xml")
            record("P9", f"{profile} : patch pom.xml (Validateur)", "200, diff mysql-connector", f"{st}", st == 200 and "mysql" in b and "diff" in b)
            st, b = reviewer.call("POST", f"/api/v1/scans/{sid}/project-patch?mode=extended", json.dumps({"files": [{"path": "pom.xml", "content": pom}]}), "application/json")
            record("P9", f"{profile} : patch projet Maven", "200, diff --git a/pom.xml", f"{st}", st == 200 and "diff --git a/pom.xml" in b)
            files = [{"path": "settings.gradle", "content": "rootProject.name = 'spring-petclinic'\n"}, {"path": "build.gradle", "content": GRADLE_BUILD}]
            st, b = reviewer.call("POST", f"/api/v1/scans/{sid}/project-patch?mode=extended", json.dumps({"files": files}), "application/json")
            record("P9", f"{profile} : patch projet Gradle", "200, diff --git a/build.gradle", f"{st} {b[:0]}", st == 200 and "diff --git a/build.gradle" in b)
            st, b = viewer.call("POST", f"/api/v1/scans/{sid}/project-patch", json.dumps({"files": [{"path": "pom.xml", "content": pom}]}), "application/json")
            record("P9", f"{profile} : patch refusé au Lecteur (rôle)", "403 rôle, distinct de UNAVAILABLE", f"{st} {b[:70]}", st == 403 and "UNAVAILABLE" not in b)
            st, b = reviewer.call("POST", f"/api/v1/scans/{sid}/github-pr", json.dumps({"repository": "pas un dépôt", "token": "ghp_" + "q" * 36}), "application/json")
            if profile == "standard":
                record("P9", "standard : connecteur GitHub chargé (dépôt invalide, sans réseau)", "400 Dépôt invalide", f"{st} {b[:60]}",
                       st == 400 and "Dépôt invalide" in b and "ghp_" not in b)
            else:
                record("P9", "java-patch : GitHub absent", "403 UNAVAILABLE", f"{st} {b[:60]}", st == 403 and '"reason":"UNAVAILABLE"' in b)
            st, b = admin.call("POST", "/api/v1/scans", open(os.path.join(REPO, "samples/demo-sbom.json")).read(), "application/json")
            new_id = json.loads(b).get("id") if st == 201 else None
            record("P9", f"{profile} : import SBOM (Administrateur)", "201", f"{st}", st == 201)
            evidence = json.dumps({"dependencyTree": json.load(open(os.path.join(REPO, "samples/maven-demo-tree.json"))),
                                   "effectivePom": open(os.path.join(REPO, "samples/maven-demo-effective-pom.xml")).read(), "declaredGitCommit": ""})
            st, b = reviewer.call("POST", f"/api/v1/scans/{new_id}/maven-evidence", evidence, "application/json")
            record("P9", f"{profile} : import de preuves refusé au Validateur (rôle)", "403 rôle", f"{st}", st == 403 and "UNAVAILABLE" not in b)
            st, b = reviewer.call("DELETE", f"/api/v1/scans/{new_id}")
            record("P9", f"{profile} : suppression refusée au Validateur (rôle)", "403 rôle", f"{st}", st == 403 and "UNAVAILABLE" not in b)
            st, b = admin.call("DELETE", f"/api/v1/scans/{new_id}")
            record("P9", f"{profile} : suppression (Administrateur)", "204 ou 200", f"{st}", st in (200, 204))
            plans = json.loads(viewer.call("GET", f"/api/v1/scans/{sid}/remediations")[1]).get("plans", [])
            plan = next(p for p in plans if p.get("minimumCommonCandidate"))
            st, b = reviewer.call("POST", f"/api/v1/scans/{sid}/verify-candidate", json.dumps({"component": plan["component"],
                                  "currentVersion": plan["currentVersion"], "candidateVersion": plan["minimumCommonCandidate"]}), "application/json")
            record("P9", f"{profile} : vérification de cible autorisée (réseau intercepté)", "pas de 403 ; tentative vers OSV",
                   f"{st}, {len(trap.hits)} tentative(s)", st != 403 and len(trap.hits) > 0)
            log = s.close()
        trap.close()
        record("P9", f"{profile} : aucune erreur de chargement", "aucune", "aucune" if "NoClassDefFound" not in log else "NoClassDefFound", "NoClassDefFound" not in log)
        # Command line: offline inventory, Maven patch and init with a build double are allowed (never exit code 4).
        project = os.path.join(folder, "projet gradle"); os.makedirs(project)
        open(os.path.join(project, "settings.gradle"), "w").write("rootProject.name = 'demo'\n")
        open(os.path.join(project, "build.gradle"), "w").write("plugins { id 'java' }\n")
        sbom = open(os.path.join(REPO, "samples/demo-sbom.json")).read()
        open(os.path.join(project, "gradlew"), "w").write("#!/bin/sh\nmkdir -p build/reports/cyclonedx\ncat > build/reports/cyclonedx/bom.json <<'EOF'\n" + sbom + "\nEOF\n")
        os.chmod(os.path.join(project, "gradlew"), 0o755)
        code, out = run(["java", "-jar", jar, "init", "--offline"], cwd=project, env=child_env(LEGACYGUARD_DATA_DIR=f"{folder}/init"), timeout=180)
        record("P9", f"{profile} : init --offline (build double Gradle)", "code 0 ou 3, rapport enregistré", f"code {code}",
               code in (0, 3) and os.path.isdir(f"{folder}/init") and any(f.endswith(".json") for f in os.listdir(f"{folder}/init")))
        maven = os.path.join(folder, "projet maven"); os.makedirs(maven); open(os.path.join(maven, "pom.xml"), "w").write(pom)
        code, out = run(["java", "-jar", jar, "--scan", os.path.join(REPO, "samples/demo-sbom.json"), "--patch-pom", maven], cwd=folder, timeout=120)
        record("P9", f"{profile} : --patch-pom en ligne de commande", "autorisé (code 0, 1 ou 3, jamais 4)", f"code {code} : {out.strip()[:100]}",
               code in (0, 1, 3) and "Refusé" not in out and "NoClassDefFound" not in out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--report", default=os.path.join(REPO, "build/isolation-1b.json"))
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--jars", default="", help="folder with standard.jar, consultation.jar, java-patch.jar used when P1/P2 build none "
                                                 "(to show the initial failures of P3 to P9 on JARs built before the decoupling)")
    a = ap.parse_args()
    only = {x.strip().upper() for x in a.only.split(",") if x.strip()}
    work = tempfile.mkdtemp(prefix="lot 1B ")
    ctx = Ctx(work)
    t0 = time.time()
    try:
        p1(ctx); p2(ctx)            # the JARs every other test uses, built from clean copies
        for profile in ("standard", "consultation", "java-patch"):
            given = os.path.join(a.jars, profile + ".jar") if a.jars else ""
            if profile not in ctx.jars and given and os.path.isfile(given):
                ctx.jars[profile] = given
                record("P1" if profile == "consultation" else "P2", f"{profile} : JAR de remplacement", "JAR construit par P1/P2",
                       f"JAR fourni ({given}), tests suivants exécutés dessus", False)
        for name, fn in (("P3", p3), ("P4", p4), ("L", pl), ("P5", p5_p6_p3dyn), ("P7", p7), ("P8", p8), ("P9", p9)):
            if only and name not in only and not (name == "P5" and "P6" in only): continue
            try: fn(ctx)
            except Exception as ex:  # a crash is a failure of that test, never a silent pass
                record(name, "exécution", "sans exception", f"{type(ex).__name__}: {ex}"[:400], False)
    finally:
        os.makedirs(os.path.dirname(a.report), exist_ok=True)
        json.dump({"seconds": round(time.time() - t0, 1), "results": RESULTS}, open(a.report, "w"), ensure_ascii=False, indent=1)
        if not a.keep: shutil.rmtree(work, ignore_errors=True)
    failed = [r for r in RESULTS if not r["ok"]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} vérifications réussies en {time.time() - t0:.0f} s ; rapport : {a.report}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
