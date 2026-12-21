#!/usr/bin/env python3
"""3.0, lot 1B, P10: the interface in a real browser, for the six allowed distribution × mission pairs and the three
local roles (18 combinations), then a busy port and its suggested relaunch, then init --open.

What each combination must show is written here from the contract (capabilities of the profile, minimum role of each
operation), independently of the server's own decision table: a button shown, enabled or hidden by mistake fails.
Needs Python Playwright and a Chrome or Chromium (LG_CHROME, else /usr/bin/google-chrome, else Playwright's own).

Usage: python3 tests/browser_1b.py [--jars DIR] [--report build/browser-1b.json]
  DIR holds standard.jar, consultation.jar and java-patch.jar; without it they are built from a clean copy.
"""
import argparse, json, os, re, shutil, socket, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import isolation_1b as iso  # noqa: E402  (same helpers: clean copies, servers, fixtures, records)

from playwright.sync_api import sync_playwright  # noqa: E402

CAPS = {
    "standard": {"REPORT_READ", "REPORT_EXPORT", "SBOM_INVENTORY", "EVIDENCE_REVIEW", "REPORT_WRITE", "REPORT_DELETE",
                 "PROJECT_BUILD", "ANALYSIS_ONLINE", "PATCH_GENERATE", "GITHUB_PR"},
    "consultation": {"REPORT_READ", "REPORT_EXPORT", "SBOM_INVENTORY", "EVIDENCE_REVIEW"},
}
CAPS["java-patch"] = CAPS["standard"] - {"GITHUB_PR"}
USES = {"SBOM_IMPORT": ("ADMIN", {"SBOM_INVENTORY", "REPORT_WRITE"}), "EVIDENCE_REVIEW": ("REVIEWER", {"EVIDENCE_REVIEW"}),
        "TARGET_VERIFY": ("REVIEWER", {"ANALYSIS_ONLINE"}), "PATCH_PROJECT": ("REVIEWER", {"PATCH_GENERATE"}),
        "GITHUB_PR": ("REVIEWER", {"PATCH_GENERATE", "GITHUB_PR"}), "REPORT_DELETE": ("ADMIN", {"REPORT_DELETE"})}
RANK = {"VIEWER": 0, "REVIEWER": 1, "ADMIN": 2}
LABEL = {"VIEWER": "Lecteur", "REVIEWER": "Validateur", "ADMIN": "Administrateur"}
PAIRS = [("standard", "standard"), ("standard", "java-patch"), ("standard", "consultation"),
         ("java-patch", "java-patch"), ("java-patch", "consultation"), ("consultation", "consultation")]
REPORT = "7908a88e-91d6-4b54-b362-4278c52f9116"   # lot 1 report, legacy-payment-api, 23 advisories, checked online


def expected(mission, role):
    """For each operation: 'allowed', 'role' (shown, disabled) or 'absent' (hidden or disabled, never usable)."""
    out = {}
    for op, (minimum, uses) in USES.items():
        if not uses <= CAPS[mission]: out[op] = "absent"
        elif RANK[role] < RANK[minimum]: out[op] = "role"
        else: out[op] = "allowed"
    return out


def chrome():
    for path in (os.environ.get("LG_CHROME", ""), "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"):
        if path and os.path.isfile(path): return path
    return None


def login(page, base, codes, role):
    page.goto(base + "/", wait_until="domcontentloaded")
    page.wait_for_selector("#local-login-overlay select[name=role]", timeout=20000)
    page.select_option("#local-login-overlay select[name=role]", role)
    page.fill("#local-login-overlay input[name=code]", codes[{"VIEWER": "LECTEUR", "REVIEWER": "VALIDATEUR", "ADMIN": "ADMIN"}[role]])
    page.click("#local-login-overlay button[type=submit]")
    page.wait_for_selector("#local-login-overlay", state="detached", timeout=20000)


def state(page, selector):
    """Absent from the page, hidden, disabled or enabled: what a person can see and do."""
    return page.evaluate("""sel => { const els = [...document.querySelectorAll(sel)];
        if (!els.length) return 'none';
        const shown = els.filter(e => !e.closest('[hidden]') && e.offsetParent !== null || e.closest('details'));
        if (els.every(e => e.closest('[hidden]'))) return 'hidden';
        return els.every(e => e.disabled) ? 'disabled' : (els.some(e => e.disabled) ? 'mixed' : 'enabled'); }""", selector)


def combination(ctx, browser, dist, mission, role):
    jar = ctx.jars[dist]
    name = f"{dist} × {mission} × {LABEL[role]}"
    root = os.path.join(ctx.work, f"P10 {dist} {mission} {role}")
    scans, ids = iso.load_fixture_reports(os.path.join(root, "données"))
    trap = iso.Trap()
    args = [] if dist == mission else ["--profile", mission]
    with iso.Server(jar, scans, os.path.join(root, "travail"), args=args, trap=trap) as s:
        page = browser.new_page()
        errors, failed = [], []
        # Failed requests are judged on their address below; the console only repeats them without it.
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" and not m.text.startswith("Failed to load resource") else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("response", lambda r: failed.append(f"{r.status} {r.url}") if r.status >= 400 else None)
        login(page, s.base, s.codes, role)
        page.wait_for_selector(f'[data-open="{REPORT}"]', timeout=20000)
        label = page.text_content("#access-role-label")
        want_label = LABEL[role] + (f" · distribution {dist}" if dist != "standard" else "") + (f" · mission {mission}" if mission != dist else "")
        iso.record("P10", f"{name} : étiquette", want_label, label, label == want_label)
        page.click(f'[data-open="{REPORT}"]')
        page.wait_for_selector("#delete-scan", timeout=20000)
        # The remediation worksheet (target checks) arrives after the report: wait for it, then for the page to settle.
        page.wait_for_selector(".verify-candidate", state="attached", timeout=20000)
        page.wait_for_timeout(500)
        exp = expected(mission, role)
        seen = {
            "SBOM_IMPORT": state(page, "#top-new"),
            "EVIDENCE_REVIEW": state(page, ".evidence-import-button"),
            "REPORT_DELETE": state(page, "#delete-scan"),
            "TARGET_VERIFY": state(page, ".verify-candidate"),
            "PATCH_PROJECT": state(page, ".pom-patch") if state(page, ".pom-patch") == "hidden" else state(page, ".pom-patch-run"),
            "GITHUB_PR": state(page, ".github-pr") if state(page, ".github-pr") == "hidden" else state(page, ".gh-pr-run"),
        }
        wrong = {}
        for op, want in exp.items():
            got = seen[op]
            # allowed: usable; role: visible but disabled (with its reason); absent: hidden, or disabled where the
            # control is shared by the whole page (import, evidence review, deletion).
            # absent: never usable; the patch and GitHub sections are not shown at all (hidden or not rendered).
            ok = (want == "allowed" and got == "enabled") or (want == "role" and got == "disabled") \
                or (want == "absent" and (got in ("hidden", "none") if op in ("PATCH_PROJECT", "GITHUB_PR") else got in ("hidden", "disabled", "none")))
            if not ok: wrong[op] = f"attendu {want}, vu {got}"
        iso.record("P10", f"{name} : commandes", "conformes au contrat (6 opérations)", wrong or seen, not wrong)
        body = page.text_content("#detail-panel") or ""
        iso.record("P10", f"{name} : rapport lot 1 affiché", "legacy-payment-api, 23 avis", "affiché" if "legacy-payment-api" in body else body[:120],
                   "legacy-payment-api" in body)
        # A refusal the person can trigger is never an error: the only 4xx are the session probe before login.
        # Expected by design: the session probe before login (401) and a report without Maven evidence (404).
        failed = [f for f in failed if not f.endswith("/api/v1/session") and not (f.startswith("404 ") and f.endswith("/maven-evidence"))]
        iso.record("P10", f"{name} : aucune erreur", "console et réseau sans erreur", (errors + failed)[:3] or "aucune", not errors and not failed)
        page.close()
        log = s.close()
    trap.close()
    problems = [l for l in log.splitlines() if "Exception" in l or "Request failure" in l]
    iso.record("P10", f"{name} : aucun appel distant, journal serveur sans erreur", "0 appel, 0 erreur", (trap.hits + problems)[:3] or "0 appel, 0 erreur",
               not trap.hits and not problems)


def busy_port_and_relaunch(ctx, browser):
    """standard JAR, consultation mission, on a busy port: the suggested commands keep the mission, and one of them works."""
    jar = ctx.jars["standard"]
    root = os.path.join(ctx.work, "P10 port occupé")
    scans, _ = iso.load_fixture_reports(os.path.join(root, "données"))
    busy = socket.socket(); busy.bind(("127.0.0.1", 0)); busy.listen(1); port = busy.getsockname()[1]
    code, out = iso.run(["java", "-jar", jar, "--profile", "consultation", "--server", str(port)], cwd=root,
                        env=iso.child_env(LEGACYGUARD_DATA_DIR=scans), timeout=60)
    busy.close()
    suggested = [l.strip() for l in out.splitlines() if l.strip().startswith("java ")]
    iso.record("P10", "port occupé : refus et commandes proposées", "code 1, 2 commandes avec --profile consultation",
               f"code {code}, {suggested}", code == 1 and len(suggested) == 2 and all("--profile consultation --server" in c for c in suggested))
    if not suggested: return
    proc = subprocess.Popen(["bash", "-c", "exec " + suggested[-1]], cwd=root, env=iso.child_env(LEGACYGUARD_DATA_DIR=scans),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        log = []
        for _ in range(200):
            line = proc.stdout.readline(); log.append(line)
            m = re.search(r"démarré : (http://127\.0\.0\.1:\d+)", line)
            if m: break
        codes = dict(re.findall(r"(LECTEUR|VALIDATEUR|ADMIN) : (\S+)", "".join(log)))
        page = browser.new_page()
        login(page, m.group(1), codes, "ADMIN")
        label = page.text_content("#access-role-label")
        disabled = page.evaluate("document.getElementById('top-new').disabled")
        iso.record("P10", "relance exécutée dans le navigateur", "Administrateur · mission consultation, import désactivé",
                   f"{label}, import désactivé={disabled}", label == "Administrateur · mission consultation" and disabled)
        page.close()
    finally:
        proc.terminate(); proc.communicate(timeout=20)


def init_open(ctx, browser):
    """java-patch: init --open on a Gradle project with a build double; the address printed opens the report of that run."""
    jar = ctx.jars["java-patch"]
    root = os.path.join(ctx.work, "P10 init open"); project = os.path.join(root, "projet gradle"); os.makedirs(project)
    open(os.path.join(project, "settings.gradle"), "w").write("rootProject.name = 'demo'\n")
    open(os.path.join(project, "build.gradle"), "w").write("plugins { id 'java' }\n")
    sbom = open(os.path.join(iso.REPO, "samples/demo-sbom.json")).read()
    open(os.path.join(project, "gradlew"), "w").write("#!/bin/sh\nmkdir -p build/reports/cyclonedx\ncat > build/reports/cyclonedx/bom.json <<'EOF'\n" + sbom + "\nEOF\n")
    os.chmod(os.path.join(project, "gradlew"), 0o755)
    data = os.path.join(root, "données")
    proc = subprocess.Popen(["java", "-jar", jar, "init", "--offline", "--open"], cwd=project, env=iso.child_env(LEGACYGUARD_DATA_DIR=data),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        log = []; url = None; deadline = time.time() + 180
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line: break
            log.append(line)
            m = re.search(r"(?:Ouvrez|ouvrez) (http://127\.0\.0\.1:\d+/)", line)
            if m: url = m.group(1); break
        text = "".join(log)
        codes = dict(re.findall(r"(LECTEUR|VALIDATEUR|ADMIN) : (\S+)", text))
        iso.record("P10", "init --open : adresse et codes affichés", "adresse locale sans code, codes en console", url or text[-300:],
                   bool(url) and "?" not in url and len(codes) == 3)
        if not url: return
        page = browser.new_page()
        login(page, url.rstrip("/"), codes, "REVIEWER")
        page.wait_for_selector("#delete-scan", timeout=20000)
        body = page.text_content("#detail-panel") or ""
        saved = [f[:-5] for f in os.listdir(data)] if os.path.isdir(data) else []
        iso.record("P10", "init --open : le rapport de cette exécution s'ouvre après connexion", f"rapport {saved[:1]} affiché",
                   "affiché" if "legacy-payment-api" in body else body[:150], len(saved) == 1 and "legacy-payment-api" in body)
        page.close()
    finally:
        proc.terminate()
        try: proc.communicate(timeout=20)
        except subprocess.TimeoutExpired: proc.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jars", default="")
    ap.add_argument("--report", default=os.path.join(iso.REPO, "build/browser-1b.json"))
    a = ap.parse_args()
    work = tempfile.mkdtemp(prefix="lot 1B navigateur ")
    ctx = iso.Ctx(work)
    t0 = time.time()
    try:
        if a.jars:
            ctx.jars = {p: os.path.join(a.jars, p + ".jar") for p in ("standard", "consultation", "java-patch")}
        else:
            copy = os.path.join(work, "copie")
            iso.copy_repo(copy)
            for p in ("standard", "consultation", "java-patch"):
                code, out, jar = iso.package(copy, p)
                if not jar: raise SystemExit(f"construction {p} impossible : {out[-500:]}")
                ctx.jars[p] = jar
        with sync_playwright() as pw:
            exe = chrome()
            browser = pw.chromium.launch(headless=True, executable_path=exe, args=["--no-proxy-server"]) if exe else \
                pw.chromium.launch(headless=True, args=["--no-proxy-server"])
            for dist, mission in PAIRS:
                for role in ("VIEWER", "REVIEWER", "ADMIN"):
                    try: combination(ctx, browser, dist, mission, role)
                    except Exception as ex: iso.record("P10", f"{dist} × {mission} × {LABEL[role]}", "sans exception", f"{type(ex).__name__}: {ex}"[:300], False)
            for fn in (busy_port_and_relaunch, init_open):
                try: fn(ctx, browser)
                except Exception as ex: iso.record("P10", fn.__name__, "sans exception", f"{type(ex).__name__}: {ex}"[:300], False)
            browser.close()
    finally:
        os.makedirs(os.path.dirname(a.report), exist_ok=True)
        json.dump({"seconds": round(time.time() - t0, 1), "results": iso.RESULTS}, open(a.report, "w"), ensure_ascii=False, indent=1)
        shutil.rmtree(work, ignore_errors=True)
    failed = [r for r in iso.RESULTS if not r["ok"]]
    print(f"\n{len(iso.RESULTS) - len(failed)}/{len(iso.RESULTS)} vérifications navigateur réussies en {time.time() - t0:.0f} s ; rapport : {a.report}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
