#!/usr/bin/env python3
"""3.0, lot 1C-2, PR A: display preferences and ?lang on the JSON reads, checked on packaged JARs.

Expectations are written here, independently of the server code:
  J1  ?lang=fr / ?lang=en differ only on the 26 translatable paths (frozen below), each seen at least once; English
      values equal those main 1bf3e76's own producers give under English (reference); a mutation of a data value is caught
  J2  without ?lang (and with ?lang=fr): the same values as main 1bf3e76, and the same key order for every object
      whose order main keeps from one run to the next (observed over 6 runs × 12 reports, per path); objects built
      with Map.of change order at each start of main itself and are compared as canonical JSON (values never relaxed)
  J3  ?lang empty, valueless, upper case, unknown or repeated: 400 on each of the three routes
  J4  /session and /capabilities: main 1bf3e76, per distribution and role, except the explicit additions
      (operation PREFERENCES_WRITE, capability PREFERENCES); session secrets are left out of the comparison, never shown
  J5  list, compare, maven-evidence and evidence-review answers: main 1bf3e76
  S   the three distributions: public display read limited to the language code; PUT refused without session, CSRF,
      origin, JSON type, within 1 KiB, before any write; allowed for every role (D3); the 16 former operations unchanged
  P1  the real ~/.legacyguard/preferences.json (user.home of the JVM and of this process) is never touched; the server
      refuses to start on it when LEGACYGUARD_TEST_ISOLATION=1
  P2  two processes on two ports, 20 concurrent writes: always one complete, valid file; T4 restart on another port

Usage: python3 tests/preferences_1c2.py [--jars DIR] [--report build/preferences-1c2.json]
       python3 tests/preferences_1c2.py --write-reference   (once, from main 1bf3e76; never in CI)
       python3 tests/preferences_1c2.py --sentinel start|end (test.sh: P1 around the whole suite)
"""
import argparse, concurrent.futures, gzip, hashlib, json, os, re, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import isolation_1b as iso  # noqa: E402
import report_i18n_1c1 as i18n  # noqa: E402

REPO = iso.REPO
MAIN = "1bf3e76e000ff3f44fc691d9f6a5de4e5d795c1f"
REFERENCE = os.path.join(REPO, "tests/fixtures/preferences-1c2/reference-1bf3e76.json.gz")
REFERENCE_SHA256 = "f8d532d5c4c5782f391364906029a84aa057d13d2c3a5f3f8df96a020d8565a1"
SENTINEL = os.path.join(REPO, "build/preferences-1c2-sentinel.json")
record = iso.record
PROFILES = ("standard", "java-patch", "consultation")
ROLES = ("VIEWER", "REVIEWER", "ADMIN")

REMEDIATION = ["plans[].targetNote", "plans[].warning", "plans[].family.note", "springBoot.notice", "springBoot.summaryLine",
               "springBoot.options[].migrationNote", "overrides.compatible.notice", "overrides.extended.notice",
               "overrides.compatible.beyondThisBlock[].note", "overrides.extended.beyondThisBlock[].note"]
ALLOWED = {
    "scan": {"migrationPlan[].phase", "migrationPlan[].title", "migrationPlan[].rationale", "migrationPlan[].verification",
             "dependencyAnalysis.warnings[]"} | {"remediationPlan." + p for p in REMEDIATION},
    "remediations": set(REMEDIATION),
    "dependencies": {"warnings[]"},
}
LANG_ROUTES = {"scan": "", "remediations": "/remediations", "dependencies": "/dependencies"}
OTHER_ROUTES = {"compare": "/compare", "maven-evidence": "/maven-evidence"}
OLD_OPERATIONS = 11          # operations with a web role on main 1bf3e76 (16 in all; the full matrix: CapabilitiesTests)
ADDED_TESTS = {"PreferencesStoreTests", "PreferencesApiTests"}
RUNS = 6                     # launches of main for the reference (key order observed per path over RUNS × 12 reports)


# ------------------------------------------------------------------------------------------------- JSON comparison

def leaves(v, path=""):
    """(normalised path, value) of every leaf; list indices kept apart so values are compared position by position."""
    if isinstance(v, dict):
        if not v: yield path, ("{}",)
        for k, x in v.items(): yield from leaves(x, f"{path}.{k}" if path else k)
    elif isinstance(v, list):
        if not v: yield path, ("[]",)
        for i, x in enumerate(v): yield from leaves(x, f"{path}[{i}]")
    else: yield path, v


def norm(p): return re.sub(r"\[\d+\]", "[]", p)


def lang_diff(fr, en, allowed):
    """Paths whose value differs between the French and English answers; any structural change or any difference
    outside the allowed paths is a violation."""
    a, b = dict(leaves(fr)), dict(leaves(en))
    violations = sorted({norm(p) for p in a.keys() ^ b.keys()})
    seen = set()
    for p in a.keys() & b.keys():
        if a[p] == b[p]: continue
        n = norm(p)
        (seen if n in allowed and isinstance(a[p], str) and isinstance(b[p], str) else set()).add(n)
        if n not in allowed or not isinstance(a[p], str): violations.append(n)
    return seen, sorted(set(violations))


def canon(v): return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def key_orders(v, path=""):
    """(normalised path, key order) of every object of an answer."""
    if isinstance(v, dict):
        yield norm(path), tuple(v)
        for k, x in v.items(): yield from key_orders(x, f"{path}.{k}" if path else k)
    elif isinstance(v, list):
        for i, x in enumerate(v): yield from key_orders(x, f"{path}[{i}]")


def order_drift(got, want, unordered, path=""):
    """Concrete paths where an object's key order differs from main's, outside the paths main itself leaves unordered."""
    out = []
    if isinstance(got, dict) and isinstance(want, dict):
        if norm(path) not in unordered and tuple(got) != tuple(want): out.append(path or "(racine)")
        for k in got.keys() & want.keys(): out += order_drift(got[k], want[k], unordered, f"{path}.{k}" if path else k)
    elif isinstance(got, list) and isinstance(want, list):
        for i, (x, y) in enumerate(zip(got, want)): out += order_drift(x, y, unordered, f"{path}[{i}]")
    return out


def same_as_main(body_bytes, ref_entry, unordered):
    """J2: same values (canonical JSON) and the same key order wherever main's order is deterministic."""
    got = json.loads(body_bytes); want = json.loads(ref_entry["body"])
    if canon(got) != canon(want): return "valeurs"
    drift = order_drift(got, want, unordered)
    return f"ordre des clés : {drift[:2]}" if drift else ""


def sanitize_session(body):
    """/session without its secrets (CSRF token) and without the per-login launch scan; the rest compared exactly."""
    return {k: v for k, v in body.items() if k not in ("csrfToken",)}


def strip_additions(kind, body):
    """The explicit additions of PR A only: operation PREFERENCES_WRITE, capability PREFERENCES, the two new tests."""
    body = json.loads(json.dumps(body))
    if "operations" in body and isinstance(body["operations"], dict): body["operations"].pop("PREFERENCES_WRITE", None)
    if kind == "capabilities":
        for k in ("declared", "installed", "effective"):
            if isinstance(body.get(k), list): body[k] = [c for c in body[k] if c != "PREFERENCES"]
        for m in body.get("modules", []):
            m["capabilities"] = [c for c in m.get("capabilities", []) if c != "PREFERENCES"]
            m["tests"] = [t for t in m.get("tests", []) if t not in ADDED_TESTS]
    return body


# ------------------------------------------------------------------------------------------------------ helpers

def load_data(root):
    """The 12 reference reports of lot 1C-1: 2.3.2 and lot 1 reports, PetClinic 28ea39c, one crafted (unknown texts)."""
    scans, ids, _ = i18n.scans_data(root)
    return scans, ids


def real_homes():
    """Every folder that counts as the user's: this process's ~ and the JVM's user.home."""
    homes = {os.path.realpath(os.path.expanduser("~"))}
    try:
        out = subprocess.run(["java", "-XshowSettings:properties", "-version"], capture_output=True, text=True, timeout=60).stderr
        m = re.search(r"^\s*user\.home = (.+)$", out, re.M)
        if m: homes.add(os.path.realpath(m.group(1).strip()))
    except Exception: pass
    return sorted(homes)


def state(path):
    try:
        st = os.lstat(path)
        return {"exists": True, "sha256": hashlib.sha256(open(path, "rb").read()).hexdigest() if os.path.isfile(path) else "<non régulier>",
                "mtime_ns": st.st_mtime_ns, "size": st.st_size}
    except FileNotFoundError: return {"exists": False}


def real_preferences(): return {h: state(os.path.join(h, ".legacyguard", "preferences.json")) for h in real_homes()}


def env_for(data, **extra):
    return iso.child_env(LEGACYGUARD_DATA_DIR=data, LEGACYGUARD_TEST_ISOLATION="1", **extra)


def get(s, path):
    status, body = s.call("GET", path)
    return status, body


def raw_get(server, session, path):
    req = urllib.request.Request(server.base + path, method="GET")
    req.add_header("Cookie", session.cookie)
    try:
        with server.opener.open(req, timeout=60) as r: return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, e.read()


def put(server, cookie=None, csrf=None, body='{"interfaceLanguage":"en","reportLanguage":"en"}', ctype="application/json", origin=True, method="PUT"):
    headers = {} if origin else None
    status, text, _ = server.raw(method, "/api/v1/preferences", body, ctype, cookie, csrf, headers)
    return status, text


def tree_digest(folder):
    h = hashlib.sha256()
    for base, dirs, files in sorted(os.walk(folder)):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(base, f)
            h.update(os.path.relpath(p, folder).encode() + b"\0" + open(p, "rb").read())
    return h.hexdigest()


# --------------------------------------------------------------------------------------------- reference (main)

DUMP = r'''
package com.legacyguard;
import java.nio.file.*; import java.util.*;
/** What main's own producers give under English, for each stored report (PR A reference, outside the repository). */
public class PreferencesReferenceDump {
  public static void main(String[] a) throws Exception {
    var store = new ScanStore(Path.of(a[0]));
    Map<String,Object> out = new TreeMap<>();
    for (var s : store.list()) {
      Map<String,Object> m = new LinkedHashMap<>();
      m.put("scan", ReportLanguage.render(ReportLanguage.EN, () -> s.toMap(true)));
      m.put("remediations", ReportLanguage.render(ReportLanguage.EN, () -> RemediationPlanner.forScan(s)));
      m.put("dependencies", ReportLanguage.render(ReportLanguage.EN, () -> DependencyGraph.forScan(s)));
      out.put(s.id(), m);
    }
    Files.writeString(Path.of(a[1]), Json.stringify(out));
  }
}
'''


def build_main(work):
    src = os.path.join(work, "main-" + MAIN[:7])
    os.makedirs(src)
    archive = subprocess.run(["git", "-C", REPO, "archive", MAIN], capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", src], input=archive, check=True)
    jars = {}
    for p in PROFILES:
        code, out, jar = iso.package(src, p)
        if not jar: raise SystemExit(f"main {p} : construction impossible {out[-500:]}")
        jars[p] = jar
    return src, jars


def capture(server, ids):
    """Every answer PR A must leave as it was, from one server: raw bytes and parsed JSON."""
    sessions = {r: server.login(r) for r in ROLES}
    v = sessions["VIEWER"]
    out = {"routes": {}, "session": {}, "capabilities": {}, "list": None}
    for sid in ids:
        for name, suffix in {**LANG_ROUTES, **OTHER_ROUTES}.items():
            status, body = raw_get(server, v, f"/api/v1/scans/{sid}{suffix}")
            out["routes"][f"{sid} {name}"] = {"status": status, "sha256": hashlib.sha256(body).hexdigest(), "body": body.decode("utf-8")}
    status, body = raw_get(server, v, "/api/v1/scans")
    out["list"] = {"status": status, "sha256": hashlib.sha256(body).hexdigest(), "body": body.decode("utf-8")}
    for r, s in sessions.items():
        out["session"][r] = sanitize_session(json.loads(s.call("GET", "/api/v1/session")[1]))
        out["capabilities"][r] = json.loads(s.call("GET", "/api/v1/capabilities")[1])
    bundle, digest = iso.evidence_bundle()
    st, text, _ = server.raw("POST", "/api/v1/evidence-review", bundle, "application/zip", sessions["REVIEWER"].cookie,
                             sessions["REVIEWER"].csrf, {"X-Manifest-SHA256": digest})
    out["evidence-review"] = {"status": st, "body": text}
    return out


def write_reference():
    work = tempfile.mkdtemp(prefix="1c2-reference-")
    src, jars = build_main(work)
    data_root = os.path.join(work, "données")
    scans, ids = load_data(data_root)
    runs, per_profile = [], {}
    for p in PROFILES:
        for k in (range(RUNS) if p == "standard" else range(1)):
            with iso.Server(jars[p], scans, os.path.join(work, f"travail-{p}-{k}"), env=env_for(scans)) as s:
                c = capture(s, sorted(ids))
            if p == "standard": runs.append(c)
            else: per_profile[p] = {"session": c["session"], "capabilities": c["capabilities"]}
    a = runs[0]
    # Values must not move between runs of main; key order may, for objects built with Map.of: those paths, per route
    # kind, are the only ones compared without their order.
    drift = [k for r in runs[1:] for k in a["routes"] if canon(json.loads(a["routes"][k]["body"])) != canon(json.loads(r["routes"][k]["body"]))]
    if any(canon(json.loads(a["list"]["body"])) != canon(json.loads(r["list"]["body"])) for r in runs[1:]): drift.append("list")
    if drift: raise SystemExit(f"main n'est pas stable même en JSON canonique : {drift[:5]}")
    seen = {}
    for r in runs:
        for k, e in list(r["routes"].items()) + [("- list", r["list"])]:
            kind = k.split(" ")[1]
            for path, order in key_orders(json.loads(e["body"])):
                seen.setdefault(kind, {}).setdefault(path, {}).setdefault(frozenset(order), set()).add(order)
    # A path is unordered when the same set of keys came in more than one order.
    unordered = {kind: sorted(p for p, groups in paths.items() if any(len(o) > 1 for o in groups.values())) for kind, paths in seen.items()}
    stable = {k: len({r["routes"][k]["sha256"] for r in runs}) == 1 for k in a["routes"]}
    stable["list"] = len({r["list"]["sha256"] for r in runs}) == 1
    per_profile["standard"] = {"session": a["session"], "capabilities": a["capabilities"]}
    # English from main's own producers (no ?lang route exists on main): a helper compiled against main's classes.
    classes = os.path.join(src, "build/ref-classes"); os.makedirs(classes)
    srcs = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(src, "src/main/java")) for f in fs if f.endswith(".java")]
    helper = os.path.join(work, "PreferencesReferenceDump.java"); open(helper, "w").write(DUMP)
    subprocess.run(["javac", "--release", "21", "-encoding", "UTF-8", "-d", classes, *srcs, helper], check=True, capture_output=True)
    en_file = os.path.join(work, "en.json")
    subprocess.run(["java", "-cp", classes, "com.legacyguard.PreferencesReferenceDump", scans, en_file], check=True, capture_output=True)
    english = json.load(open(en_file))
    ref = {"source": f"main {MAIN}", "runs": RUNS, "ids": sorted(ids), "stable": stable, "unordered": unordered, "routes": a["routes"], "list": a["list"],
           "profiles": per_profile, "evidence-review": a["evidence-review"], "english": english}
    os.makedirs(os.path.dirname(REFERENCE), exist_ok=True)
    raw = json.dumps(ref, sort_keys=True, ensure_ascii=False).encode()
    with gzip.GzipFile(REFERENCE, "wb", mtime=0) as f: f.write(raw)
    sha = hashlib.sha256(open(REFERENCE, "rb").read()).hexdigest()
    print(f"référence écrite : {REFERENCE}\nSHA-256 : {sha}\nréponses identiques à l'octet sur les {RUNS} lancements : "
          f"{sum(stable.values())}/{len(stable)} ; chemins d'objets sans ordre stable : "
          + ", ".join(f"{k} {len(v)}" for k, v in unordered.items()))


def load_reference():
    raw = open(REFERENCE, "rb").read()
    return hashlib.sha256(raw).hexdigest(), json.loads(gzip.decompress(raw))


# ------------------------------------------------------------------------------------------------------- checks

def comparator_selftest(ref):
    """The J1 checker must catch a changed data value and a changed English wording; it must accept the reference."""
    sid = next(s for s in ref["ids"] if ref["english"][s]["remediations"].get("plans"))
    fr = json.loads(ref["routes"][f"{sid} remediations"]["body"]); en = ref["english"][sid]["remediations"]
    seen, bad = lang_diff(fr, en, ALLOWED["remediations"])
    ok_ref = not bad and seen
    mutated = json.loads(json.dumps(en))
    plan = mutated["plans"][0]
    key = next(k for k, v in plan.items() if isinstance(v, (str, int)) and k not in ("targetNote", "warning"))
    plan[key] = (plan[key] + "x") if isinstance(plan[key], str) else plan[key] + 1
    _, bad_data = lang_diff(fr, mutated, ALLOWED["remediations"])
    changed = json.loads(json.dumps(en)); changed["plans"][0]["targetNote"] = str(changed["plans"][0].get("targetNote")) + " (changed)"
    caught_wording = canon(changed) != canon(en)
    record("J1", "comparateur : référence acceptée, donnée modifiée refusée, formulation anglaise modifiée refusée",
           "accepte / refuse / refuse", f"{'accepte' if ok_ref else 'REFUSE'} / {'refuse' if bad_data else 'ACCEPTE'} (plans[].{key}) / "
           f"{'refuse' if caught_wording else 'ACCEPTE'}", ok_ref and bad_data and caught_wording)


def check_lang(server, ref, ids):
    v = server.login("VIEWER")
    seen_all = {k: set() for k in ALLOWED}
    bad, wrong_en, wrong_fr, j2, j2_bytes, j3 = [], [], [], [], 0, []
    for sid in ids:
        for name, suffix in LANG_ROUTES.items():
            path = f"/api/v1/scans/{sid}{suffix}"
            st0, plain = raw_get(server, v, path)
            stf, frb = raw_get(server, v, path + "?lang=fr")
            ste, enb = raw_get(server, v, path + "?lang=en")
            r = ref["routes"][f"{sid} {name}"]
            if (st0, stf, ste) != (200, 200, 200): bad.append(f"{sid[:8]} {name} statuts {st0}/{stf}/{ste}"); continue
            if canon(json.loads(frb)) != canon(json.loads(plain)) or order_drift(json.loads(frb), json.loads(plain), ref["unordered"].get(name, [])):
                j2.append(f"{sid[:8]} {name} ?lang=fr ≠ défaut")
            if ref["stable"][f"{sid} {name}"] and hashlib.sha256(plain).hexdigest() == r["sha256"]: j2_bytes += 1
            why = same_as_main(plain, r, set(ref["unordered"].get(name, [])))
            if why: j2.append(f"{sid[:8]} {name} : {why}")
            fr, en = json.loads(frb), json.loads(enb)
            seen, violations = lang_diff(fr, en, ALLOWED[name])
            seen_all[name] |= seen
            if violations: bad.append(f"{sid[:8]} {name} : {violations[:3]}")
            if canon(en) != canon(ref["english"][sid][name]): wrong_en.append(f"{sid[:8]} {name}")
            if canon(fr) != canon(json.loads(r["body"])): wrong_fr.append(f"{sid[:8]} {name}")
            for q in ("?lang", "?lang=", "?lang=EN", "?lang=En", "?lang=de", "?lang=fr&lang=fr", "?lang=en&lang=fr", "?x=1&lang=xx"):
                if raw_get(server, v, path + q)[0] != 400: j3.append(f"{name}{q}")
    missing = {k: sorted(ALLOWED[k] - seen_all[k]) for k in ALLOWED if ALLOWED[k] - seen_all[k]}
    total = sum(len(x) for x in ALLOWED.values())
    record("J1", "différence FR/EN limitée aux chemins autorisés (sur les 3 routes, toutes les analyses)", "aucune autre différence",
           bad or "aucune", not bad)
    record("J1", f"les {total} chemins autorisés observés au moins une fois", f"{total} chemins (15 + 10 + 1)",
           missing or f"{sum(len(x) for x in seen_all.values())} chemins", not missing and total == 26)
    record("J1", "valeurs anglaises = producteurs de main sous l'anglais ; valeurs françaises = main", "identiques",
           (wrong_en + wrong_fr) or f"{len(ids) * 3} réponses × 2 langues identiques", not wrong_en and not wrong_fr)
    record("J2", "sans ?lang et avec ?lang=fr : valeurs de main 1bf3e76, et son ordre des clés partout où main le garde stable", "identique",
           j2 or f"identique ({len(ids) * 3} réponses ; {j2_bytes} identiques à l'octet)", not j2)
    record("J3", "?lang vide, sans valeur, majuscules, inconnue ou répétée : 400", "400 partout", j3 or "400 partout", not j3)


def check_unchanged(server, ref, ids, profile):
    sessions = {r: server.login(r) for r in ROLES}
    v = sessions["VIEWER"]
    diffs = []
    if profile == "standard":
        for sid in ids:
            for name, suffix in OTHER_ROUTES.items():
                st, body = raw_get(server, v, f"/api/v1/scans/{sid}{suffix}")
                r = ref["routes"][f"{sid} {name}"]
                why = same_as_main(body, r, set(ref["unordered"].get(name, [])))
                if st != r["status"] or why: diffs.append(f"{sid[:8]} {name} {why}")
        st, body = raw_get(server, v, "/api/v1/scans")
        why = same_as_main(body, ref["list"], set(ref["unordered"].get("list", [])))
        if why: diffs.append(f"liste des analyses {why}")
        bundle, digest = iso.evidence_bundle()
        st, text, _ = server.raw("POST", "/api/v1/evidence-review", bundle, "application/zip", sessions["REVIEWER"].cookie,
                                 sessions["REVIEWER"].csrf, {"X-Manifest-SHA256": digest})
        if st != ref["evidence-review"]["status"] or canon(json.loads(text)) != canon(json.loads(ref["evidence-review"]["body"])): diffs.append("evidence-review")
        record("J5", "liste, comparaison, preuves Maven et revue de preuves : main 1bf3e76", "identiques", diffs or f"{len(ids) * 2 + 2} réponses identiques", not diffs)
    pref = ref["profiles"][profile]
    j4, added = [], []
    for r, s in sessions.items():
        body = json.loads(s.call("GET", "/api/v1/session")[1])
        caps = json.loads(s.call("GET", "/api/v1/capabilities")[1])
        w = body.get("operations", {}).get("PREFERENCES_WRITE")
        if w != {"allowed": True, "reason": "ALLOWED"}: added.append(f"{r} PREFERENCES_WRITE {w}")
        if "PREFERENCES" not in caps.get("effective", []): added.append(f"{r} capacité PREFERENCES absente")
        old = {k: x for k, x in pref["session"][r]["operations"].items()}
        if len(old) != OLD_OPERATIONS: j4.append(f"référence : {len(old)} opérations")
        if canon(strip_additions("session", sanitize_session(body))) != canon(pref["session"][r]): j4.append(f"{r} /session")
        if canon(strip_additions("capabilities", caps)) != canon(pref["capabilities"][r]): j4.append(f"{r} /capabilities")
        if set(body["operations"]) - set(old) != {"PREFERENCES_WRITE"}: j4.append(f"{r} opérations ajoutées {set(body['operations']) - set(old)}")
    record("J4", f"{profile} : /session et /capabilities = main hors ajouts explicites ; les {OLD_OPERATIONS} opérations web inchangées", "identiques",
           j4 or f"3 rôles identiques, {OLD_OPERATIONS} opérations web inchangées", not j4)
    record("S", f"{profile} : PREFERENCES_WRITE autorisée pour les 3 rôles, capacité PREFERENCES effective", "ajout explicite",
           added or "présentes", not added)


def check_security(server, data_root, profile):
    prefs = os.path.join(data_root, "preferences.json")
    st, body, headers = server.raw("GET", "/api/v1/preferences/display")
    record("S", f"{profile} : lecture publique = code de langue seul, sans cookie", '200 {"interfaceLanguage":"fr"}',
           f"{st} {body} cookie={headers.get('Set-Cookie')}", st == 200 and body == '{"interfaceLanguage":"fr"}' and not headers.get("Set-Cookie"))
    admin = server.login("ADMIN"); viewer = server.login("VIEWER")
    before = tree_digest(data_root)
    cases = [("sans session", 401, dict()),
             ("sans jeton CSRF", 403, dict(cookie=admin.cookie)),
             ("jeton CSRF d'une autre session", 403, dict(cookie=admin.cookie, csrf=viewer.csrf)),
             ("type text/plain", 415, dict(cookie=admin.cookie, csrf=admin.csrf, ctype="text/plain")),
             ("corps de 1 025 octets", 413, dict(cookie=admin.cookie, csrf=admin.csrf, body='{"interfaceLanguage":"en","reportLanguage":"en"}'.ljust(1025))),
             ("valeur EN", 400, dict(cookie=admin.cookie, csrf=admin.csrf, body='{"interfaceLanguage":"EN","reportLanguage":"en"}')),
             ("clé en double", 400, dict(cookie=admin.cookie, csrf=admin.csrf, body='{"interfaceLanguage":"en","interfaceLanguage":"fr","reportLanguage":"en"}')),
             ("POST", 405, dict(cookie=admin.cookie, csrf=admin.csrf, method="POST"))]
    wrong = []
    for what, want, kw in cases:
        got, text = put(server, **kw)
        if got != want or tree_digest(data_root) != before: wrong.append(f"{what} : {got}")
    # Other origin: Origin header replaced.
    st, text, _ = server.raw("PUT", "/api/v1/preferences", '{"interfaceLanguage":"en","reportLanguage":"en"}', "application/json",
                             admin.cookie, admin.csrf, {"Origin": "https://evil.example"})
    if st != 403 or tree_digest(data_root) != before: wrong.append(f"autre origine : {st}")
    record("S", f"{profile} : refus avant toute écriture (session, CSRF, origine, type, taille, valeurs, méthode)", "refusés, dossier inchangé",
           wrong or f"{len(cases) + 1} refus, dossier inchangé", not wrong)
    ok = []
    for r in ROLES:
        s = server.login(r)
        st, text = put(server, cookie=s.cookie, csrf=s.csrf, body='{"interfaceLanguage":"en","reportLanguage":"fr"}')
        ok.append(st == 200 and json.loads(text) == {"schema": 1, "interfaceLanguage": "en", "reportLanguage": "fr", "source": "FILE"})
    disp = server.raw("GET", "/api/v1/preferences/display")[1]
    record("S", f"{profile} : écriture par chacun des 3 rôles, relue ; lecture publique suit le fichier", "200 ×3, en",
           f"{sum(ok)}/3, {disp}", all(ok) and disp == '{"interfaceLanguage":"en"}' and os.path.isfile(prefs))


def check_processes(jar, work):
    data_root = os.path.join(work, "deux-processus"); scans = os.path.join(data_root, "scans")
    values = [('{"interfaceLanguage":"%s","reportLanguage":"%s"}' % (a, b)) for a in ("fr", "en") for b in ("fr", "en")]
    with iso.Server(jar, scans, os.path.join(work, "p2-a"), env=env_for(scans)) as a, \
         iso.Server(jar, scans, os.path.join(work, "p2-b"), env=env_for(scans)) as b:
        sa, sb = a.login("VIEWER"), b.login("VIEWER")
        jobs = [(a, sa, values[i % 4]) if i % 2 == 0 else (b, sb, values[i % 4]) for i in range(20)]
        reads, statuses = [], []
        with concurrent.futures.ThreadPoolExecutor(24) as pool:
            futs = [pool.submit(put, srv, s.cookie, s.csrf, body) for srv, s, body in jobs]
            futs += [pool.submit(lambda srv=srv: [srv.raw("GET", "/api/v1/preferences/display")[1] for _ in range(30)]) for srv in (a, b, a, b)]
            for f in futs:
                r = f.result()
                (reads.extend(r) if isinstance(r, list) else statuses.append(r[0]))
        try: final = open(os.path.join(data_root, "preferences.json")).read()
        except FileNotFoundError: final = "(aucun fichier)"
        leftovers = sorted(f for f in os.listdir(data_root) if f not in ("scans", "preferences.json", "maven-evidence"))
    valid = {'{"schema":1,%s}\n' % v[1:-1] for v in values}
    record("P2", "deux processus, 20 écritures simultanées, lectures concurrentes", "200 ×20, fichier complet égal à une valeur, aucune lecture partielle",
           f"statuts {sorted(set(statuses))}, final {final.strip()}, lectures {sorted(set(reads))}, restes {leftovers}",
           statuses == [200] * 20 and final in valid and set(reads) <= {'{"interfaceLanguage":"fr"}', '{"interfaceLanguage":"en"}'} and not leftovers)
    with iso.Server(jar, scans, os.path.join(work, "p2-c"), env=env_for(scans)) as c:
        s = c.login("VIEWER")
        st, text = s.call("GET", "/api/v1/preferences")
    again = json.loads(text) if st == 200 else {"status": st}
    ok = st == 200 and final != "(aucun fichier)" and again.get("source") == "FILE" \
        and canon({k: again.get(k) for k in ("schema", "interfaceLanguage", "reportLanguage")}) == canon(json.loads(final))
    record("T4", "redémarrage sur un autre port, même dossier : réglages conservés", "valeur du fichier", again, ok)


def check_guard(jar, work):
    """The guard, on a stand-in user folder (never the real one, even if the guard were broken): refused through the
    JVM's user.home alone (HOME points elsewhere), and through a symbolic link into it (real path)."""
    before = real_preferences()
    fake_home = os.path.realpath(tempfile.mkdtemp(prefix="faux-home-", dir=work))
    other = os.path.realpath(tempfile.mkdtemp(prefix="autre-home-", dir=work))
    link = os.path.join(work, "lien-vers-home"); os.symlink(fake_home, link)
    cases = [("défaut sous user.home de la JVM (HOME ailleurs)", {}),
             ("LEGACYGUARD_DATA_DIR par un lien symbolique vers user.home", {"LEGACYGUARD_DATA_DIR": os.path.join(link, "scans")})]
    for what, extra in cases:
        env = iso.child_env(LEGACYGUARD_TEST_ISOLATION="1", HOME=other, **extra)
        if not extra: env.pop("LEGACYGUARD_DATA_DIR", None)
        env.pop("USERPROFILE", None)
        try:
            p = subprocess.run(["java", f"-Duser.home={fake_home}", "-jar", jar, "--server", "0"], cwd=work, env=env,
                               capture_output=True, text=True, timeout=40)
            code, out = p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired as ex:
            code, out = "démarré (arrêté au bout de 40 s)", (ex.stdout or b"").decode("utf-8", "replace") if isinstance(ex.stdout, bytes) else str(ex.stdout or "")
        written = os.path.exists(os.path.join(fake_home, ".legacyguard", "preferences.json"))
        record("P1", f"garde de test : {what} refusé", "arrêt, code ≠ 0, message d'isolation, rien écrit",
               f"code {code} : {out.strip()[-140:]}", isinstance(code, int) and code != 0 and "isolation" in out.lower()
               and "démarré :" not in out and not written)
    record("P1", "réglages réels inchangés pendant ce contrôle", "identiques", "identiques" if real_preferences() == before else real_preferences(),
           real_preferences() == before)


def sentinel(step):
    os.makedirs(os.path.dirname(SENTINEL), exist_ok=True)
    now = real_preferences()
    if step == "start":
        json.dump(now, open(SENTINEL, "w"), indent=1); print(f"P1 état initial des réglages réels : {now}"); return 0
    before = json.load(open(SENTINEL))
    ok = before == now
    print(("PASS" if ok else "FAIL") + f" P1 réglages réels ~/.legacyguard/preferences.json inchangés par toute la suite : {now}")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jars", default="")
    ap.add_argument("--report", default=os.path.join(REPO, "build/preferences-1c2.json"))
    ap.add_argument("--write-reference", action="store_true")
    ap.add_argument("--sentinel", choices=("start", "end"))
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    if a.sentinel: sys.exit(sentinel(a.sentinel))
    if a.write_reference: return write_reference()
    start = real_preferences()
    work = tempfile.mkdtemp(prefix="lot 1C-2 PR A ")
    try:
        sha, ref = load_reference()
        record("J0", "référence de main 1bf3e76 authentifiée", REFERENCE_SHA256, sha, sha == REFERENCE_SHA256, proof=os.path.relpath(REFERENCE, REPO))
        comparator_selftest(ref)
        if a.jars: jars = {p: os.path.join(a.jars, p + ".jar") for p in PROFILES}
        else:
            copy = os.path.join(work, "copie"); iso.copy_repo(copy); jars = {}
            for p in PROFILES:
                code, out, jar = iso.package(copy, p)
                if not jar: raise SystemExit(f"construction {p} impossible : {out[-600:]}")
                jars[p] = jar
        for p in PROFILES:
            data_root = os.path.join(work, f"données-{p}")
            scans, ids = load_data(data_root)
            with iso.Server(jars[p], scans, os.path.join(work, f"travail-{p}"), env=env_for(scans)) as s:
                if p == "standard": check_lang(s, ref, sorted(ids))
                check_unchanged(s, ref, sorted(ids), p)
                check_security(s, data_root, p)
        check_processes(jars["standard"], work)
        check_guard(jars["standard"], work)
    finally:
        end = real_preferences()
        record("P1", "réglages réels ~/.legacyguard/preferences.json inchangés par ce contrôle", start, end, start == end)
        os.makedirs(os.path.dirname(a.report), exist_ok=True)
        json.dump({"results": iso.RESULTS}, open(a.report, "w"), indent=1, ensure_ascii=False)
        if not a.keep: shutil.rmtree(work, ignore_errors=True)
    failed = [r for r in iso.RESULTS if not r["ok"]]
    print(f"\n{len(iso.RESULTS) - len(failed)}/{len(iso.RESULTS)} contrôles conformes — rapport : {a.report}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
