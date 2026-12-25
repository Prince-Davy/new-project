#!/usr/bin/env python3
"""3.0, lot 1C-1: client reports in French and English, checked on packaged JARs.

The report language is chosen per download (?lang=fr|en), independently of the interface. Expectations are written
here, independently of the catalogue:
  R1  default report and the four CSV exports: byte for byte what main 8db839c produced (SHA-256 baseline)
  R2  ?lang=fr = default, byte for byte
  R3  ?lang=en: <html lang='en'>, no French left outside source data and passages marked as untranslated
  R4  business data identical in French and English (CVE, GHSA, OSV ids, coordinates, versions, CVSS, EPSS, KEV,
      statuses, priorities, dates, code blocks)
  R5  CSV in English: same rows, same data cells; headers and label cells only are translated
  R6  unsupported language refused (400), nothing written
  R7  stored text the catalogue does not know: kept in its own language and marked, never silently mixed
  R8  accents, UTF-8 and escaping of hostile text, in both languages
  R9  every distribution (standard, java-patch, consultation) serves both languages
  R10 no report rewritten, no network attempt, no external resource in the report
  R11 print: PDF in both languages, every page within the page width, identifiers present in the PDF text
  R12 interface: the report language is chosen next to the downloads, independently of the interface language

Usage: python3 tests/report_i18n_1c1.py [--write-baseline] [--report build/report-i18n-1c1.json]
"""
import argparse, gzip, hashlib, html, io, json, os, re, shutil, subprocess, sys, tempfile, time, csv

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import isolation_1b as iso  # noqa: E402

REPO = iso.REPO
BASELINE = os.path.join(REPO, "tests/fixtures/report-i18n/baseline-sha256.json")
ROUTES = ["report", "vulnerabilities.csv", "remediations.csv", "dependencies.csv", "osv-gaps.csv"]
record = iso.record

# Columns whose cells are words for people (translated); every other cell is data and must not change.
LABEL_COLUMNS = {"vulnerabilities.csv": {4, 15}, "remediations.csv": {15}, "dependencies.csv": set(), "osv-gaps.csv": {4, 5}}
FRENCH_WORDS = re.compile(r"(?<![\w'’-])(les|des|une|aucun|aucune|avec|pour|dans|sont|leur|cette|selon|après|être|déclarée?s?|"
                          r"vérifier|à|où|déjà|composants?|dépendances?|avis|correctifs?|analyse|rapport|version majeure)(?![\w'’-])", re.I)
ACCENTS = re.compile(r"[éèêàùâîôûçœ]", re.I)


# Contre-audit PR #55: French without accents or listed words must still be flagged as untranslated in English.
UNKNOWN_PLAIN = ["Rapport incomplet", "Analyse impossible", "Action requise", "Attention au risque"]
# Cells a spreadsheet would run as formulas (OWASP CSV injection), placed in a data column of the crafted report.
FORMULAS = ["=HYPERLINK(\"http://exemple.invalid\",\"clic\")", "+SUM(1,2)", "-2+3", "@cmd|' /C calc'!A0", "  =1+1",
            "\t=1+1", "a\r\n=1+1", "=\"guillemets\"\"doublés\""]
# Stored English texts shown as they are (≤ 2.2 messages, OSV client, technical values), read from the catalogue itself.
def known_as_is():
    src = open(os.path.join(REPO, "src/main/java/com/legacyguard/ReportCatalog.java"), encoding="utf-8").read()
    exact, patterns = set(), []
    for name in ("KNOWN_ENGLISH", "KNOWN_TECHNICAL"):
        found = re.search(name + r" = Set\.of\((.*?\")\);", src, re.S)  # ends on a closing quote: texts may hold ");"
        if not found: continue
        block = found.group(1)
        exact |= {json.loads(x) for x in re.findall(r'"(?:[^"\\]|\\.)*"', block)}
    for x in re.findall(r'text\.matches\(("(?:[^"\\]|\\.)*")\)', src): patterns.append(re.compile(json.loads(x)))
    return lambda t: t in exact or any(p.fullmatch(t) for p in patterns)


def scans_data(root):
    """Real reports (2.3.2, lot 1, PetClinic 28ea39c) plus one crafted from PetClinic: unknown stored text, hostile text."""
    scans, ids = iso.load_fixture_reports(root)
    pc = json.loads(gzip.open(os.path.join(REPO, "tests/fixtures/petclinic-28ea39c/scan.json.gz")).read())
    json.dump(pc, open(os.path.join(scans, pc["id"] + ".json"), "w"), ensure_ascii=False)
    ids[pc["id"]] = {"version": "petclinic", "status": pc["status"], "project": pc["project"], "createdAt": pc["createdAt"]}
    crafted = json.loads(json.dumps(pc))
    crafted["id"] = "1c1c1c1c-0000-4000-8000-000000000001"
    crafted["project"] = "Projet « spécial » <script>alert(1)</script> & co"
    crafted["warnings"] = crafted["warnings"] + ["Avertissement inconnu rédigé par une version future : ne pas traduire à l’aveugle."] \
        + UNKNOWN_PLAIN[:2]
    crafted["recommendations"] = crafted["recommendations"] + UNKNOWN_PLAIN[2:]
    crafted["vulnerabilities"][0]["summary"] = "Résumé source <b>gras</b> & \"guillemets\" 'simples' — accentué"
    for v, payload in zip(crafted["vulnerabilities"][1:], FORMULAS): v["summary"] = payload
    json.dump(crafted, open(os.path.join(scans, crafted["id"] + ".json"), "w"), ensure_ascii=False)
    ids[crafted["id"]] = {"version": "crafted", "status": crafted["status"], "project": crafted["project"], "createdAt": crafted["createdAt"]}
    return scans, ids, crafted


def fetch(session, sid, route, lang=None):
    path = f"/api/v1/scans/{sid}/{route}" + (f"?lang={lang}" if lang else "")
    st, body, _ = session.server.raw("GET", path, cookie=session.cookie)
    return st, body


# Query → expected status, on each of the five routes (contre-audit PR #55).
LANG_QUERIES = {"": 200, "lang=fr": 200, "lang=en": 200, "lang=": 400, "lang": 400, "lang=de": 400, "lang=fr&lang=en": 400,
                "lang=en&lang=en": 400, "lang=EN": 400, "lang=fr-FR": 400, "lang=%20en": 400}


def raw_bytes(session, sid, route, lang=None, query=None):
    import urllib.request, urllib.error
    if query is None: query = f"lang={lang}" if lang else ""
    path = f"/api/v1/scans/{sid}/{route}" + (f"?{query}" if query else "")
    req = urllib.request.Request(session.server.base + path, method="GET")
    req.add_header("Origin", session.server.base); req.add_header("Cookie", session.cookie)
    try:
        with session.server.opener.open(req, timeout=60) as r: return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, e.read()


def visible_text(page):
    page = re.sub(r"(?s)<style.*?</style>", " ", page)
    return html.unescape(re.sub(r"(?s)<[^>]+>", " ", page))


def residue(page, scan):
    """French words left in an English report, outside source data, code blocks and marked passages."""
    page = re.sub(r"(?s)<pre>.*?</pre>", " ", page)
    page = re.sub(r"(?s)<span class='original'[^>]*>.*?</span>", " ", page)
    text = visible_text(page)
    data = [scan["project"]] + [v.get("summary", "") for v in scan["vulnerabilities"]]
    for d in sorted({x for x in data if x}, key=len, reverse=True): text = text.replace(d, " ")
    hits = FRENCH_WORDS.findall(text) + ACCENTS.findall(text)
    hits += [m.strip() for m in re.findall(r"\w\s[;:](?=\s)", text)]  # French spacing before ; and :
    return hits, text


def business(page):
    """What must not change with the language: identifiers, numbers that carry meaning, code."""
    text = visible_text(re.sub(r"(?s)<pre>.*?</pre>", " ", page))
    norm = lambda x: x.replace(",", ".").replace("\u202f", "").replace("\xa0", "").replace(" ", "")
    return {
        "cve": sorted(re.findall(r"CVE-\d{4}-\d{4,}", text)),
        "ghsa": sorted(re.findall(r"GHSA-[\w]{4}-[\w]{4}-[\w]{4}", text)),
        "coordinates": sorted(re.findall(r"\b[a-z][\w-]*(?:\.[\w-]+)+:[\w.-]+", text)),
        "triage": sorted(re.findall(r"\bP[0-3]\b", text)),
        "severity": sorted(re.findall(r"\b(?:CRITICAL|HIGH|MEDIUM|LOW|UNKNOWN|NONE)\b", text)),
        "status": sorted(re.findall(r"\b(?:CHECKED|PARTIAL|NOT_CHECKED|DECLARED_GRAPH|PARTIAL_GRAPH)\b", text)),
        "cvss": sorted(re.findall(r"\b\d{1,2}\.\d/10\b", text)),
        "percent": sorted(norm(x) for x in re.findall(r"\d{1,3}[.,]\d\s?%", text)),
        "dates": sorted(re.findall(r"\b20\d\d-\d\d-\d\d\b", text)),
        "pre": re.findall(r"(?s)<pre>.*?</pre>", page),
    }


def rows(text):
    return list(csv.reader(io.StringIO(text.lstrip("\ufeff"))))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-baseline", action="store_true")
    ap.add_argument("--report", default=os.path.join(REPO, "build/report-i18n-1c1.json"))
    ap.add_argument("--jars", default="")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--no-browser", action="store_true", help="skip R11/R12 (PDF and interface); the CI browser job runs them")
    a = ap.parse_args()
    work = tempfile.mkdtemp(prefix="lot 1C-1 ")
    t0 = time.time()
    jars = {}
    try:
        if a.jars:
            jars = {p: os.path.join(a.jars, p + ".jar") for p in ("standard", "consultation", "java-patch")}
        else:
            copy = os.path.join(work, "copie")
            iso.copy_repo(copy)
            for p in ("standard", "consultation", "java-patch"):
                code, out, jar = iso.package(copy, p)
                if not jar: raise SystemExit(f"construction {p} impossible : {out[-600:]}")
                jars[p] = jar
        data_root = os.path.join(work, "données")
        scans, ids, crafted = scans_data(data_root)
        before = iso.snapshot(data_root)
        trap = iso.Trap()
        with iso.Server(jars["standard"], scans, os.path.join(work, "travail"), trap=trap) as s:
            viewer = s.login("VIEWER")
            bodies = {sid: {r: raw_bytes(viewer, sid, r)[1] for r in ROUTES} for sid in sorted(ids)}
            # Print PR: the only change to the HTML report is one print rule. Each report must carry it exactly once and,
            # with it removed, match main 8db839c byte for byte; the 4 CSV are compared as they are. The reference file
            # is never regenerated.
            def strip_rules(body):
                for rule in ADDED_RULES: body = body.replace(rule.encode(), b"")
                return body
            rule_count = {sid: [b["report"].count(rule.encode()) for rule in ADDED_RULES] for sid, b in bodies.items()}
            hashes = {sid: {r: hashlib.sha256(strip_rules(b[r]) if r == "report" else b[r]).hexdigest() for r in ROUTES}
                      for sid, b in bodies.items()}
            if a.write_baseline:
                real = {sid: h for sid, h in hashes.items() if ids[sid]["version"] != "crafted"}
                os.makedirs(os.path.dirname(BASELINE), exist_ok=True)
                json.dump({"source": "main 8db839c, rapports par défaut", "sha256": real}, open(BASELINE, "w"), indent=1, sort_keys=True)
                print(f"empreintes de référence écrites : {BASELINE} ({len(real)} rapports × {len(ROUTES)} sorties)"); return
            base = json.load(open(BASELINE))["sha256"]
            # PR 3 changes the report's wording on purpose. The 4 CSV stay byte for byte; the report must equal the
            # reference of main 9fcf1c0 (itself authenticated by this 8db839c baseline, see report_wording_p3 W1) except
            # in the wording regions that PR 3 lists, figures shared by both versions equal. No reference is regenerated.
            import report_wording_p3 as wording
            ref_sha, ref = wording.load_reference()
            stored_scans = wording.load_scans()
            diff = [f"{sid[:8]} {r}" for sid in base for r in ROUTES if r != "report" and hashes.get(sid, {}).get(r) != base[sid][r]]
            for sid in base:
                if hashes.get(sid, {}).get("report") == base[sid]["report"]: continue
                plan = json.loads(raw_bytes(viewer, sid, "remediations")[1])   # the plan the API serves, for the figures of each region
                ok_w, _, why = wording.compare(ref["reports"][sid + ".fr"], bodies[sid]["report"].decode("utf-8"), plan, stored_scans[sid])
                if not ok_w or ref_sha != wording.REFERENCE_SHA256: diff.append(f"{sid[:8]} report : {why[:160]}")
            record("R1", "4 CSV par défaut identiques à main 8db839c ; rapport identique à la référence 9fcf1c0 aux seules différences de libellés autorisées (PR 3)",
                   f"{len(base) * len(ROUTES)} sorties conformes",
                   diff or f"{len(base) * len(ROUTES)} conformes", not diff, proof="tests/fixtures/report-i18n/baseline-sha256.json, tests/fixtures/report-wording/reference-9fcf1c0.json.gz")
            wrong = {sid[:8]: n for sid, n in rule_count.items() if n != [1] * len(ADDED_RULES)}
            record("R1", f"règles CSS ajoutées présentes une fois chacune dans chaque rapport ({len(ADDED_RULES)} règles)", f"{len(bodies)} rapports × {len(ADDED_RULES)}",
                   wrong or f"{len(bodies)}/{len(bodies)}", not wrong)
            diff = [f"{sid[:8]} {r}" for sid in ids for r in ROUTES if raw_bytes(viewer, sid, r, "fr")[1] != raw_bytes(viewer, sid, r)[1]]
            record("R2", "?lang=fr identique au défaut", "identique à l'octet", diff or "identique", not diff)
            all_scans = {sid: json.load(open(os.path.join(scans, sid + ".json"))) for sid in ids}
            known = known_as_is()
            for sid, meta in sorted(ids.items(), key=lambda x: x[1]["version"]):
                label = f"{meta['version']} {meta['status']} {sid[:8]}"
                st_fr, fr = fetch(viewer, sid, "report")
                st_en, en = fetch(viewer, sid, "report", "en")
                hits, _ = residue(en, all_scans[sid])
                unmarked = re.sub(r"(?s)<span class='original'[^>]*>.*?</span>", " ", en)
                stored_texts = all_scans[sid]["warnings"] + all_scans[sid]["recommendations"] \
                    + [v.get("severitySource", "") for v in all_scans[sid]["vulnerabilities"]]
                verbatim = sorted({w for w in stored_texts if w and html.escape(w, quote=False) in unmarked and not known(w)})
                hits += [f"non signalé : {w}" for w in verbatim]
                page_lang = "en" if "<html lang='en'>" in en else "fr"
                record("R3", f"{label} : rapport anglais", "lang='en', aucun mot français hors données sources et passages marqués",
                       f"{st_en}, lang={page_lang}, {len(hits)} résidu(s) {sorted(set(h.lower() for h in hits))[:8]}",
                       st_en == 200 and page_lang == "en" and not hits)
                bf, be = business(fr), business(en)
                diffk = [k for k in bf if bf[k] != be[k]]
                record("R4", f"{label} : données métier FR = EN", "identifiants, scores, statuts, dates, blocs de code identiques",
                       diffk or f"{sum(len(v) for v in bf.values())} éléments identiques", not diffk and st_fr == 200)
                for r in ROUTES[1:]:
                    st1, f1 = fetch(viewer, sid, r); st2, f2 = fetch(viewer, sid, r, "en")
                    a1, a2 = rows(f1), rows(f2)
                    data_diff = [(i, j) for i in range(1, min(len(a1), len(a2))) for j in range(len(a1[i]))
                                 if j not in LABEL_COLUMNS[r] and j < len(a2[i]) and a1[i][j] != a2[i][j]]
                    header_fr = [h for h in a2[0] if ACCENTS.search(h) or FRENCH_WORDS.search(h)] if a2 else ["vide"]
                    labels_fr = [a2[i][j] for i in range(1, len(a2)) for j in LABEL_COLUMNS[r] if j < len(a2[i]) and ACCENTS.search(a2[i][j])]
                    ok = st2 == 200 and len(a1) == len(a2) and all(len(x) == len(y) for x, y in zip(a1, a2)) and not data_diff \
                         and a1[0] != a2[0] and not header_fr and not labels_fr and f2.startswith("\ufeff")
                    record("R5", f"{label} : {r} en anglais", "mêmes lignes et données ; en-têtes et libellés traduits",
                           f"{st2}, {len(a2)} lignes, données modifiées {data_diff[:3]}, en-têtes FR {header_fr[:3]}, libellés FR {labels_fr[:2]}", ok)
            sid0 = sorted(ids)[0]
            for r in ROUTES:
                default = raw_bytes(viewer, sid0, r)
                got = {q: raw_bytes(viewer, sid0, r, query=q) for q in LANG_QUERIES}
                wrong = [f"{q or 'aucun'} → {got[q][0]}" for q, want in LANG_QUERIES.items() if got[q][0] != want]
                if got["lang=fr"][1] != default[1] or got[""][1] != default[1]: wrong.append("fr ou absent ≠ défaut")
                if got["lang=en"][1] == default[1]: wrong.append("en = fr")
                record("R6", f"contrat ?lang sur {r}", "absent, fr, en : 200 ; vide, sans valeur, répété, inconnu, casse : 400",
                       wrong or f"{len(LANG_QUERIES)} cas conformes", not wrong)
            st, en = fetch(viewer, crafted["id"], "report", "en")
            marked = [html.unescape(m) for m in re.findall(r"<span class='original'[^>]*>([^<]*)</span>", en)]
            expected = ["Avertissement inconnu rédigé par une version future : ne pas traduire à l’aveugle."] + UNKNOWN_PLAIN
            missing = [w for w in expected if w not in marked]
            record("R7", "textes enregistrés inconnus (rapport anglais)", "conservés tels quels, signalés comme non traduits (5 cas, dont 4 sans accent)",
                   missing and f"non signalés : {missing}" or f"{len(marked)} passage(s) signalé(s)", not missing and "not translated" in en.lower())
            st, fr = fetch(viewer, crafted["id"], "report")
            ok = all(x not in page for page in (fr, en) for x in ("<script>alert", "<b>gras</b>")) \
                and "Résumé source &lt;b&gt;gras&lt;/b&gt;" in en and "Projet « spécial »" in html.unescape(en) and "spécial" in fr
            record("R8", "accents, UTF-8 et échappement (FR et EN)", "accents intacts, balises échappées dans les deux langues", "conforme" if ok else "non conforme", ok)
            for lang in ("fr", "en"):
                bad, seen = [], 0
                for r in ROUTES[1:]:
                    st, c = fetch(viewer, crafted["id"], r, lang)
                    for row in rows(c)[1:]:
                        for cell in row:
                            if cell.lstrip()[:1] in ("=", "+", "-", "@") or cell[:1] in ("\t", "\r"): bad.append(f"{r}: {cell[:30]!r}")
                    if r == "vulnerabilities.csv":
                        cells = [x for row in rows(c)[1:] for x in row]
                        for f in FORMULAS:
                            flat = f.replace("\r", " ").replace("\n", " ")
                            want = "'" + flat if flat.lstrip()[:1] in ("=", "+", "-", "@") else flat  # a cell starting with a letter is inert
                            if want in cells: seen += 1
                            else: bad.append(f"charge non neutralisée ou absente : {f[:20]!r}")
                record("R8", f"CSV {lang} : injection de formules neutralisée", f"{len(FORMULAS)} charges préfixées par ', aucune cellule exécutable dans les 4 CSV",
                       bad[:4] or f"{seen}/{len(FORMULAS)} neutralisées, 0 cellule exécutable", not bad and seen == len(FORMULAS))
            st, c = fetch(viewer, crafted["id"], "vulnerabilities.csv", "en")
            record("R8", "CSV anglais : UTF-8", "BOM UTF-8, accents des données intacts", c[:40].encode("unicode_escape").decode()[:60],
                   c.startswith("\ufeff") and "accentué" in c)
            log = s.close()
        trap.close()
        record("R10", "aucun rapport réécrit", "dossier de données identique", "identique" if iso.snapshot(data_root) == before else "modifié",
               iso.snapshot(data_root) == before)
        record("R10", "aucun appel réseau", "0 tentative", trap.hits or "0", not trap.hits and "Exception" not in log)
        # R9: every distribution serves both languages.
        for p in ("java-patch", "consultation"):
            with iso.Server(jars[p], scans, os.path.join(work, f"travail {p}")) as s:
                v = s.login("VIEWER")
                st, en = fetch(v, sid0, "report", "en"); st2, c = fetch(v, sid0, "remediations.csv", "en")
                st3, fr = fetch(v, sid0, "report")
                record("R9", f"{p} : rapport et CSV dans les deux langues", "200, lang='en' et lang='fr'", f"{st}, {st2}, {st3}",
                       st == st2 == st3 == 200 and "<html lang='en'>" in en and "<html lang='fr'>" in fr)
        # R10, R11, R12 in a browser.
        if a.no_browser:
            print("R11/R12 (PDF, interface) : exécutés par le job navigateur de la CI")
        else:
            try: browser_checks(jars["standard"], scans, ids, work)
            except Exception as ex: record("R11", "navigateur", "sans exception", f"{type(ex).__name__}: {ex}"[:300], False)
    finally:
        os.makedirs(os.path.dirname(a.report), exist_ok=True)
        json.dump({"seconds": round(time.time() - t0, 1), "results": iso.RESULTS}, open(a.report, "w"), ensure_ascii=False, indent=1)
        if not a.keep: shutil.rmtree(work, ignore_errors=True)
    failed = [r for r in iso.RESULTS if not r["ok"]]
    print(f"\n{len(iso.RESULTS) - len(failed)}/{len(iso.RESULTS)} vérifications 1C-1 réussies en {time.time() - t0:.0f} s ; rapport : {a.report}")
    sys.exit(1 if failed else 0)


PRINT_FACTS = {}
# The single print rule added by the print PR, exactly as written in HtmlReport.PRINT_CODE_WRAP.
PRINT_RULE = "pre{white-space:pre-wrap;overflow-wrap:anywhere}"
# Screen only (HtmlReport.SCREEN_ONLY): code blocks scroll in their box, long list words may break. Print is untouched.
SCREEN_WRAPPER = "@media screen{pre{overflow-x:auto;max-width:100%}li{overflow-wrap:anywhere}}"
# Every CSS addition to the HTML report since main 8db839c (print rule of #56, screen wrapper of #57); R1 removes each,
# present exactly once, and compares with the unchanged reference.
ADDED_RULES = [PRINT_RULE, SCREEN_WRAPPER]
# Screen widths checked by R13: small and common phones, tablet, laptop, large desktop.
SCREEN_WIDTHS = [(360, 740), (390, 844), (768, 1024), (1280, 800), (1920, 1080)]
# A4 in PDF points and the margins the report is printed with (15 mm top/bottom, 12 mm left/right).
A4_W, A4_H, MARGIN_X, MARGIN_Y = 595.28, 841.89, 12 / 25.4 * 72, 15 / 25.4 * 72
# Tolerance on word boxes against the printable box. pdftotext boxes span the font's full ascender and descender, which
# reach above the line box: measured up to 1.98 pt at the top of a page on the fixed report (PetClinic, Inter). The ink
# check of the margins below is strict (1 pt), so this tolerance cannot hide a real overflow.
EDGE_TOLERANCE_PT = 2.5
INK_MARGIN_PT = 1.0


def code_blocks_problems(blocks, pdf_text):
    """Every code block, whole, in order and occurrence by occurrence. Print may only ADD line breaks (pre-wrap wraps
    long lines, possibly inside a word): any other change fails, including a line whose end is intact but whose start
    or middle changed, a missing or reordered block, or a space of the original that is gone."""
    flat, where = [], []
    for i, ch in enumerate(pdf_text):
        if not ch.isspace(): flat.append(ch); where.append(i)
    flat = "".join(flat); cursor, problems = 0, []
    for n, block in enumerate(blocks):
        wanted = "".join(ch for ch in block if not ch.isspace())
        if not wanted: continue
        start = flat.find(wanted, cursor)
        if start < 0:
            problems.append(f"bloc {n + 1} absent ou modifié : {block.strip().splitlines()[0][:50]!r}"); continue
        # The spaces of the original must still be there (as a space or a line break) between the same characters.
        k = start
        for i, ch in enumerate(block):
            if ch.isspace(): continue
            if i + 1 < len(block) and block[i + 1].isspace() and any(not c.isspace() for c in block[i + 1:]):
                a, b = where[k], where[k + 1]
                if not any(c.isspace() for c in pdf_text[a + 1:b]):
                    problems.append(f"bloc {n + 1} : espace disparu après {block[max(0, i - 15):i + 1]!r}"); break
            k += 1
        cursor = start + len(wanted)
    return problems


def pdf_words(bbox_xml):
    """(page, xMin, yMin, xMax, yMax, word) for every word pdftotext -bbox finds."""
    words = []
    for page, body in enumerate(re.findall(r"(?s)<page [^>]*>(.*?)</page>", bbox_xml), start=1):
        for x0, y0, x1, y1, w in re.findall(r'<word xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">(.*?)</word>', body):
            words.append((page, float(x0), float(y0), float(x1), float(y1), html.unescape(w)))
    return words


def outside_printable(words):
    """Words reaching beyond any of the four edges of the printable box (page minus margins, tolerance included)."""
    t = EDGE_TOLERANCE_PT
    # Vertically the overshoot grows with the font size: a heading at the top of a page reaches 2.72 pt above the margin
    # (h2 of 18 pt, box 30.7 pt, PR 3). Hence 10 % of the word's box height when larger; the ink check stays at 1 pt.
    return [w for w in words if w[1] < MARGIN_X - t or w[3] > A4_W - MARGIN_X + t
            or w[2] < MARGIN_Y - max(t, 0.1 * (w[4] - w[2])) or w[4] > A4_H - MARGIN_Y + max(t, 0.1 * (w[4] - w[2]))]


def unpainted_words(pdf, words, pages, dpi=110):
    """Visual clipping: a word in the text layer whose box holds no ink once the page is rendered (drawn under a clip).
    Rendered with pdftoppm as greyscale PGM, read without any image library."""
    missing = []
    for page in pages:
        base = os.path.join(os.path.dirname(pdf), f"rognage-{os.path.basename(pdf)}-{page}")
        subprocess.run(["pdftoppm", "-gray", "-r", str(dpi), "-f", str(page), "-l", str(page), "-singlefile", pdf, base], check=True)
        raw = open(base + ".pgm", "rb").read()
        head = re.match(rb"P5\s+(\d+)\s+(\d+)\s+(\d+)\s", raw)
        width, height, pixels = int(head.group(1)), int(head.group(2)), raw[head.end():]
        k = dpi / 72
        for w in (w for w in words if w[0] == page and w[5].strip()):
            xa, xb = max(0, int(w[1] * k)), min(width, int(w[3] * k) + 1)
            ya, yb = max(0, int(w[2] * k)), min(height, int(w[4] * k) + 1)
            if xa >= xb or ya >= yb or min(min(pixels[y * width + xa:y * width + xb]) for y in range(ya, yb)) > 160:
                missing.append(w)
    return missing


def margin_ink(pdf, dpi=60):
    """Visual check of every page: the four margin strips (printable box + 1 pt outside) must hold no ink. Text cut at the
    page edge or drawn into the margin is caught here even when the text layer looks complete."""
    base = os.path.join(os.path.dirname(pdf), f"marges-{os.path.basename(pdf)}")
    subprocess.run(["pdftoppm", "-gray", "-r", str(dpi), pdf, base], check=True)
    k, found = dpi / 72, []
    for name in sorted(f for f in os.listdir(os.path.dirname(pdf)) if f.startswith(os.path.basename(base)) and f.endswith(".pgm")):
        raw = open(os.path.join(os.path.dirname(pdf), name), "rb").read()
        head = re.match(rb"P5\s+(\d+)\s+(\d+)\s+(\d+)\s", raw)
        width, height, px = int(head.group(1)), int(head.group(2)), raw[head.end():]
        xl, xr = int((MARGIN_X - INK_MARGIN_PT) * k), int((A4_W - MARGIN_X + INK_MARGIN_PT) * k) + 1
        yt, yb = int((MARGIN_Y - INK_MARGIN_PT) * k), int((A4_H - MARGIN_Y + INK_MARGIN_PT) * k) + 1
        page = int(re.search(r"-(\d+)\.pgm$", name).group(1))
        for side, xs, ys in (("gauche", range(0, xl), range(height)), ("droite", range(xr, width), range(height)),
                             ("haut", range(width), range(0, yt)), ("bas", range(width), range(yb, height))):
            if any(px[y * width + x] < 200 for y in ys for x in xs): found.append((page, side))
    return found


def edge_margins(words):
    """Per edge, the smallest distance (pt) between a word box and the printable box; negative: the box reaches the margin."""
    if not words: return {}
    return {"gauche": round(min(w[1] for w in words) - MARGIN_X, 2), "droite": round(A4_W - MARGIN_X - max(w[3] for w in words), 2),
            "haut": round(min(w[2] for w in words) - MARGIN_Y, 2), "bas": round(A4_H - MARGIN_Y - max(w[4] for w in words), 2)}


# Negative clipping tests (PR 3): print-only elements in a copy of the real report, pushed past an edge of the printable
# box. Chromium clips what lies in the margins, so a cut word is half drawn: its ink touches the edge and its text-layer
# box crosses it. Each cut case must first show, on the rendered page, that its ink really touches the edge (precondition,
# whatever the font), then be caught by the word boxes. Two controls (a heading resting on the top edge, one resting on the
# bottom edge) must not be flagged, and their measured gap between box and ink must exceed the tolerance: then no ink can
# be cut by an amount the tolerance would hide, for the font this browser uses.
CLIP_CASES = {
    "haut : titre de 18 pt remonté de 2,5 mm (encre coupée)": ("ROGNAGEHAUT", "top", "position:fixed;top:-2.5mm;left:30mm;font-size:18pt;font-weight:700;line-height:1", True),
    "bas : titre de 18 pt descendu de 2,5 mm (encre coupée)": ("ROGNAGEBASTITRE", "bottom", "position:fixed;bottom:-2.5mm;left:30mm;font-size:18pt;font-weight:700;line-height:1", True),
    "bas : texte de 9 pt descendu de 1,5 mm (encre coupée)": ("ROGNAGEBAS", "bottom", "position:fixed;bottom:-1.5mm;left:30mm;font-size:9pt;line-height:1", True),
    "gauche : texte de 9 pt décalé de 1,5 mm (encre coupée)": ("ROGNAGEGAUCHE", "left", "position:fixed;top:120mm;left:-1.5mm;font-size:9pt", True),
    "droite : texte de 9 pt décalé de 1,5 mm (encre coupée)": ("ROGNAGEDROITE", "right", "position:fixed;top:140mm;right:-1.5mm;font-size:9pt", True),
    "témoin haut : titre de 18 pt posé sur le bord (non signalé)": ("TEMOINHAUT", "top", "position:fixed;top:0;left:30mm;font-size:18pt;font-weight:700;line-height:1.55", False),
    "témoin bas : titre de 18 pt posé sur le bord (non signalé)": ("TEMOINBAS", "bottom", "position:fixed;bottom:0;left:30mm;font-size:18pt;font-weight:700;line-height:1.55", False),
}


def ink_extent(pdf, word, dpi=144):
    """The ink of one word on page 1, in pt: (left, top, right, bottom), read from the rendered page inside its text box."""
    base = os.path.join(os.path.dirname(pdf), f"encre-{os.path.basename(pdf)}")
    subprocess.run(["pdftoppm", "-gray", "-r", str(dpi), "-f", "1", "-l", "1", "-singlefile", pdf, base], check=True)
    raw = open(base + ".pgm", "rb").read()
    head = re.match(rb"P5\s+(\d+)\s+(\d+)\s+(\d+)\s", raw)
    width, height, px = int(head.group(1)), int(head.group(2)), raw[head.end():]
    k = dpi / 72
    xa, xb = max(0, int(word[1] * k) - 2), min(width, int(word[3] * k) + 3)
    ya, yb = max(0, int(word[2] * k) - 2), min(height, int(word[4] * k) + 3)
    dark = [(x, y) for y in range(ya, yb) for x in range(xa, xb) if px[y * width + x] < 128]
    if not dark: return None
    return (min(x for x, _ in dark) / k, min(y for _, y in dark) / k, (max(x for x, _ in dark) + 1) / k, (max(y for _, y in dark) + 1) / k)


def ink_cut(ink, edge, near=0.75):
    """True when the ink reaches the edge of the printable box (within near pt): the glyphs are clipped there."""
    if not ink: return False
    return {"top": ink[1] <= MARGIN_Y + near, "bottom": ink[3] >= A4_H - MARGIN_Y - near,
            "left": ink[0] <= MARGIN_X + near, "right": ink[2] >= A4_W - MARGIN_X - near}[edge]


def comparator_selftest():
    """Negative tests of the code comparison: each altered copy must be refused; an added print break must pass."""
    blocks = ["<dependency>\n  <groupId>org.springframework</groupId>\n  <version>5.3.39</version>\n</dependency>",
              "implementation 'ch.qos.logback:logback-core:1.2.13' // ch.qos.logback:logback-core 1.2.10 -> 1.2.13 (PATCH, 6 avis)"]
    good = "Avant\n" + blocks[0] + "\ntexte\n" + blocks[1].replace("logback-core 1.2.10", "logback-\ncore 1.2.10") + "\nfin"
    cases = {
        "repli ajouté par l'impression (accepté)": (good, True),
        "début de ligne altéré, fin intacte": (good.replace("implementation 'ch.qos", "testImplementation 'ch.qos"), False),
        "milieu de ligne altéré, fin intacte": (good.replace("<groupId>org.springframework</groupId>", "<groupId>org.spring.framework</groupId>"), False),
        "ligne supprimée": (good.replace("  <version>5.3.39</version>\n", ""), False),
        "blocs inversés": ("Avant\n" + blocks[1] + "\n" + blocks[0], False),
        "espace d'origine disparu": (good.replace("// ch.qos", "//ch.qos"), False),
    }
    return {name: (not code_blocks_problems(blocks, text)) == ok for name, (text, ok) in cases.items()}


def browser_checks(jar, scans, ids, work):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        record("R11", "navigateur", "Playwright disponible", "absent", False); return
    import browser_1b as bb
    pc = next(sid for sid, m in ids.items() if m["version"] == "petclinic")
    scans_by_id = {pc: json.load(open(os.path.join(scans, pc + ".json")))}
    with iso.Server(jar, scans, os.path.join(work, "travail navigateur")) as s, sync_playwright() as pw:
        exe = bb.chrome()
        browser = pw.chromium.launch(headless=True, executable_path=exe, args=["--no-proxy-server"]) if exe else pw.chromium.launch(headless=True)
        page = browser.new_context().new_page()
        # The printable width of A4 with 12 mm side margins: 186 mm = 703 CSS px at 96 dpi. Layout is measured there.
        a4 = browser.new_context(viewport={"width": 703, "height": 1000})
        bb.login(page, s.base, s.codes, "VIEWER")
        external = []
        for lang in ("fr", "en"):
            # The route answers with a download: its HTML is loaded as the file a client would open, with no base address.
            report = fetch(s.login("VIEWER"), pc, "report", "en" if lang == "en" else None)[1]
            p = a4.new_page()
            p.on("request", lambda r: external.append(r.url) if not r.url.startswith("data:") and r.url != "about:blank" else None)
            p.set_content(report, wait_until="load")
            p.emulate_media(media="print")
            # Print PR: at A4 width, no element (code blocks and tables included) may be wider than its box, and the document
            # may not be wider than the page: a wider document makes Chromium shrink the whole page.
            overflow = p.evaluate("""() => [...document.querySelectorAll('body *')].filter(e => e.scrollWidth > e.clientWidth + 1)
                .map(e => `${e.tagName.toLowerCase()} ${e.scrollWidth}>${e.clientWidth}`)""")
            body_w = p.evaluate("() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]")
            # Table readability: no cell narrower than 4 characters of its own font.
            narrow = p.evaluate("""() => [...document.querySelectorAll('td, th')].filter(c => c.textContent.trim() &&
                c.clientWidth < 4 * parseFloat(getComputedStyle(c).fontSize)).length""")
            pdf = os.path.join(work, f"rapport-petclinic-{lang}.pdf")
            p.pdf(path=pdf, format="A4", print_background=True, margin={"top": "15mm", "bottom": "15mm", "left": "12mm", "right": "12mm"})
            pages = int(re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", pdf], capture_output=True, text=True).stdout).group(1))
            text = subprocess.run(["pdftotext", "-layout", pdf, "-"], capture_output=True, text=True).stdout
            widths = subprocess.run(["pdftotext", "-bbox", pdf, "-"], capture_output=True, text=True).stdout
            words = pdf_words(widths)
            beyond = outside_printable(words)
            edges = edge_margins([w for w in words if w[5].strip()])
            tall_top = sorted((round(w[2] - MARGIN_Y, 2), w[0], w[5], round(w[4] - w[2], 1)) for w in words if w[2] < MARGIN_Y)[:3]
            record("R11", f"impression {lang.upper()} : mesure des quatre bords (boîtes de mots, pt ; négatif = dans la marge)",
                   "gauche, droite ≥ −2,5 ; haut, bas ≥ −max(2,5 ; 10 % de la hauteur du mot) ; encre des marges contrôlée à 1 pt ci-dessus",
                   {"bords": edges, "mots au-dessus de la marge haute (écart, page, mot, hauteur)": tall_top}, not beyond)
            # No identifier lost: every advisory id, alias and component coordinate of the scan is in the PDF text, line
            # breaks inside a narrow cell rejoined (a long coordinate may wrap; it must not disappear).
            compact = re.sub(r"\s+", "", subprocess.run(["pdftotext", "-raw", pdf, "-"], capture_output=True, text=True).stdout)
            scan_pc = scans_by_id[pc]
            expected_ids = {x for v in scan_pc["vulnerabilities"] for x in [v["id"], *v.get("aliases", [])]} \
                | {v["component"] for v in scan_pc["vulnerabilities"]}
            missing_ids = sorted(x for x in expected_ids if re.sub(r"\s+", "", x) not in compact)
            ids_ok = not missing_ids
            # Code blocks whole, in order, occurrence by occurrence; only line breaks added by printing are neutralised.
            raw_text = subprocess.run(["pdftotext", "-raw", pdf, "-"], capture_output=True, text=True).stdout
            blocks = [html.unescape(b) for b in re.findall(r"(?s)<pre>(.*?)</pre>", report)]
            lines = [l for b in blocks for l in b.split("\n") if l.strip()]
            lost = code_blocks_problems(blocks, raw_text)
            # Visual clipping on the pages holding the five longest Gradle lines: every word there must be painted.
            longest = sorted((l.strip() for b in blocks if "dependencies {" in b or "implementation" in b for l in b.split("\n")), key=len)[-5:]
            tails = {l.split()[-1] for l in longest}
            clip_pages = sorted({w[0] for w in words if w[5] in tails})
            unpainted = unpainted_words(pdf, words, clip_pages)
            inked = margin_ink(pdf)
            heights = [float(a) - float(c) for c, a in re.findall(r'yMin="([\d.]+)" xMax="[\d.]+" yMax="([\d.]+)"', widths)]
            median_h = sorted(heights)[len(heights) // 2] if heights else 0
            exec_ok = "Executive summary" in text if lang == "en" else "Synthèse" in text
            record("R11", f"impression PDF {lang.upper()}",
                   f"A4 : 0 élément plus large que sa boîte, document à la largeur de la page, 0 mot hors de la zone imprimable (4 bords, "
                   f"tolérance {EDGE_TOLERANCE_PT} pt), marges sans encre sur toutes les pages, blocs de code complets dans l'ordre, 0 mot rogné sur les pages des lignes Gradle "
                   "les plus longues, cellules lisibles, identifiants et synthèse présents",
                   f"{pages} pages, {len(overflow)} débordement(s) {overflow[:3]}, document {body_w[0]} px pour {body_w[1]}, "
                   f"{len(beyond)} mot(s) hors zone {[w[5] for w in beyond[:3]]}, {len(blocks) - len({x.split(' ')[1] for x in lost})}/{len(blocks)} blocs "
                   f"({len(lines)} lignes) intacts {lost[:2]}, {len(unpainted)} mot(s) rogné(s) sur les pages {clip_pages}, "
                   f"encre dans les marges : {len(inked)} {inked[:3]}, "
                   f"{len(expected_ids) - len(missing_ids)}/{len(expected_ids)} identifiants "
                   f"{missing_ids[:3] if missing_ids else ''}, {narrow} cellule(s) trop étroite(s), hauteur médiane des mots {median_h:.2f} pt",
                   pages > 0 and not overflow and body_w[0] <= body_w[1] and not beyond and not lost and not unpainted and clip_pages and not inked
                   and not narrow and ids_ok and exec_ok)
            PRINT_FACTS[lang] = {"pages": pages, "median_word_pt": round(median_h, 2), "code_lines": len(lines)}
            os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
            shutil.copy2(pdf, os.path.join(REPO, "build", os.path.basename(pdf)))
            p.close()
        for lang in ("fr", "en"):
            report_l = fetch(s.login("VIEWER"), pc, "report", lang)[1]
            reference_l = report_l.replace(SCREEN_WRAPPER, "")  # this report without the screen wrapper of #57 (same text)
            expected = [html.unescape(b) for b in re.findall(r"(?s)<pre>(.*?)</pre>", report_l)]
            reference_blocks = [html.unescape(b) for b in re.findall(r"(?s)<pre>(.*?)</pre>", reference_l)]
            gradle = next(i for i, b in enumerate(expected) if "dependencies {" in b and "implementation(" in b)

            # 1. Print unchanged: every computed style of every element, in print media, equals main 1c3c255's.
            styles = {}
            for name, doc in (("PR", report_l), ("1c3c255", reference_l)):
                p = a4.new_page(); p.set_content(doc, wait_until="load"); p.emulate_media(media="print")
                styles[name] = p.evaluate("""() => [...document.querySelectorAll('*')].map(e => {
                    const cs = getComputedStyle(e); let out = e.tagName;
                    for (let i = 0; i < cs.length; i++) out += '|' + cs[i] + ':' + cs.getPropertyValue(cs[i]);
                    return out; })""")
                p.close()
            diff = [i for i, (a, b) in enumerate(zip(styles["PR"], styles["1c3c255"])) if a != b]
            record("R11", f"impression {lang.upper()} : styles calculés identiques à main 1c3c255",
                   "chaque propriété calculée de chaque élément, en médias print, égale à celle du rapport de référence",
                   diff[:3] or f"{len(styles['PR'])} éléments identiques",
                   not diff and len(styles["PR"]) == len(styles["1c3c255"]))

            # 2. Screen at five widths, plus the same checks on the report without the screen wrapper (negative).
            def screen_check(doc, w, h):
                ctx = browser.new_context(viewport={"width": w, "height": h}, is_mobile=w < 768, has_touch=w < 768)
                p = ctx.new_page(); p.set_content(doc, wait_until="load")
                m = p.evaluate("""(g) => {
                  const pres = [...document.querySelectorAll('pre')], t = pres[g];
                  const before = window.scrollX, wide = t.scrollWidth > t.clientWidth + 1;
                  t.scrollLeft = t.scrollWidth;                       // to the far right end of the known Gradle block
                  return {inner: window.innerWidth, client: document.documentElement.clientWidth,
                          doc: document.documentElement.scrollWidth, wide, ox: getComputedStyle(t).overflowX,
                          ws: getComputedStyle(t).whiteSpace, end: Math.abs(t.scrollLeft + t.clientWidth - t.scrollWidth) <= 1,
                          right: t.getBoundingClientRect().right, pageMoved: window.scrollX !== before,
                          texts: pres.map(e => e.textContent),
                          others: [...document.querySelectorAll('body *')].filter(e => !e.closest('pre')
                            && e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).overflowX === 'visible').map(e => e.tagName.toLowerCase())}; }""", gradle)
                ctx.close()
                bad = []
                if m["inner"] != w: bad.append(f"{w}px : fenêtre réelle {m['inner']} px")
                if m["doc"] > m["client"]: bad.append(f"{w}px : page {m['doc']} px pour {m['client']}")
                if not m["wide"] and w in (360, 1280): bad.append(f"{w}px : bloc Gradle pas plus large que sa boîte (test sans objet)")
                if m["wide"] and not (m["ox"] in ("auto", "scroll") and m["end"] and not m["pageMoved"]):
                    bad.append(f"{w}px : extrémité droite du bloc Gradle non atteinte dans sa boîte")
                if m["right"] > m["client"] + 1: bad.append(f"{w}px : bloc Gradle dépasse l'écran")
                if m["ws"] != "pre": bad.append(f"{w}px : code replié à l'écran ({m['ws']})")
                if m["texts"] != expected or m["texts"] != reference_blocks: bad.append(f"{w}px : contenu des blocs différent du code généré")
                if m["others"]: bad.append(f"{w}px : autres éléments débordants {m['others'][:3]}")
                return bad
            problems = [x for w, h in SCREEN_WIDTHS for x in screen_check(report_l, w, h)]
            record("R13", f"écran {lang.upper()} : défilement limité aux blocs de code ({', '.join(str(w) for w, _ in SCREEN_WIDTHS)} px)",
                   "fenêtre à la largeur attendue ; page jamais plus large ; bloc Gradle plus large que sa boîte à 360 et 1280 px, "
                   "extrémité droite atteinte sans déplacer la page ; code non replié, identique au code généré et à main ; aucun autre débordement",
                   problems[:4] or f"{len(SCREEN_WIDTHS)} largeurs conformes", not problems)
            neg = [x for w, h in ((360, 740), (1280, 800)) for x in screen_check(reference_l, w, h)]
            record("R13", f"test négatif écran {lang.upper()} : sans le bloc @media screen (impression gardée), le défaut réapparaît",
                   "la page redevient plus large que l'écran à 360 et 1280 px", neg[:3] or "aucun défaut détecté",
                   any("page " in x for x in neg) and sum("page " in x for x in neg) == 2)

            # 3. Real input in Chromium: keyboard (Tab to the block, then arrow keys) and a touch swipe on a phone.
            ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            p = ctx.new_page(); p.set_content(report_l, wait_until="load")
            tabs = 0
            while tabs < 800 and not p.evaluate("(g) => document.activeElement === document.querySelectorAll('pre')[g]", gradle):
                p.keyboard.press("Tab"); tabs += 1
            reached = p.evaluate("(g) => document.activeElement === document.querySelectorAll('pre')[g]", gradle)
            for _ in range(25): p.keyboard.press("ArrowRight")
            p.wait_for_timeout(300)  # arrow keys scroll smoothly: measure once the movement is over
            k = p.evaluate("(g) => [document.querySelectorAll('pre')[g].scrollLeft, window.scrollX]", gradle)
            ctx.close()
            record("R13", f"clavier {lang.upper()} (Chromium) : bloc Gradle atteint par Tab, défilé par les flèches",
                   "bloc focalisable par Tab ; flèche droite → défilement du bloc, page immobile",
                   f"atteint en {tabs} Tab ; défilement du bloc {k[0]} px, page {k[1]} px" if reached else f"non atteint après {tabs} Tab",
                   reached and k[0] > 0 and k[1] == 0)
            ctx = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
            p = ctx.new_page(); p.set_content(report_l, wait_until="load")
            box = p.evaluate("""(g) => { const t = document.querySelectorAll('pre')[g]; t.scrollIntoView({block: 'center'});
                const r = t.getBoundingClientRect(); return [r.left + r.width * 0.8, r.top + Math.min(r.height / 2, 200)]; }""", gradle)
            # Raw touch events (finger down, 20 moves to the left, finger up), as a touchscreen sends them. Chromium's
            # high-level synthesizeScrollGesture does not scroll in headless mode, so it is not used.
            cdp = ctx.new_cdp_session(p)
            cdp.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [{"x": box[0], "y": box[1]}]})
            for i in range(1, 21):
                cdp.send("Input.dispatchTouchEvent", {"type": "touchMove", "touchPoints": [{"x": box[0] - 12 * i, "y": box[1]}]})
            cdp.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
            p.wait_for_timeout(300)
            t = p.evaluate("(g) => [document.querySelectorAll('pre')[g].scrollLeft, window.scrollX]", gradle)
            ctx.close()
            record("R13", f"tactile {lang.upper()} (Chromium, 390 px) : glissement horizontal sur le bloc Gradle",
                   "événements tactiles (appui, glissement de 240 px vers la gauche, relâchement) → défilement du bloc, page immobile", f"défilement du bloc {t[0]} px, page {t[1]} px",
                   t[0] > 0 and t[1] == 0)
        selftest = comparator_selftest()
        record("R11", "test négatif du comparateur de blocs de code", "6 cas : un repli d'impression accepté ; début, milieu, ligne, ordre, espace altérés refusés",
               [k for k, ok in selftest.items() if not ok] or f"{sum(selftest.values())}/{len(selftest)} cas conformes", all(selftest.values()))
        # Negative test on a real PDF: the same report without the print rule (main before this PR) must be caught.
        report = fetch(s.login("VIEWER"), pc, "report")[1]
        main_report = report
        for rule in ADDED_RULES: main_report = main_report.replace(rule, "")  # this report without the CSS rules of #56 and #57
        p = a4.new_page(); p.set_content(main_report, wait_until="load"); p.emulate_media(media="print")
        neg_over = p.evaluate("() => [...document.querySelectorAll('body *')].filter(e => e.scrollWidth > e.clientWidth + 1).length")
        neg_pdf = os.path.join(work, "rapport-petclinic-sans-regle.pdf")
        p.pdf(path=neg_pdf, format="A4", print_background=True, margin={"top": "15mm", "bottom": "15mm", "left": "12mm", "right": "12mm"})
        p.close()
        neg_words = pdf_words(subprocess.run(["pdftotext", "-bbox", neg_pdf, "-"], capture_output=True, text=True).stdout)
        neg_blocks = [html.unescape(b) for b in re.findall(r"(?s)<pre>(.*?)</pre>", report)]
        neg_longest = sorted((l.strip() for b in neg_blocks if "dependencies {" in b or "implementation" in b for l in b.split("\n")), key=len)[-5:]
        neg_tails = {l.split()[-1] for l in neg_longest}
        neg_pages = sorted({w[0] for w in neg_words if w[5] in neg_tails})
        neg_out, neg_ink = outside_printable(neg_words), margin_ink(neg_pdf)
        neg_unpainted = unpainted_words(neg_pdf, neg_words, neg_pages)
        neg_raw = subprocess.run(["pdftotext", "-raw", neg_pdf, "-"], capture_output=True, text=True).stdout
        neg_lost = code_blocks_problems(neg_blocks, neg_raw)
        compact_neg = re.sub(r"\s+", "", neg_raw)
        neg_lines = [l.strip() for b in neg_blocks for l in b.split("\n") if l.strip()]
        neg_cut = [l for l in neg_lines if re.sub(r"\s+", "", l) not in compact_neg]
        old_flat = neg_raw.replace("\n", " ")
        old_check = [l for l in neg_lines if l[-20:] not in old_flat]  # the former R11 criterion, kept only as evidence
        record("R11", "test négatif historique : le rapport de référence 8db839c (avant #56) est refusé",
               "débordements A4 détectés et blocs de code incomplets détectés (l'ancien contrôle sur les 20 derniers caractères n'y voyait rien)",
               f"{neg_over} débordement(s), {len(neg_lost)} bloc(s) incomplet(s), {len(neg_cut)} ligne(s) de code tronquée(s) dans le PDF ; "
               f"ancien contrôle : {len(old_check)} ligne perdue ; observations : {len(neg_out)} mot hors zone, encre dans les marges {len(neg_ink)}, "
               f"mots non peints {len(neg_unpainted)} (le texte coupé n'est ni dessiné ni présent dans la couche texte)",
               neg_over > 0 and len(neg_lost) > 0 and len(neg_cut) > 0)
        # PR 3: negative clipping tests, one PDF per case, measured on the rendered page and by the word-box check.
        clip_results, clip_ok = {}, True
        for label, (word, edge, style, expected) in CLIP_CASES.items():
            # A white ground (and a white shadow, which moves nothing) hides the report's own text around the word,
            # so that the ink measured in the word's box is the word's alone.
            mutated = report.replace("</body>", f"<div style='{style};background:#fff;box-shadow:0 0 0 12pt #fff'>{word}</div></body>", 1)
            p = a4.new_page(); p.set_content(mutated, wait_until="load"); p.emulate_media(media="print")
            clip_pdf = os.path.join(work, f"rognage-{word.lower()}.pdf")
            p.pdf(path=clip_pdf, format="A4", print_background=True, margin={"top": "15mm", "bottom": "15mm", "left": "12mm", "right": "12mm"})
            p.close()
            cw = pdf_words(subprocess.run(["pdftotext", "-bbox", clip_pdf, "-"], capture_output=True, text=True).stdout)
            mine = next((w for w in cw if w[5] == word and w[0] == 1), None)
            flagged = any(w[5] == word for w in outside_printable(cw))
            ink = ink_extent(clip_pdf, mine) if mine else None
            cut = ink_cut(ink, edge)
            res = {"attendu": "détecté" if expected else "non signalé", "dans la couche texte": mine is not None,
                   "encre coupée au bord": cut, "boîte hors zone": flagged, "encre dans les marges": bool(margin_ink(clip_pdf))}
            if mine:
                h = mine[4] - mine[2]
                res["boîte (pt)"] = edge_margins([mine])[{"top": "haut", "bottom": "bas", "left": "gauche", "right": "droite"}[edge]]
                res["hauteur (pt)"] = round(h, 1)
                if ink: res["écart boîte-encre (pt)"] = round({"top": ink[1] - mine[2], "bottom": mine[4] - ink[3], "left": ink[0] - mine[1], "right": mine[3] - ink[2]}[edge], 2)
                res["tolérance (pt)"] = round(max(EDGE_TOLERANCE_PT, 0.1 * h) if edge in ("top", "bottom") else EDGE_TOLERANCE_PT, 2)
            if expected:
                good = mine is not None and cut and flagged
            else:
                # control: resting on the edge, not cut, not flagged, and a box-to-ink gap above the tolerance
                good = mine is not None and not flagged and not cut and res.get("écart boîte-encre (pt)", 0) > res.get("tolérance (pt)", 99)
            res["conforme"] = good
            clip_ok = clip_ok and good
            clip_results[label] = res
        record("R11", "test négatif de rognage aux quatre bords (copie du rapport réel)",
               "5 cas à encre réellement coupée au bord (mesurée sur le rendu) détectés par les boîtes de mots ; 2 témoins posés au bord haut et bas "
               "non signalés, avec un écart boîte-encre supérieur à la tolérance (aucune encre coupée ne peut passer sous la tolérance avec cette police)",
               clip_results, clip_ok)
        if len(PRINT_FACTS) == 2:
            fr, en = PRINT_FACTS["fr"], PRINT_FACTS["en"]
            record("R11", "impression : même échelle de texte en FR et EN", "hauteur médiane des mots identique à 0,2 pt près, mêmes blocs de code",
                   f"FR {fr['median_word_pt']} pt / EN {en['median_word_pt']} pt, {fr['code_lines']} / {en['code_lines']} lignes de code",
                   abs(fr["median_word_pt"] - en["median_word_pt"]) <= 0.2 and fr["code_lines"] == en["code_lines"])
        record("R10", "rapport : aucune ressource externe chargée", "0 requête hors 127.0.0.1", external or "0", not external)
        # R12: the interface (French) offers the report language next to the downloads.
        page.click(f'[data-open="{pc}"]'); page.wait_for_selector("#delete-scan", timeout=20000)
        has = page.query_selector("#report-lang") is not None
        links = []
        if has:
            page.select_option("#report-lang", "en")
            links = page.eval_on_selector_all(".report-actions a", "as => as.map(a => a.getAttribute('href'))")
        ui_fr = page.text_content("#detail-panel") or ""
        # 3.0 PR 2: six downloads, the executive summary first, all following the chosen report language.
        record("R12", "interface : langue du rapport choisie à côté des téléchargements", "sélecteur ; 6 liens en ?lang=en, synthèse dirigeant comprise ; interface restée en français",
               f"sélecteur {'présent' if has else 'absent'}, liens {sum(1 for l in links if l and l.endswith('?lang=en'))}/6",
               has and len(links) == 6 and all(l.endswith("?lang=en") for l in links) and links[0].endswith("/summary?lang=en")
               and "Détail du rapport" in ui_fr)
        browser.close()


if __name__ == "__main__":
    main()
