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
            rule = PRINT_RULE.encode()
            rule_count = {sid: b["report"].count(rule) for sid, b in bodies.items()}
            hashes = {sid: {r: hashlib.sha256(b[r].replace(rule, b"") if r == "report" else b[r]).hexdigest() for r in ROUTES}
                      for sid, b in bodies.items()}
            if a.write_baseline:
                real = {sid: h for sid, h in hashes.items() if ids[sid]["version"] != "crafted"}
                os.makedirs(os.path.dirname(BASELINE), exist_ok=True)
                json.dump({"source": "main 8db839c, rapports par défaut", "sha256": real}, open(BASELINE, "w"), indent=1, sort_keys=True)
                print(f"empreintes de référence écrites : {BASELINE} ({len(real)} rapports × {len(ROUTES)} sorties)"); return
            base = json.load(open(BASELINE))["sha256"]
            diff = [f"{sid[:8]} {r}" for sid in base for r in ROUTES if hashes.get(sid, {}).get(r) != base[sid][r]]
            record("R1", "rapport et 4 CSV par défaut identiques à main 8db839c (rapport : hors la seule règle d'impression ajoutée)",
                   f"{len(base) * len(ROUTES)} sorties identiques (SHA-256)",
                   diff or f"{len(base) * len(ROUTES)} identiques", not diff, proof="tests/fixtures/report-i18n/baseline-sha256.json")
            wrong = {sid[:8]: n for sid, n in rule_count.items() if n != 1}
            record("R1", "règle d'impression des blocs de code présente une fois dans chaque rapport", f"{len(bodies)} rapports × 1",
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
            beyond = [float(x) for x in re.findall(r'xMax="([\d.]+)"', widths) if float(x) > 595.3]
            # No identifier lost: every advisory id, alias and component coordinate of the scan is in the PDF text, line
            # breaks inside a narrow cell rejoined (a long coordinate may wrap; it must not disappear).
            compact = re.sub(r"\s+", "", subprocess.run(["pdftotext", "-raw", pdf, "-"], capture_output=True, text=True).stdout)
            scan_pc = scans_by_id[pc]
            expected_ids = {x for v in scan_pc["vulnerabilities"] for x in [v["id"], *v.get("aliases", [])]} \
                | {v["component"] for v in scan_pc["vulnerabilities"]}
            missing_ids = sorted(x for x in expected_ids if re.sub(r"\s+", "", x) not in compact)
            ids_ok = not missing_ids
            # No text lost: every line of every code block ends inside the PDF text (a wide block shrinks the page, it
            # is not cut; that scaling is reported, a print-layout change is proposed separately).
            flat = subprocess.run(["pdftotext", "-raw", pdf, "-"], capture_output=True, text=True).stdout.replace("\n", " ")
            lines = [l.strip() for blk in re.findall(r"(?s)<pre>(.*?)</pre>", report) for l in html.unescape(blk).split("\n") if l.strip()]
            lost = [l for l in lines if l[-20:] not in flat]
            heights = [float(a) - float(c) for c, a in re.findall(r'yMin="([\d.]+)" xMax="[\d.]+" yMax="([\d.]+)"', widths)]
            median_h = sorted(heights)[len(heights) // 2] if heights else 0
            exec_ok = "Executive summary" in text if lang == "en" else "Synthèse" in text
            record("R11", f"impression PDF {lang.upper()}",
                   "A4 : 0 élément plus large que sa boîte, document à la largeur de la page, 0 mot hors page, 0 ligne de code perdue, "
                   "cellules lisibles, identifiants et synthèse présents",
                   f"{pages} pages, {len(overflow)} débordement(s) {overflow[:3]}, document {body_w[0]} px pour {body_w[1]}, {len(beyond)} mot(s) hors page, "
                   f"{len(lost)}/{len(lines)} ligne(s) de code perdue(s), {len(expected_ids) - len(missing_ids)}/{len(expected_ids)} identifiants "
                   f"{missing_ids[:3] if missing_ids else ''}, {narrow} cellule(s) trop étroite(s), hauteur médiane des mots {median_h:.2f} pt",
                   pages > 0 and not overflow and body_w[0] <= body_w[1] and not beyond and not lost and not narrow and ids_ok and exec_ok)
            PRINT_FACTS[lang] = {"pages": pages, "median_word_pt": round(median_h, 2), "code_lines": len(lines)}
            os.makedirs(os.path.join(REPO, "build"), exist_ok=True)
            shutil.copy2(pdf, os.path.join(REPO, "build", os.path.basename(pdf)))
            p.close()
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
        record("R12", "interface : langue du rapport choisie à côté des téléchargements", "sélecteur ; 5 liens en ?lang=en ; interface restée en français",
               f"sélecteur {'présent' if has else 'absent'}, liens {sum(1 for l in links if l and l.endswith('?lang=en'))}/5",
               has and len(links) == 5 and all(l.endswith("?lang=en") for l in links) and "Détail du rapport" in ui_fr)
        browser.close()


if __name__ == "__main__":
    main()
