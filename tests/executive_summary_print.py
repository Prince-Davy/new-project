#!/usr/bin/env python3
"""Executive summary (3.0, PR 2): the 12 cases in French and English, printed to A4 PDF in Chrome.

Checks (S6, S7, S12 and the browser side of S2/S4/S13):
- pages: 1 when vulnerabilities are not verified, otherwise 2; page 1 ends with its limits, page 2 starts the details;
- the full scan id on every page (footer); page not shrunk;
- four edges: every word of the PDF inside the content area (2.5 pt tolerance), except the footer, which must sit in the
  bottom margin band and say only the footer text; every table cell, laid out as printed (print media, A4 content
  width), holds its text inside its own content box, so that no cell runs over its neighbour;
- a permanent negative self-test: a copy of a real document with one column made too narrow must fail the cell check;
- full component coordinates present in the PDF text layer; simulated cases marked in the PDF itself;
- computed font sizes (body >= 8.5 pt, tables >= 8.3 pt); WCAG contrast >= 4.5 for every text element;
  heading levels never skip; no request other than the local file (no external resource).

Usage: python3 tests/executive_summary_print.py [--out build/executive-summary] [--main-from GIT_REF]
       (needs javac, Playwright, poppler; --main-from renders with the main sources of an older commit: red evidence)
"""
import argparse, glob, json, os, re, shutil, subprocess, sys, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MM = 72 / 25.4
A4_W, A4_H = 595.28, 841.89
MARGIN_TOP, MARGIN_X, MARGIN_BOTTOM = 15 * MM, 12 * MM, 16 * MM
CONTENT_PX = round((210 - 24) * 96 / 25.4)   # A4 content width in CSS pixels (186 mm)
TOL = 2.5
RESULTS = []


def record(case, name, ok, detail=""):
    RESULTS.append({"case": case, "check": name, "ok": bool(ok), "detail": detail})


def build(out, main_from=None):
    classes = tempfile.mkdtemp(prefix="lg-summary-classes-")
    root = REPO
    if main_from:   # an older commit's main sources, with the current cases: the checks must then fail where it was wrong
        root = tempfile.mkdtemp(prefix="lg-summary-src-")
        archive = subprocess.run(["git", "archive", main_from, "src/main/java"], cwd=REPO, check=True, capture_output=True).stdout
        subprocess.run(["tar", "-x", "-C", root], input=archive, check=True)
    main = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(root, "src/main/java")) for f in fs if f.endswith(".java")]
    subprocess.run(["javac", "--release", "21", "-encoding", "UTF-8", "-d", classes] + main, check=True, cwd=REPO)
    tests = [os.path.join(REPO, "src/test/java/com/legacyguard", n) for n in ("ExecutiveSummaryTests.java", "ExecutiveSummaryCases.java")]
    subprocess.run(["javac", "--release", "21", "-encoding", "UTF-8", "-cp", classes, "-d", classes] + tests, check=True, cwd=REPO)
    subprocess.run(["java", "-cp", classes, "com.legacyguard.ExecutiveSummaryCases", out], check=True, cwd=REPO)
    shutil.rmtree(classes, ignore_errors=True)


def pdf_text(pdf, page=None, mode="-raw"):
    args = ["pdftotext", mode] + (["-f", str(page), "-l", str(page)] if page else []) + [pdf, "-"]
    return subprocess.run(args, capture_output=True, text=True).stdout


def pages(pdf):
    return int(re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", pdf], capture_output=True, text=True).stdout).group(1))


DOM_CHECKS = r"""() => {
  const lum = c => { const m = c.match(/[\d.]+/g).map(Number); const [r,g,b] = m.slice(0,3).map(v => { v /= 255; return v <= 0.03928 ? v/12.92 : Math.pow((v+0.055)/1.055, 2.4); });
                     return 0.2126*r + 0.7152*g + 0.0722*b; };
  const bg = el => { for (let e = el; e; e = e.parentElement) { const c = getComputedStyle(e).backgroundColor; const m = c.match(/[\d.]+/g);
                     if (m && (m.length < 4 || Number(m[3]) > 0)) return c; } return 'rgb(255, 255, 255)'; };
  const out = {body: 99, table: 99, contrast: 99, worst: '', headings: [], skips: 0};
  for (const e of document.querySelectorAll('p,li,td,th,span,b,small,div.demo,h1,h2,div.ref,div.badge')) {
    if (!e.textContent.trim()) continue;
    const st = getComputedStyle(e); const pt = parseFloat(st.fontSize) * 0.75;
    const k = e.closest('table') ? 'table' : 'body'; out[k] = Math.min(out[k], pt);
    const l1 = lum(st.color), l2 = lum(bg(e)); const ratio = (Math.max(l1,l2) + 0.05) / (Math.min(l1,l2) + 0.05);
    if (ratio < out.contrast) { out.contrast = ratio; out.worst = e.tagName + ' ' + st.color + ' / ' + bg(e) + ' ' + e.textContent.trim().slice(0, 40); }
  }
  let last = 0;
  for (const h of document.querySelectorAll('h1,h2,h3,h4')) { const n = Number(h.tagName[1]); if (last && n > last + 1) out.skips++; last = n; out.headings.push(n); }
  out.coords = [...document.querySelectorAll('td.coord')].map(td => td.textContent);
  out.state = document.body.dataset.state; out.id = document.body.dataset.scanId;
  out.demo = !!document.querySelector('[data-demonstration="true"]');
  out.lastLimit = (document.querySelector('[data-limit="scope"]') || {}).textContent || '';
  out.p2 = (document.querySelector('h1.p2') || {}).textContent || '';
  return out; }"""


CELL_CHECKS = r"""() => {
  const out = [];
  for (const cell of document.querySelectorAll('td, th')) {
    if (!cell.textContent.trim()) continue;
    const st = getComputedStyle(cell), r = cell.getBoundingClientRect();
    const box = {l: r.left + parseFloat(st.paddingLeft) + parseFloat(st.borderLeftWidth), r: r.right - parseFloat(st.paddingRight) - parseFloat(st.borderRightWidth),
                 t: r.top + parseFloat(st.borderTopWidth), b: r.bottom - parseFloat(st.borderBottomWidth)};
    const range = document.createRange(); range.selectNodeContents(cell);
    let worst = 0;
    for (const q of range.getClientRects()) {
      if (q.width === 0) continue;
      worst = Math.max(worst, box.l - q.left, q.right - box.r, box.t - q.top, q.bottom - box.b);
    }
    if (worst > 0.5) out.push({text: cell.textContent.trim().slice(0, 50), overflowPt: +(worst * 0.75).toFixed(2)});
  }
  const body = document.body.getBoundingClientRect();
  for (const el of document.querySelectorAll('main *, header *')) {
    const range = document.createRange(); range.selectNodeContents(el);
    for (const q of range.getClientRects())
      if (q.width && (q.left < body.left - 0.5 || q.right > body.right + 0.5)) { out.push({text: el.textContent.trim().slice(0, 50), outsideBody: true}); break; }
  }
  return out; }"""


def cell_overflows(browser, html):
    """Each cell laid out as printed: print media at the A4 content width."""
    page = browser.new_page(viewport={"width": CONTENT_PX, "height": 1100})
    page.emulate_media(media="print")
    page.goto("file://" + html)
    found = page.evaluate(CELL_CHECKS)
    page.close()
    return found


def footer_text(html, page_no, pages_total):
    """The footer the document declares (@bottom-left and @bottom-right), as it should read on that page."""
    src = open(html, encoding="utf-8").read()
    left = re.search(r'@bottom-left\{content:"([^"]*)"', src).group(1)
    right = re.search(r'@bottom-right\{content:"([^"]*)"', src).group(1)
    return re.sub(r"\s+", "", f"{left}{right}{page_no} / {pages_total}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(REPO, "build/executive-summary"))
    ap.add_argument("--report", default=os.path.join(REPO, "build/executive-summary.json"))
    ap.add_argument("--main-from", default=None)
    a = ap.parse_args()
    shutil.rmtree(a.out, ignore_errors=True)
    os.makedirs(a.out)
    build(a.out, a.main_from)
    from playwright.sync_api import sync_playwright
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import browser_1b as bb
    files = sorted(glob.glob(os.path.join(a.out, "*.html")))
    record("all", "32 documents generated (16 cases × FR/EN)", len(files) == 32, len(files))
    with sync_playwright() as pw:
        exe = bb.chrome()
        browser = pw.chromium.launch(headless=True, executable_path=exe, args=["--no-proxy-server"]) if exe else pw.chromium.launch(headless=True)
        for html in files:
            case = os.path.basename(html)[:-5]
            page = browser.new_page()
            external = []
            page.on("request", lambda r, ext=external: None if r.url.startswith("file://") else ext.append(r.url))
            page.goto("file://" + html)
            dom = page.evaluate(DOM_CHECKS)
            pdf = html[:-5] + ".pdf"
            page.pdf(path=pdf, format="A4", prefer_css_page_size=True, print_background=True)
            page.close()
            record(case, "no external request", not external, external)
            record(case, "font sizes: body >= 8.5 pt, tables >= 8.3 pt", dom["body"] >= 8.49 and dom["table"] >= 8.29, f"{dom['body']:.2f} / {dom['table']:.2f}")
            record(case, "contrast >= 4.5 for every text element", dom["contrast"] >= 4.5, f"{dom['contrast']:.2f} {dom['worst']}")
            record(case, "heading levels never skip", dom["skips"] == 0, dom["headings"])
            n = pages(pdf)
            record(case, "pages: 1 when not verified, otherwise 2", n == (1 if dom["state"] == "UNVERIFIED" else 2), n)
            p1 = re.sub(r"\s+", " ", pdf_text(pdf, 1))
            record(case, "page 1 holds the decision part, up to its last limit", dom["lastLimit"][:60] in p1 and (not dom["p2"] or dom["p2"] not in p1),
                   dom["lastLimit"][:60])
            for i in range(1, n + 1):
                record(case, f"full scan id on page {i}", dom["id"] in pdf_text(pdf, i).replace(" ", "").replace("\n", ""), dom["id"])
            bbox = subprocess.run(["pdftotext", "-bbox", pdf, "-"], capture_output=True, text=True).stdout
            for i, pg in enumerate(bbox.split("<page")[1:], 1):
                words = [(float(x1), float(y1), float(x2), float(y2), w) for x1, y1, x2, y2, w in
                         re.findall(r'<word xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">([^<]*)</word>', pg)]
                foot = [w for w in words if (w[1] + w[3]) / 2 > A4_H - MARGIN_BOTTOM]
                body = [w for w in words if w not in foot]
                out = [w[4] for w in body if w[0] < MARGIN_X - TOL or w[2] > A4_W - MARGIN_X + TOL or w[1] < MARGIN_TOP - TOL]
                record(case, f"page {i}: every word inside the content area (four edges)", not out, out[:5])
                ftxt = re.sub(r"\s+", "", "".join(w[4] for w in sorted(foot, key=lambda w: w[0])).replace("&amp;", "&"))
                record(case, f"page {i}: bottom margin holds only the footer, inside the page",
                       ftxt == footer_text(html, i, n) and dom["id"] in ftxt and all(w[0] >= TOL and w[2] <= A4_W - TOL and w[3] <= A4_H - TOL for w in foot), ftxt)
                hs = sorted(w[3] - w[1] for w in body)
                record(case, f"page {i}: not shrunk (median word height >= 9 pt)", hs[len(hs) // 2] >= 9.0, f"{hs[len(hs) // 2]:.2f}")
            cells = cell_overflows(browser, html)
            record(case, "every cell holds its text, as printed (no cell over its neighbour)", not cells, cells[:4])
            raw = re.sub(r"\s+", "", pdf_text(pdf))
            record(case, "component coordinates whole in the PDF", all(re.sub(r"\s+", "", c) in raw for c in dom["coords"]), len(dom["coords"]))
            sim = "DÉMONSTRATIONSIMULÉE" if case.endswith("-fr") else "SIMULATEDDEMONSTRATION"
            record(case, "simulated input marked in the PDF itself", (sim in raw) == dom["demo"], dom["demo"])
        # Permanent negative self-test: the previous defect (fixed layout, one column too narrow) must be caught.
        src = os.path.join(a.out, "05-lacunes-nom-long-en.html")
        bad = os.path.join(tempfile.mkdtemp(prefix="lg-summary-neg-"), "narrow.html")
        open(bad, "w", encoding="utf-8").write(open(src, encoding="utf-8").read().replace(
            "</style>", ".page2 table.fixed{table-layout:fixed !important}.page2 table.fixed col:nth-child(5){width:2% !important}</style>", 1))
        caught = cell_overflows(browser, bad)
        record("self-test", "a column made too narrow is caught by the cell check", bool(caught), caught[:2])
        # Long versions: a real document with a very long version in a component row still fits its cells, on 2 pages.
        long_html = os.path.join(os.path.dirname(bad), "long-version.html")
        doc = open(src, encoding="utf-8").read()
        record("self-test", "long version fixture applies", '<td class="ver">9.0.56</td>' in doc)
        open(long_html, "w", encoding="utf-8").write(doc.replace('<td class="ver">9.0.56</td>', '<td class="ver">9.0.56-redhat-00001-build-20231214-SNAPSHOT</td>', 1))
        record("self-test", "a very long version wraps inside its cell", not cell_overflows(browser, long_html), cell_overflows(browser, long_html)[:2])
        page = browser.new_page()
        page.goto("file://" + long_html)
        page.pdf(path=long_html[:-5] + ".pdf", format="A4", prefer_css_page_size=True, print_background=True)
        page.close()
        record("self-test", "a very long version keeps 2 pages", pages(long_html[:-5] + ".pdf") == 2, pages(long_html[:-5] + ".pdf"))
        browser.close()
    neg = re.sub(r"\s+", " ", pdf_text(os.path.join(a.out, "09-nouvel-avis-critique-fr.pdf"), 1))
    record("09-nouvel-avis-critique-fr", "S13: the new critical advisory is visible on page 1",
           "70 avis restants, dont 2 nouveau(x) et 6 critiques" in neg)
    failed = [r for r in RESULTS if not r["ok"]]
    os.makedirs(os.path.dirname(a.report), exist_ok=True)
    json.dump({"checks": len(RESULTS), "failed": failed, "results": RESULTS}, open(a.report, "w"), ensure_ascii=False, indent=1)
    for r in failed: print("FAIL", r["case"], "—", r["check"], "—", r["detail"])
    print(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} vérifications synthèse dirigeant (impression) réussies")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
