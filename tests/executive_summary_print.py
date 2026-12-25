#!/usr/bin/env python3
"""Executive summary (3.0, PR 2): the 12 cases in French and English, printed to A4 PDF in Chrome.

Checks (S6, S7, S12 and the browser side of S2/S4/S13):
- pages: 1 when vulnerabilities are not verified, otherwise 2; page 1 ends with its limits, page 2 starts the details;
- the full scan id on every page (footer); text inside the printable area (2.5 pt tolerance); page not shrunk;
- full component coordinates present in the PDF text layer; simulated cases marked in the PDF itself;
- computed font sizes (body >= 8.5 pt, tables >= 8.3 pt); WCAG contrast >= 4.5 for every text element;
  heading levels never skip; no request other than the local file (no external resource).

Usage: python3 tests/executive_summary_print.py [--out build/executive-summary]   (needs javac, Playwright, poppler)
"""
import argparse, glob, json, os, re, shutil, subprocess, sys, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
A4_W, MARGIN_X = 595.28, 12 * 72 / 25.4
RESULTS = []


def record(case, name, ok, detail=""):
    RESULTS.append({"case": case, "check": name, "ok": bool(ok), "detail": detail})


def build(out):
    classes = tempfile.mkdtemp(prefix="lg-summary-classes-")
    main = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(REPO, "src/main/java")) for f in fs if f.endswith(".java")]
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(REPO, "build/executive-summary"))
    ap.add_argument("--report", default=os.path.join(REPO, "build/executive-summary.json"))
    a = ap.parse_args()
    shutil.rmtree(a.out, ignore_errors=True)
    os.makedirs(a.out)
    build(a.out)
    from playwright.sync_api import sync_playwright
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import browser_1b as bb
    files = sorted(glob.glob(os.path.join(a.out, "*.html")))
    record("all", "24 documents generated (12 cases × FR/EN)", len(files) == 24, len(files))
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
                xs = [float(x) for x in re.findall(r'xMax="([\d.]+)"', pg)]
                hs = sorted(float(y2) - float(y1) for y1, y2 in re.findall(r'yMin="([\d.]+)" xMax="[\d.]+" yMax="([\d.]+)"', pg))
                record(case, f"page {i}: text inside the printable width", max(xs) <= A4_W - MARGIN_X + 2.5, f"{max(xs):.1f}")
                record(case, f"page {i}: not shrunk (median word height >= 9 pt)", hs[len(hs) // 2] >= 9.0, f"{hs[len(hs) // 2]:.2f}")
            raw = re.sub(r"\s+", "", pdf_text(pdf))
            record(case, "component coordinates whole in the PDF", all(re.sub(r"\s+", "", c) in raw for c in dom["coords"]), len(dom["coords"]))
            sim = "DÉMONSTRATIONSIMULÉE" if case.endswith("-fr") else "SIMULATEDDEMONSTRATION"
            record(case, "simulated input marked in the PDF itself", (sim in raw) == dom["demo"], dom["demo"])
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
