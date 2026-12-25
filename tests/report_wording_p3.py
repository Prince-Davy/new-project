#!/usr/bin/env python3
"""PR 3: the technical report's wording, compared with main 9fcf1c0 under an explicit list of allowed text changes.

The reference (tests/fixtures/report-wording/reference-9fcf1c0.json.gz) holds the 24 HTML reports that main 9fcf1c0
renders for the 12 stored scans (FR and EN), and the SHA-256 of the 96 CSV, the 24 executive summaries and the 12 plan
JSON (canonical). It is never regenerated silently:
- its own SHA-256 is written below (REFERENCE_SHA256): changing the file means changing this line, in the diff;
- its 11 French reports of the 1C-1 baseline, without the CSS rules added by #56 and #57, must still match the
  SHA-256 of main 8db839c (tests/fixtures/report-i18n/baseline-sha256.json, untouched).

Checks, on the current tree:
- W1 the reference is authentic (both proofs above);
- W2 the 96 CSV, the 24 executive summaries and the 12 plans (canonical JSON) are identical to the reference;
- W3 each of the 24 reports differs from the reference only inside the allowed regions below: each region is matched
  in the old and the new report the same number of times, the figures they share are equal, and once every region is
  replaced by its name the two documents are identical byte for byte (identifiers, links, code blocks, data included).

Usage: python3 tests/report_wording_p3.py [--report build/report-wording-p3.json]
       python3 tests/report_wording_p3.py --write-reference 9fcf1c0   (once, for the reference; then update REFERENCE_SHA256)
"""
import argparse, gzip, hashlib, json, os, re, shutil, subprocess, sys, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REFERENCE = os.path.join(REPO, "tests/fixtures/report-wording/reference-9fcf1c0.json.gz")
REFERENCE_SHA256 = "7a951a0136127a2bc4cbd28b77858272e28aac87da6d43831e7a3c90952d63e5"
BASELINE = os.path.join(REPO, "tests/fixtures/report-i18n/baseline-sha256.json")
RESULTS = []

OUTPUTS_JAVA = r'''
package com.legacyguard;
import java.nio.file.*; import java.util.*; import java.util.zip.GZIPInputStream; import java.nio.charset.StandardCharsets;
public class WordingOutputs { public static void main(String[] a) throws Exception {
  Path dir = Path.of(a[0]); Files.createDirectories(dir);
  List<Path> files = new ArrayList<>();
  try (var w = Files.walk(Path.of("tests/fixtures"))) { w.filter(p -> p.toString().endsWith(".json") || p.toString().endsWith(".json.gz")).sorted().forEach(files::add); }
  for (Path f : files) {
    Object parsed;
    try { byte[] raw = Files.readAllBytes(f); if (f.toString().endsWith(".gz")) raw = new GZIPInputStream(new java.io.ByteArrayInputStream(raw)).readAllBytes();
      parsed = Json.parse(new String(raw, StandardCharsets.UTF_8)); } catch (Exception e) { continue; }
    if (!(parsed instanceof Map<?,?> m) || !m.containsKey("vulnerabilities") || !m.containsKey("components")) continue;
    var scan = ScanModel.Scan.fromMap(Json.object(parsed));
    String id = scan.id();
    for (var lang : ReportLanguage.values()) {
      String l = lang.code();
      Files.writeString(dir.resolve(id + "." + l + ".report.html"), HtmlReport.render(scan, lang));
      Files.writeString(dir.resolve(id + "." + l + ".vulnerabilities.csv"), ReportExports.vulnerabilitiesCsv(scan, lang));
      Files.writeString(dir.resolve(id + "." + l + ".remediations.csv"), ReportExports.remediationsCsv(scan, lang));
      Files.writeString(dir.resolve(id + "." + l + ".dependencies.csv"), ReportExports.dependenciesCsv(scan, lang));
      Files.writeString(dir.resolve(id + "." + l + ".osv-gaps.csv"), ReportExports.osvGapsCsv(scan, lang));
      Files.writeString(dir.resolve(id + "." + l + ".summary.html"), ExecutiveSummaryHtml.render(scan, lang));
    }
    Files.writeString(dir.resolve(id + ".plan.json"), Json.stringify(RemediationPlanner.forScan(scan)));
  }
} }
'''

FR_TILES = ["Avis OSV", "Avis HIGH/CRITICAL déclarés ou calculés depuis CVSS v3", "Avis avec piste de correction", "Avis non qualifiés / retirés à examiner"]
EN_TILES = ["OSV advisories", "HIGH/CRITICAL advisories, declared or computed from CVSS v3", "Advisories with potential fixes", "Unqualified or withdrawn advisories to review"]
NEW_FR_TILES = ["Occurrences d'avis OSV", "Occurrences HIGH/CRITICAL déclarées ou calculées depuis CVSS v3",
                "Occurrences avec version candidate citée par OSV \\(non vérifiée\\)", "Occurrences non qualifiées / retirées à examiner"]
NEW_EN_TILES = ["OSV advisory occurrences", "HIGH/CRITICAL occurrences, declared or computed from CVSS v3",
                "Occurrences with a candidate version cited by OSV \\(not verified\\)", "Unqualified or withdrawn occurrences to review"]


def alt(*options):
    return "(?:" + "|".join(options) + ")"


def ints(text):
    return re.findall(r"\d+", text or "")


# name, old pattern, new pattern, check(old_match, new_match) -> bool. A rule with old pattern None is an insertion.
RULES = [
    ("tuiles : occurrences, avis distincts, au moins ou non vérifié",
     r"<strong>(?P<n>\d+)</strong>(?P<oldlabel>" + alt(*map(re.escape, FR_TILES + EN_TILES)) + ")</div>",
     r"<strong>(?:(?P<n>\d+)|—)</strong>(?P<newlabel>" + alt(*(NEW_FR_TILES + NEW_EN_TILES)) + r")<small>"
     + alt(r"\d+ avis distincts(?: · au moins : couverture (?:partielle|non mesurée))?", "non vérifié : aucun composant comparé aux avis OSV",
           r"\d+ distinct advisories(?: · at least: (?:partial coverage|coverage not measured))?", "not verified: no component compared with OSV advisories")
     + "</small></div>",
     lambda o, n: (n["n"] == o["n"]) if n["n"] is not None else o["n"] == "0"),
    ("priorités : EPSS en avis distincts et occurrences",
     r"<li>EPSS ≥ 10 % : (?P<o>\d+) avis hors KEV avec une probabilité élevée d&#39;exploitation sous 30 jours \((?P<names>[^<]*?)\) ; à traiter juste après les failles KEV\.</li>"
     r"|<li>EPSS ≥ 10%: (?P<oe>\d+) advisories outside KEV with a high probability of exploitation within 30 days \((?P<namese>[^<]*?)\); handle them right after the KEV vulnerabilities\.</li>",
     r"<li>EPSS ≥ 10 % : \d+ avis distincts hors KEV \((?P<o>\d+) occurrences\) avec une probabilité élevée d&#39;exploitation sous 30 jours \((?P<names>[^<]*?)\) ; à traiter juste après les failles KEV\.</li>"
     r"|<li>EPSS ≥ 10%: \d+ distinct advisories outside KEV \((?P<oe>\d+) occurrences\) with a high probability of exploitation within 30 days \((?P<namese>[^<]*?)\); handle them right after the KEV vulnerabilities\.</li>",
     None),
    ("plan Spring Boot : projection bornée (priorités et section)",
     r"(?P<tag><li>|<p>)Spring Boot (?P<cur>[\w.\-]+)(?: :|:) (?:passer à|upgrading to|[\w.\-]+ (?:corrige|is estimated))[^<]*?\.(?=</li>|</p>)",
     r"(?P<tag><li>|<p>)Spring Boot (?P<cur>[\w.\-]+)(?:, projection bornée en avis distincts : |, bounded projection in distinct advisories: )[^<]*?"
     + alt(r"\. À vérifier par compilation, tests et nouvelle analyse comparable\.", r"\. To be checked by build, tests and a comparable new scan\.") + "(?=</li>|</p>)",
     lambda o, n: set(ints(o.group(0))) <= set(ints(n.group(0)))),
    ("plan Spring Boot : en-têtes du tableau",
     r"<th>" + alt("Avis corrigés", r"Advisories addressed \(estimate\)") + "</th>",
     r"<th>" + alt(r"Avis initiaux estimés absents</th><th>Restants estimés \(dont nouveaux\)", r"Initial advisories estimated absent</th><th>Estimated remaining \(new among them\)") + "</th>",
     None),
    ("plan Spring Boot : restants estimés et nouveaux par ligne",
     r"<td>(?P<c>\d+) / (?P<t>\d+)</td><td>(?P<m>\d+)</td>",
     r"<td>(?P<c>\d+) / (?P<t>\d+)</td><td>" + alt(r"(?:au moins )?\d+ \(dont \d+ (?:nouveau\(x\)|hors avis initiaux)\)", r"(?:at least )?\d+ \(\d+ (?:new|outside the initial advisories)\)") + r"</td><td>(?P<m>\d+)</td>",
     None),
    ("plan Spring Boot : ligne sans avis restant estimé (géré par Boot)",
     r"<small>" + alt(re.escape(" (corrige tout ce que gère Spring Boot)"), re.escape(" (estimated to address every advisory on dependencies Spring Boot manages)")) + "</small>",
     r"<small>" + alt(re.escape(" (aucun avis restant estimé sur les dépendances gérées par Spring Boot)"), re.escape(" (no advisory estimated to remain on dependencies managed by Spring Boot)")) + "</small>",
     None),
    ("blocs à copier : projection en avis distincts",
     r" — (?:estimation après application : (?P<a>\d+) avis sur (?P<b>\d+)|estimate after applying it: (?P<ae>\d+) of (?P<be>\d+) advisories)</h3>",
     r" — (?:projection bornée après application : (?P<a>\d+) avis distincts sur (?P<b>\d+)|bounded projection after applying it: (?P<ae>\d+) of (?P<be>\d+) distinct advisories)</h3>",
     None),
    ("nouvelles dépendances : constat des POM consultés et réserve de complétude",
     r"<p>(?:Aucune nouvelle dépendance apportée par ces versions\.|No new dependency brought in by these versions\.)</p>"
     r"(?P<oinc><p>(?:Liste possiblement incomplète : certains POM publiés n'ont pas pu être lus pendant l'analyse\.|List possibly incomplete: some published POMs could not be read during the analysis\.)</p>)?",
     r"<p>(?:Aucune nouvelle dépendance ni version déplacée n'a été relevée dans les POM consultés(?P<ninc> ; certains POM publiés n'ont pas pu être lus : ce constat peut être incomplet)?\."
     r"|No new dependency and no moved version was found in the POMs read(?P<nince>; some published POMs could not be read: this finding may be incomplete)?\.)</p>",
     lambda o, n: (o["oinc"] is not None) == (n["ninc"] is not None or n["nince"] is not None)),
    ("CISA KEV : occurrences, avis distincts et CVE distinctes",
     r"<strong>CISA KEV :</strong> (?P<o>\d+) avis OSV associés à une CVE du catalogue publié le (?P<date>\S+?)\. "
     r"|<strong>CISA KEV:</strong> (?P<oe>\d+) OSV advisories linked to a CVE in the catalogue published on (?P<datee>\S+?)\. ",
     r"<strong>CISA KEV :</strong> (?P<o>\d+) occurrence\(s\) d'avis OSV \(\d+ avis distincts\) associée\(s\) à \d+ CVE distincte\(s\) du catalogue publié le (?P<date>\S+?)(?:, sur les seuls composants interrogés)?\. "
     r"|<strong>CISA KEV:</strong> (?P<oe>\d+) OSV advisory occurrence\(s\) \(\d+ distinct advisories\) linked to \d+ distinct CVE\(s\) in the catalogue published on (?P<datee>\S+?)(?:, on the queried components only)?\. ",
     None),
    ("aucun avis : jamais un résultat nul ni une garantie",
     r"<tr><td colspan='5'>(?:Aucun avis répertorié dans le périmètre interrogé \(vérifier le statut ci-dessus\)\.|No advisory listed within the scope queried \(check the status above\)\.)</td></tr>",
     r"<tr><td colspan='5'>" + alt(
         re.escape("Aucun avis relevé parce qu'aucun composant n'a été comparé aux avis OSV : ce n'est pas un résultat nul."),
         re.escape("Aucun avis relevé sur les composants interrogés ; les composants non interrogés n'ont pas été vérifiés."),
         re.escape("Aucun avis enregistré ; la couverture de la recherche OSV n'a pas été mesurée."),
         re.escape("Aucun avis OSV connu sur les composants interrogés à la date de l'analyse ; cela ne garantit pas l'absence de vulnérabilité."),
         re.escape("No advisory found because no component was compared with OSV advisories: this is not a nil result."),
         re.escape("No advisory found on the queried components; the components not queried were not checked."),
         re.escape("No advisory recorded; the coverage of the OSV search was not measured."),
         re.escape("No known OSV advisory on the queried components at the date of the analysis; this does not guarantee the absence of vulnerabilities.")) + "</td></tr>",
     None),
    ("réserve de couverture des projections (ajout)", None,
     r"<div class='notice'>" + alt(r"Couverture OSV (?:partielle|non mesurée) : ces projections ne portent que sur les avis [^<]*",
                                   r"(?:Partial OSV coverage|OSV coverage not measured): these projections cover only the [^<]*") + "</div>",
     None),
]


def record(scope, check, ok, detail=""):
    RESULTS.append({"scope": scope, "check": check, "ok": bool(ok), "detail": detail})


def compare(old, new):
    """Every difference inside an allowed region; returns (ok, per-rule counts, first remaining difference)."""
    counts = {}
    for name, old_p, new_p, check in RULES:
        new_m = list(re.finditer(new_p, new))
        if old_p is None:
            counts[name] = len(new_m)
            new = re.sub(new_p, "", new)   # an insertion: the new report must equal the old one without it
            continue
        old_m = list(re.finditer(old_p, old))
        if len(old_m) != len(new_m):
            return False, counts, f"{name} : {len(old_m)} dans l'ancien rapport, {len(new_m)} dans le nouveau"
        for o, n in zip(old_m, new_m):
            shared = set(o.re.groupindex) & set(n.re.groupindex)
            for g in shared:
                if o[g] is not None and n[g] is not None and o[g] != n[g]:
                    return False, counts, f"{name} : {g} {o[g]!r} devient {n[g]!r}"
            if check and not check(o, n):
                return False, counts, f"{name} : contrôle de cohérence en échec : {o.group(0)[:120]!r} → {n.group(0)[:160]!r}"
            for forbidden in ("<pre", "href=", "<script"):
                if forbidden in o.group(0) or forbidden in n.group(0):
                    return False, counts, f"{name} : une région autorisée contient {forbidden}"
        counts[name] = len(old_m)
        old = re.sub(old_p, "\u27e6" + name + "\u27e7", old)
        new = re.sub(new_p, "\u27e6" + name + "\u27e7", new)
    if old == new: return True, counts, ""
    i = next((k for k, (x, y) in enumerate(zip(old, new)) if x != y), min(len(old), len(new)))
    return False, counts, f"différence hors des régions autorisées : {old[max(0, i - 80):i + 120]!r} / {new[max(0, i - 80):i + 120]!r}"


def render(out, main_from=None):
    """The outputs of the current tree (or of an older commit's main sources) for every stored scan."""
    work = tempfile.mkdtemp(prefix="lg-wording-")
    root = REPO
    if main_from:
        root = os.path.join(work, "src")
        os.makedirs(root)
        archive = subprocess.run(["git", "archive", main_from, "src/main/java"], cwd=REPO, check=True, capture_output=True).stdout
        subprocess.run(["tar", "-x", "-C", root], input=archive, check=True)
    tool = os.path.join(work, "tool", "WordingOutputs.java")
    os.makedirs(os.path.dirname(tool))
    open(tool, "w", encoding="utf-8").write(OUTPUTS_JAVA)
    classes = os.path.join(work, "classes")
    sources = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(root, "src/main/java")) for f in fs if f.endswith(".java")]
    subprocess.run(["javac", "--release", "21", "-encoding", "UTF-8", "-d", classes] + sources + [tool], check=True, cwd=REPO)
    subprocess.run(["java", "-cp", classes, "com.legacyguard.WordingOutputs", out], check=True, cwd=REPO)
    shutil.rmtree(work, ignore_errors=True)


def digest(path):
    data = open(path, "rb").read()
    if path.endswith(".plan.json"):  # key order of the plan JSON is not stable from one run to the next, even on main
        data = json.dumps(json.loads(data), sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha256(data).hexdigest()


def outputs(directory):
    files = sorted(os.listdir(directory))
    reports = {f[:-len(".report.html")]: open(os.path.join(directory, f), encoding="utf-8").read() for f in files if f.endswith(".report.html")}
    hashes = {f: digest(os.path.join(directory, f)) for f in files if not f.endswith(".report.html")}
    return reports, hashes


def load_reference():
    raw = gzip.open(REFERENCE).read()
    return hashlib.sha256(raw).hexdigest(), json.loads(raw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", default=os.path.join(REPO, "build/report-wording-p3.json"))
    ap.add_argument("--write-reference", metavar="GIT_REF")
    ap.add_argument("--main-from", default=None, help="compare the outputs of an older commit instead of the current tree")
    a = ap.parse_args()
    work = tempfile.mkdtemp(prefix="lg-wording-out-")
    if a.write_reference:
        render(work, a.write_reference)
        reports, hashes = outputs(work)
        data = json.dumps({"source": f"main {a.write_reference} : 24 rapports HTML (FR/EN), SHA-256 des 96 CSV, 24 synthèses et 12 plans",
                           "reports": reports, "sha256": hashes}, ensure_ascii=False, sort_keys=True, indent=0).encode()
        os.makedirs(os.path.dirname(REFERENCE), exist_ok=True)
        with gzip.GzipFile(REFERENCE, "wb", mtime=0) as g: g.write(data)
        print(f"référence écrite : {REFERENCE} ({len(reports)} rapports, {len(hashes)} empreintes), SHA-256 {hashlib.sha256(data).hexdigest()}")
        return
    sha, ref = load_reference()
    record("W1", "référence intacte (SHA-256 écrit dans ce script)", sha == REFERENCE_SHA256, sha)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import report_i18n_1c1 as r1
    base = json.load(open(BASELINE))["sha256"]
    wrong = []
    for sid, h in base.items():
        body = ref["reports"][sid + ".fr"]
        for rule in r1.ADDED_RULES: body = body.replace(rule, "")
        if hashlib.sha256(body.encode()).hexdigest() != h["report"]: wrong.append(sid[:8])
    record("W1", f"référence authentifiée par l'empreinte 8db839c ({len(base)} rapports FR, sans les règles CSS de #56/#57)", not wrong, wrong or f"{len(base)}/{len(base)}")

    render(work, a.main_from)
    reports, hashes = outputs(work)
    for kind, n in (("csv", 96), ("summary.html", 24), ("plan.json", 12)):
        names = [f for f in ref["sha256"] if f.endswith(kind)]
        diff = [f for f in names if hashes.get(f) != ref["sha256"][f]]
        record("W2", f"{len(names)} sorties {kind} identiques à 9fcf1c0", len(names) == n and not diff and len([f for f in hashes if f.endswith(kind)]) == n, diff or f"{len(names)}/{n}")
    totals = {}
    record("W3", "24 rapports (12 analyses × FR/EN)", len(reports) == 24 and set(reports) == set(ref["reports"]), len(reports))
    for name in sorted(ref["reports"]):
        ok, counts, detail = compare(ref["reports"][name], reports.get(name, ""))
        record("W3", f"{name} : seules des différences autorisées", ok, detail or counts)
        for k, v in counts.items(): totals[k] = totals.get(k, 0) + v
    # W4: the comparison refuses what it must refuse (permanent self-tests on a real pair).
    pair = "f373c96e-cbe0-473b-88fc-61bf3f184b04.fr"
    old_r, new_r = ref["reports"][pair], reports.get(pair, "")
    pre = re.search(r"<pre>.*?</pre>", new_r, re.S)
    for label, mutated in (("un chiffre changé dans une région autorisée (29 / 142 → 30 / 142)", new_r.replace("<td>29 / 142</td>", "<td>30 / 142</td>", 1)),
                           ("un mot ajouté hors des régions", new_r.replace("<h2>", "<h2>Corrigé ", 1)),
                           ("un bloc de code modifié", new_r.replace(pre.group(0), pre.group(0).replace("<pre>", "<pre>9", 1), 1) if pre else new_r + "x")):
        record("W4", f"refusé : {label}", mutated != new_r and not compare(old_r, mutated)[0], compare(old_r, mutated)[2][:160])
    record("W3", "chaque règle autorisée est utilisée", all(totals.get(r[0], 0) > 0 for r in RULES), totals)
    failed = [r for r in RESULTS if not r["ok"]]
    os.makedirs(os.path.dirname(a.report), exist_ok=True)
    json.dump({"checks": len(RESULTS), "failed": failed, "allowedRegions": totals, "results": RESULTS}, open(a.report, "w"), ensure_ascii=False, indent=1)
    for r in failed: print("FAIL", r["scope"], "—", r["check"], "—", str(r["detail"])[:400])
    print(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} vérifications de libellés du rapport technique réussies ; régions autorisées : {totals}")
    shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
