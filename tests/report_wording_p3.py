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
import argparse, gzip, hashlib, html, json, os, re, shutil, subprocess, sys, tempfile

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


VER = r"[0-9][\w.\-]*"
BOOT_START = {("fr", True): "Spring Boot ({v}), projection bornée en avis distincts : ", ("fr", False): "Spring Boot ({v}), projection sur les données disponibles, en avis distincts : ",
              ("en", True): "Spring Boot ({v}), bounded projection in distinct advisories: ", ("en", False): "Spring Boot ({v}), projection on the available data, in distinct advisories: "}
BOOT_OPTION = {("fr", True): r"avec ({v}), (\d+) des (\d+) avis initiaux seraient absents, mais (\d+) resteraient, dont (\d+) nouveau\(x\) apporté\(s\) par les versions cibles",
               ("fr", False): r"avec ({v}), (\d+) des (\d+) avis initiaux seraient absents et (\d+) avis seraient relevés sur les versions cibles, dont (\d+) hors des avis initiaux \(nouveaux, ou présents sur des composants non interrogés\)",
               ("en", True): r"with ({v}), (\d+) of the (\d+) initial advisories would be absent, but (\d+) would remain, (\d+) of them new, brought in by the target versions",
               ("en", False): r"with ({v}), (\d+) of the (\d+) initial advisories would be absent and (\d+) advisories would be found on the target versions, (\d+) of them outside the initial advisories \(new, or present on components not queried\)"}
BOOT_FULL = {"fr": " (aucun avis restant estimé sur les dépendances gérées par Spring Boot)", "en": " (no advisory estimated to remain on dependencies managed by Spring Boot)"}
BOOT_MAJOR = {"fr": ", migration majeure", "en": ", major migration"}
BOOT_SEP = {"fr": " ; ", "en": "; "}
BOOT_OUTSIDE = {"fr": r" ; (\d+) dépendance\(s\) hors BOM à mettre à jour séparément", "en": r"; (\d+) dependency\(ies\) outside the BOM to update separately"}
BOOT_END = {"fr": ". À vérifier par compilation, tests et nouvelle analyse comparable.", "en": ". To be checked by build, tests and a comparable new scan."}


def parse_new_boot(text):
    """The new Boot sentence, read by its strict grammar: (lang, complete, current, [option...], outside) or None."""
    for (lang, complete), start in BOOT_START.items():
        opt = BOOT_OPTION[(lang, complete)].format(v=VER) + "(" + re.escape(BOOT_FULL[lang]) + ")?(" + re.escape(BOOT_MAJOR[lang]) + ")?"
        m = re.fullmatch(start.format(v=VER).replace("(", "(", 1) + "(" + opt + ")(?:" + re.escape(BOOT_SEP[lang]) + "(" + opt + "))?(?:" + BOOT_OUTSIDE[lang] + ")?" + re.escape(BOOT_END[lang]), text)
        if not m: continue
        options = [tuple(re.fullmatch(opt, part).groups()) for part in (m.group(2), m.group(10)) if part]
        return lang, complete, m.group(1), [dict(version=o[0], cleared=int(o[1]), total=int(o[2]), remaining=int(o[3]), new=int(o[4]),
                                                 full=o[5] is not None, major=o[6] is not None) for o in options], int(m.group(18) or 0)
    return None


def parse_old_boot(text):
    """The old SpringBootPlan.summaryLine (FR or EN): (current, [(version, cleared)], total, outside) or None."""
    m = re.fullmatch(r"Spring Boot (" + VER + r")(?: : |: )(.*?)\.", text)
    if not m: return None
    found = re.findall(r"(?:passer à |upgrading to )?(" + VER + r") (?:corrige|is estimated to address) (\d+) (?:avis sur (\d+)|of (\d+) advisories|avis|advisories)", m.group(2))
    total = next((int(a or b) for _, _, a, b in found if a or b), None)
    outside = re.search(r"(\d+) (?:dépendance\(s\) hors BOM|dependenc(?:y|ies) outside the BOM)", m.group(2))
    return m.group(1), [(v, int(c)) for v, c, _, _ in found], total, int(outside.group(1)) if outside else 0


def load_scans():
    """The stored scans of tests/fixtures (JSON or gzipped JSON with components and vulnerabilities), by id."""
    out = {}
    for dp, _, fs in os.walk(os.path.join(REPO, "tests/fixtures")):
        for f in sorted(fs):
            path = os.path.join(dp, f)
            if not (f.endswith(".json") or f.endswith(".json.gz")): continue
            try:
                raw = gzip.open(path).read() if f.endswith(".gz") else open(path, "rb").read()
                d = json.loads(raw)
            except Exception:
                continue
            if isinstance(d, dict) and "vulnerabilities" in d and "components" in d and d.get("id"): out[d["id"]] = d
    return out


def expected_counters(scan, plan):
    """Every new counter of the report, recomputed here from the stored data alone (not from the Java code)."""
    vulns = scan["vulnerabilities"]
    sev = lambda v: (v.get("severity") or "").strip() or "UNKNOWN"
    distinct = lambda vs: len({v["id"] for v in vs})
    names = lambda v: [x for x in [v.get("id")] + list(v.get("aliases") or []) if x]
    kev = scan.get("kevEvidence") or {}
    kev_on, matched = kev.get("available") is True, set(kev.get("matchedCves") or {})
    kev_of = lambda v: set() if v.get("withdrawn") or not kev_on else {x.strip().upper() for x in names(v) if x.strip().upper() in matched}
    epss = scan.get("epssEvidence") or {}
    scores = epss.get("scores") or {} if epss.get("available") is True else {}
    best = lambda v: -1.0 if v.get("withdrawn") else max([scores[x.strip().upper()]["epss"] for x in names(v) if x.strip().upper() in scores] or [-1.0])
    tiles = [vulns,
             [v for v in vulns if not v.get("withdrawn") and sev(v) in ("CRITICAL", "HIGH")],
             [v for v in vulns if not v.get("withdrawn") and v.get("fixedVersions")],
             [v for v in vulns if not v.get("enriched") or v.get("withdrawn") or sev(v) in ("UNKNOWN", "NONE")]]
    kev_hits = [v for v in vulns if kev_of(v)]
    epss_hits = [v for v in vulns if not v.get("withdrawn") and not kev_of(v) and best(v) >= 0.10]
    initial = {v["id"] for v in vulns if not v.get("withdrawn")}
    new = {}
    for o in (plan or {}).get("springBoot", {}).get("options", []):
        left = {i for ids in (o.get("remainingByComponent") or {}).values() for i in ids}
        new[o["version"]] = len(left - initial)
    return {"tiles": [(len(t), distinct(t)) for t in tiles], "kev": (len(kev_hits), distinct(kev_hits), len(set().union(*map(kev_of, kev_hits)))),
            "epss": (len(epss_hits), distinct(epss_hits)), "bootNew": new}


def boot_option(plan, version):
    return next((o for o in (plan or {}).get("springBoot", {}).get("options", []) if o.get("version") == version), None)


def check_boot(o, n, ctx):
    plan = ctx["plan"]
    old, new = parse_old_boot(html.unescape(o["old"])), parse_new_boot(html.unescape(n["new"]))
    if not old or not new: return "phrase hors grammaire"
    lang, complete, cur, options, outside = new
    if cur != old[0] or [(x["version"], x["cleared"]) for x in options] != old[1] or outside != old[3]:
        return f"versions, avis absents ou hors BOM différents de l'ancien texte : {old} / {new}"
    boot = (plan or {}).get("springBoot", {})
    for x in options:
        opt = boot_option(plan, x["version"])
        if not opt or x["total"] != boot.get("totalAdvisories") or x["remaining"] != opt["remainingAdvisories"]:
            return f"{x['version']} : chiffres différents du plan"
        if x["new"] != ctx["expected"]["bootNew"].get(x["version"]):
            return f"{x['version']} : {x['new']} nouveaux, {ctx['expected']['bootNew'].get(x['version'])} attendus (plan et scan)"
        if x["full"] != (x["version"] == boot.get("fullFixOnBomManaged")) or x["major"] != (opt.get("change") == "MAJOR"):
            return f"{x['version']} : mention pleine ou majeure différente du plan"
    return None


FR_TILES = ["Avis OSV", "Avis HIGH/CRITICAL déclarés ou calculés depuis CVSS v3", "Avis avec piste de correction", "Avis non qualifiés / retirés à examiner"]
EN_TILES = ["OSV advisories", "HIGH/CRITICAL advisories, declared or computed from CVSS v3", "Advisories with potential fixes", "Unqualified or withdrawn advisories to review"]
NEW_FR_TILES = ["Occurrences d'avis OSV", "Occurrences HIGH/CRITICAL déclarées ou calculées depuis CVSS v3",
                "Occurrences avec version candidate citée par OSV (non vérifiée)", "Occurrences non qualifiées / retirées à examiner"]
NEW_EN_TILES = ["OSV advisory occurrences", "HIGH/CRITICAL occurrences, declared or computed from CVSS v3",
                "Occurrences with a candidate version cited by OSV (not verified)", "Unqualified or withdrawn occurrences to review"]
SMALL_PAIRS = {(" (corrige tout ce que gère Spring Boot)", " (aucun avis restant estimé sur les dépendances gérées par Spring Boot)"),
               (" (estimated to address every advisory on dependencies Spring Boot manages)", " (no advisory estimated to remain on dependencies managed by Spring Boot)")}
RESERVES = ["<div class='notice'>Couverture OSV partielle : ces projections reposent sur les données disponibles. Les avis initiaux ne couvrent que les composants interrogés, "
            "alors que les versions cibles ont pu être interrogées pour des composants absents de ces avis. Les chiffres projetés ne sont donc ni complets ni un minimum garanti.</div>",
            "<div class='notice'>Couverture OSV non mesurée : ces projections reposent sur les avis enregistrés ; leur complétude n&#39;est pas connue.</div>",
            "<div class='notice'>Partial OSV coverage: these projections rest on the available data. The initial advisories cover only the queried components, "
            "while the target versions may have been queried for components absent from them. The projected figures are therefore neither complete nor a guaranteed minimum.</div>",
            "<div class='notice'>OSV coverage not measured: these projections rest on the recorded advisories; their completeness is not known.</div>"]


def check_tile(o, n, ctx):
    old_l, new_l = html.unescape(o["oldlabel"]), html.unescape(n["newlabel"])
    pos_old = (FR_TILES + EN_TILES).index(old_l)
    if (NEW_FR_TILES + NEW_EN_TILES).index(new_l) != pos_old: return f"libellé {old_l!r} remplacé par {new_l!r}"
    if n["n"] is None: return None if o["n"] == "0" else "« — » à la place d'un nombre non nul"
    d = n["d"] or n["de"]
    want_n, want_d = ctx["expected"]["tiles"][pos_old % 4]
    if int(n["n"]) != want_n or n["n"] != o["n"]: return f"{n['n']} occurrences, {want_n} attendues"
    if d is None or int(d) != want_d: return f"{d} avis distincts, {want_d} attendus"
    return None


def check_row(o, n, ctx):
    plan = ctx["plan"]
    small = (html.unescape(o["osmall"]), html.unescape(n["nsmall"]))
    if small[0] != small[1] and small not in SMALL_PAIRS: return f"mention de ligne {small}"
    opt = boot_option(plan, n["v"])
    if not opt: return f"version {n['v']} absente du plan"
    if (int(n["c"]), int(n["r"]), int(n["m"])) != (opt["clearedAdvisories"], opt["remainingAdvisories"], opt["remainingOnBomManaged"]):
        return f"{n['v']} : ligne différente du plan"
    if int(n["nw"]) != ctx["expected"]["bootNew"].get(n["v"]):
        return f"{n['v']} : {n['nw']} nouveaux, {ctx['expected']['bootNew'].get(n['v'])} attendus (plan et scan)"
    return None


def check_epss(o, n, ctx):
    want_o, want_d = ctx["expected"]["epss"]
    got_o, got_d = int(n["o"] or n["oe"]), int(n["d"] or n["de"])
    return None if (got_o, got_d) == (want_o, want_d) else f"{got_d} avis distincts ({got_o} occurrences), {want_d} ({want_o}) attendus"


def check_kev(o, n, ctx):
    want = ctx["expected"]["kev"]
    got = (int(n["o"] or n["oe"]), int(n["d"] or n["de"]), int(n["c"] or n["ce"]))
    return None if got == want else f"occurrences, avis distincts, CVE distinctes {got}, {want} attendus"


# name, old pattern, new pattern, check(old_match, new_match, ctx) -> None or the reason of a refusal; ctx holds the plan
# and the counters recomputed from the stored scan (expected_counters): every new counter must equal them exactly.
# Patterns are exact templates: only figures, versions, dates and listed component names vary, and each is compared.
RULES = [
    ("tuiles : occurrences, avis distincts, au moins ou non vérifié",
     r"<strong>(?P<n>\d+)</strong>(?P<oldlabel>" + alt(*map(re.escape, FR_TILES + EN_TILES)) + ")</div>",
     r"<strong>(?:(?P<n>\d+)|—)</strong>(?P<newlabel>" + alt(*map(re.escape, NEW_FR_TILES + NEW_EN_TILES)) + r")<small>"
     + alt(r"(?P<d>\d+) avis distincts(?: · au moins : couverture (?:partielle|non mesurée))?", "non vérifié : aucun composant comparé aux avis OSV",
           r"(?P<de>\d+) distinct advisories(?: · at least: (?:partial coverage|coverage not measured))?", "not verified: no component compared with OSV advisories")
     + "</small></div>",
     check_tile),
    ("priorités : EPSS en avis distincts et occurrences",
     r"<li>EPSS ≥ 10 % : (?P<o>\d+) avis hors KEV avec une probabilité élevée d&#39;exploitation sous 30 jours \((?P<names>[^<]*?)\) ; à traiter juste après les failles KEV\.</li>"
     r"|<li>EPSS ≥ 10%: (?P<oe>\d+) advisories outside KEV with a high probability of exploitation within 30 days \((?P<namese>[^<]*?)\); handle them right after the KEV vulnerabilities\.</li>",
     r"<li>EPSS ≥ 10 % : (?P<d>\d+) avis distincts hors KEV \((?P<o>\d+) occurrences\) avec une probabilité élevée d&#39;exploitation sous 30 jours \((?P<names>[^<]*?)\) ; à traiter juste après les failles KEV\.</li>"
     r"|<li>EPSS ≥ 10%: (?P<de>\d+) distinct advisories outside KEV \((?P<oe>\d+) occurrences\) with a high probability of exploitation within 30 days \((?P<namese>[^<]*?)\); handle them right after the KEV vulnerabilities\.</li>",
     check_epss),
    ("plan Spring Boot : projection (priorités et section), grammaire stricte, rapprochée du plan",
     r"(?P<tag><li>|<p>)(?P<old>Spring Boot " + VER + r"(?: :|:) [^<]*?\.)(?=</li>|</p>)",
     r"(?P<tag><li>|<p>)(?P<new>Spring Boot " + VER + r", [^<]*?" + alt(re.escape(BOOT_END["fr"]), re.escape(BOOT_END["en"])) + r")(?=</li>|</p>)",
     check_boot),
    ("plan Spring Boot : en-têtes du tableau",
     r"<th>" + alt("Avis corrigés", r"Advisories addressed \(estimate\)") + "</th>",
     r"<th>" + alt(r"Avis initiaux estimés absents</th><th>Restants estimés \(dont nouveaux\)", r"Initial advisories estimated absent</th><th>Estimated remaining \(new among them\)") + "</th>",
     None),
    ("plan Spring Boot : lignes du tableau (version, absents, restants, nouveaux), rapprochées du plan",
     r"<tr><td>(?P<v>" + VER + r")<small>(?P<osmall>[^<]*)</small></td><td>(?P<chg>[^<]*)</td><td>(?P<c>\d+) / (?P<t>\d+)</td><td>(?P<m>\d+)</td>",
     r"<tr><td>(?P<v>" + VER + r")<small>(?P<nsmall>[^<]*)</small></td><td>(?P<chg>[^<]*)</td><td>(?P<c>\d+) / (?P<t>\d+)</td><td>"
     + alt(r"(?P<r>\d+) \(dont (?P<nw>\d+) (?:nouveau\(x\)|hors avis initiaux)\)", r"(?P<re>\d+) \((?P<nwe>\d+) (?:new|outside the initial advisories)\)") + r"</td><td>(?P<m>\d+)</td>",
     lambda o, n, ctx: check_row(o, {**n.groupdict(), "r": n["r"] or n["re"], "nw": n["nw"] or n["nwe"]}, ctx)),
    ("blocs à copier : projection en avis distincts",
     r" — (?:estimation après application : (?P<a>\d+) avis sur (?P<b>\d+)|estimate after applying it: (?P<ae>\d+) of (?P<be>\d+) advisories)</h3>",
     r" — (?:projection bornée après application : (?P<a>\d+) avis distincts sur (?P<b>\d+)|bounded projection after applying it: (?P<ae>\d+) of (?P<be>\d+) distinct advisories)</h3>",
     None),
    ("nouvelles dépendances : constat des POM consultés et réserve de complétude",
     r"<p>(?:Aucune nouvelle dépendance apportée par ces versions\.|No new dependency brought in by these versions\.)</p>"
     r"(?P<oinc><p>(?:Liste possiblement incomplète : certains POM publiés n'ont pas pu être lus pendant l'analyse\.|List possibly incomplete: some published POMs could not be read during the analysis\.)</p>)?",
     r"<p>(?:Aucune nouvelle dépendance ni version déplacée n'a été relevée dans les POM consultés(?P<ninc> ; certains POM publiés n'ont pas pu être lus : ce constat peut être incomplet)?\."
     r"|No new dependency and no moved version was found in the POMs read(?P<nince>; some published POMs could not be read: this finding may be incomplete)?\.)</p>",
     lambda o, n, ctx: None if (o["oinc"] is not None) == (n["ninc"] is not None or n["nince"] is not None) else "réserve de complétude différente"),
    ("CISA KEV : occurrences, avis distincts et CVE distinctes",
     r"<strong>CISA KEV :</strong> (?P<o>\d+) avis OSV associés à une CVE du catalogue publié le (?P<date>\S+?)\. "
     r"|<strong>CISA KEV:</strong> (?P<oe>\d+) OSV advisories linked to a CVE in the catalogue published on (?P<datee>\S+?)\. ",
     r"<strong>CISA KEV :</strong> (?P<o>\d+) occurrence\(s\) d'avis OSV \((?P<d>\d+) avis distincts\) associée\(s\) à (?P<c>\d+) CVE distincte\(s\) du catalogue publié le (?P<date>\S+?)(?:, sur les seuls composants interrogés)?\. "
     r"|<strong>CISA KEV:</strong> (?P<oe>\d+) OSV advisory occurrence\(s\) \((?P<de>\d+) distinct advisories\) linked to (?P<ce>\d+) distinct CVE\(s\) in the catalogue published on (?P<datee>\S+?)(?:, on the queried components only)?\. ",
     check_kev),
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
    ("réserve de couverture des projections (ajout, texte exact)", None, alt(*map(re.escape, RESERVES)), None),
]


def record(scope, check, ok, detail=""):
    RESULTS.append({"scope": scope, "check": check, "ok": bool(ok), "detail": detail})


def compare(old, new, plan, scan):
    """Every difference inside an allowed region; returns (ok, per-rule counts, first remaining difference).
    plan: the plan JSON of the scan (RemediationPlanner); scan: the stored scan. Every new counter must equal exactly
    what expected_counters recomputes from them."""
    ctx = {"plan": plan, "expected": expected_counters(scan, plan)}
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
            why = check(o, n, ctx) if check else None
            if why:
                return False, counts, f"{name} : {why} : {o.group(0)[:120]!r} → {n.group(0)[:200]!r}"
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
    plans = {f[:-len(".plan.json")]: json.load(open(os.path.join(directory, f), encoding="utf-8")) for f in files if f.endswith(".plan.json")}
    return reports, hashes, plans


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
        reports, hashes, _ = outputs(work)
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
    reports, hashes, plans = outputs(work)
    scans = load_scans()
    for kind, n in (("csv", 96), ("summary.html", 24), ("plan.json", 12)):
        names = [f for f in ref["sha256"] if f.endswith(kind)]
        diff = [f for f in names if hashes.get(f) != ref["sha256"][f]]
        record("W2", f"{len(names)} sorties {kind} identiques à 9fcf1c0", len(names) == n and not diff and len([f for f in hashes if f.endswith(kind)]) == n, diff or f"{len(names)}/{n}")
    totals = {}
    record("W3", "24 rapports (12 analyses × FR/EN)", len(reports) == 24 and set(reports) == set(ref["reports"]), len(reports))
    for name in sorted(ref["reports"]):
        sid_ = name.rsplit(".", 1)[0]
        ok, counts, detail = compare(ref["reports"][name], reports.get(name, ""), plans.get(sid_), scans[sid_])
        record("W3", f"{name} : seules des différences autorisées", ok, detail or counts)
        for k, v in counts.items(): totals[k] = totals.get(k, 0) + v
    # W4: the comparison refuses what it must refuse (permanent self-tests on a real pair, PetClinic FR and EN).
    sid = "f373c96e-cbe0-473b-88fc-61bf3f184b04"
    plan = plans.get(sid)
    for lang in ("fr", "en"):
        old_r, new_r = ref["reports"][f"{sid}.{lang}"], reports.get(f"{sid}.{lang}", "")
        pre = re.search(r"<pre>.*?</pre>", new_r, re.S)
        fr = lang == "fr"
        mutations = [
            ("un chiffre changé dans une ligne (29 / 142 → 30 / 142)", ("<td>29 / 142</td>", "<td>30 / 142</td>")),
            ("une version changée dans la phrase du plan (2.7.18 → 2.7.19)", (("avec 2.7.18," if fr else "with 2.7.18,"), ("avec 2.7.19," if fr else "with 2.7.19,"))),
            ("un restant différent du plan dans la phrase (118 → 113)", (("mais 118 resteraient" if fr else "but 118 would remain"), ("mais 113 resteraient" if fr else "but 113 would remain"))),
            ("un contenu non autorisé dans la phrase du plan", (("seraient absents, mais 118" if fr else "would be absent, but 118"), ("seraient absents (corrigés), mais 118" if fr else "would be absent (fixed), but 118"))),
            ("un restant différent du plan dans une ligne (118 → 113)", (("<td>118 (dont 5 nouveau(x))</td>" if fr else "<td>118 (5 new)</td>"), ("<td>113 (dont 5 nouveau(x))</td>" if fr else "<td>113 (5 new)</td>"))),
            ("une date du catalogue KEV changée dans sa région", ("2026-12-18T19:46:51.5617Z", "2026-12-17T19:46:51.5617Z")),
            ("un identifiant de composant changé dans la ligne EPSS (snakeyaml → snakeyamI)", ("(snakeyaml 1.29,", "(snakeyamI 1.29,")),
            ("un libellé de tuile échangé avec un autre", ((NEW_FR_TILES if fr else NEW_EN_TILES)[1].replace("(", "(", 1), (NEW_FR_TILES if fr else NEW_EN_TILES)[3])),
            # The new counters, each one off by one: an inequality would accept these; the exact recomputation refuses them.
            ("tuile : avis distincts faux (142 → 141)", (("<small>142 avis distincts</small>" if fr else "<small>142 distinct advisories</small>"), ("<small>141 avis distincts</small>" if fr else "<small>141 distinct advisories</small>"))),
            ("EPSS : avis distincts faux (14 → 13)", (("14 avis distincts hors KEV" if fr else "14 distinct advisories outside KEV"), ("13 avis distincts hors KEV" if fr else "13 distinct advisories outside KEV"))),
            ("KEV : avis distincts faux (3 → 2)", (("(3 avis distincts) associée(s)" if fr else "(3 distinct advisories) linked"), ("(2 avis distincts) associée(s)" if fr else "(2 distinct advisories) linked"))),
            ("KEV : CVE distinctes fausses (3 → 2)", (("à 3 CVE distincte(s)" if fr else "to 3 distinct CVE(s)"), ("à 2 CVE distincte(s)" if fr else "to 2 distinct CVE(s)"))),
            ("plan : nouveaux faux dans la phrase (5 → 4)", (("dont 5 nouveau(x) apporté(s)" if fr else "5 of them new, brought"), ("dont 4 nouveau(x) apporté(s)" if fr else "4 of them new, brought"))),
            ("plan : nouveaux faux dans une ligne (5 → 4)", (("<td>118 (dont 5 nouveau(x))</td>" if fr else "<td>118 (5 new)</td>"), ("<td>118 (dont 4 nouveau(x))</td>" if fr else "<td>118 (4 new)</td>"))),
            ("un mot ajouté hors des régions", ("<h2>", "<h2>Corrigé ")),
            ("un bloc de code modifié", (pre.group(0), pre.group(0).replace("<pre>", "<pre>9", 1)) if pre else ("", "x")),
        ]
        for label, (a_txt, b_txt) in mutations:
            mutated = new_r.replace(a_txt, b_txt, 1)
            verdict = compare(old_r, mutated, plan, scans[sid])
            record("W4", f"{lang.upper()} refusé : {label}", a_txt in new_r and mutated != new_r and not verdict[0], verdict[2][:180])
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
