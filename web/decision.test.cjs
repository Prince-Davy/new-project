'use strict';
// LegacyGuard 2.3 decision view: six states, computed ranking, figures taken from the report and the patch only.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {test} = require('node:test');

function load() {
  const ctx = vm.createContext({console, document: {getElementById: () => null, addEventListener() {}}, sessionStorage: {getItem: () => null, setItem() {}, removeItem() {}}, fetch: async () => ({ok: false, json: async () => ({})})});
  vm.runInContext(fs.readFileSync(__dirname + '/decision.js', 'utf8') + '\n' + fs.readFileSync(__dirname + '/app.js', 'utf8'), ctx);
  return ctx;
}
const run = (ctx, code, vars = {}) => { Object.assign(ctx, vars); return vm.runInContext(code, ctx); };

// Shaped like a real report (field names of the engine's JSON), values chosen to exercise every rule.
function report(overrides = {}) {
  const v = (id, component, version, cvss, cve) => ({id, component, version, cvssBaseScore: cvss, aliases: cve ? [cve] : [], withdrawn: false, triage: 'P1', enriched: true});
  return {
    id: 'r1', project: 'shop', status: 'CHECKED', componentCount: 40, springBootVersion: '2.6.3', createdAt: '2026-12-20T00:00:00Z',
    osvCoverage: {available: true, total: 40, queried: 40},
    vulnerabilities: [
      v('GHSA-kev', 'g.log:core', '2.14.1', 10, 'CVE-2021-44228'),
      v('GHSA-kev2', 'g.log:api', '2.14.1', 6, null),
      v('GHSA-high', 'g.web:server', '9.0.1', 9.8, 'CVE-2099-0001'),
      v('GHSA-epss-a', 'g.a:lib', '1.0', 7.5, 'CVE-2099-0002'),
      v('GHSA-epss-b', 'g.b:lib', '1.0', 7.5, 'CVE-2099-0003'),
      v('GHSA-more1', 'g.c:lib', '1.0', 7.5, 'CVE-2099-0004'),
      v('GHSA-more2', 'g.c:lib', '1.0', 7.5, 'CVE-2099-0004'),
      v('GHSA-left', 'g.d:lib', '1.0', null, null)
    ],
    kevEvidence: {available: true, matchedCves: {'CVE-2021-44228': '2021-12-10'}},
    epssEvidence: {available: true, scores: {'CVE-2099-0002': {epss: 0.4, percentile: 0.9}, 'CVE-2099-0003': {epss: 0.2, percentile: 0.8},
      'CVE-2099-0004': {epss: 0.2, percentile: 0.8}}},
    remediationPlan: {overrides: {available: true, springBootParent: '2.7.18', distinctAdvisories: 8,
      compatible: {predictedAdvisoriesAfter: 3, entries: [
        {coordinate: 'g.log:core', from: '2.14.1', to: '2.17.2', change: 'MINOR', bootProperty: 'log4j2.version', remainingAdvisories: []},
        {coordinate: 'g.log:api', from: '2.14.1', to: '2.17.2', change: 'MINOR', bootProperty: 'log4j2.version', remainingAdvisories: []},
        {coordinate: 'g.web:server', from: '9.0.1', to: '9.0.99', change: 'PATCH', bootProperty: 'tomcat.version', remainingAdvisories: []},
        {coordinate: 'g.a:lib', from: '1.0', to: '1.1', change: 'MINOR', remainingAdvisories: []},
        {coordinate: 'g.b:lib', from: '1.0', to: '2.0', change: 'MAJOR', remainingAdvisories: []},
        {coordinate: 'g.c:lib', from: '1.0', to: '1.0.1', change: 'PATCH', remainingAdvisories: []},
        {coordinate: 'g.d:lib', from: '1.0', to: '1.0.2', change: 'PATCH', remainingAdvisories: ['GHSA-left']}]},
      extended: {predictedAdvisoriesAfter: 2, entries: []}}},
    ...overrides
  };
}
function patch(extra = {}) {
  return {mode: 'compatible', projectMatch: true, analysisComplete: true, predictedAdvisoriesAfter: 3, distinctAdvisories: 8,
    files: [{path: 'pom.xml', changed: true}, {path: 'web/pom.xml', changed: true}, {path: 'core/pom.xml', changed: false}],
    changes: [
      {file: 'pom.xml', coordinate: 'org.springframework.boot:spring-boot-starter-parent', from: '2.6.3', to: '2.7.18', how: 'PARENT', where: 'version du parent Spring Boot'},
      {file: 'pom.xml', coordinate: 'g.log:core', from: '2.14.1', to: '2.17.2', how: 'BOOT_PROPERTY', where: 'propriété Spring Boot <log4j2.version>'},
      {file: 'core/pom.xml', coordinate: 'g.log:core', from: '2.14.1', to: '2.17.2', how: 'DECLARED_VERSION', where: 'version déclarée dans <dependencies>'},
      {file: 'pom.xml', coordinate: 'g.log:api', from: '2.14.1', to: '2.17.2', how: 'BOOT_PROPERTY', where: 'propriété Spring Boot <log4j2.version>'},
      {file: 'web/pom.xml', coordinate: 'g.web:server', from: '9.0.1', to: '9.0.99', how: 'BOOT_PROPERTY', where: 'propriété Spring Boot <tomcat.version> redéfinie dans ce module'},
      {file: 'pom.xml', coordinate: 'g.a:lib', from: '1.0', to: '1.1', how: 'DEPENDENCY_MANAGEMENT_ADDED', where: 'nouvelle entrée de <dependencyManagement>'},
      {file: 'pom.xml', coordinate: 'g.b:lib', from: '1.0', to: '2.0', how: 'PROJECT_PROPERTY', where: 'propriété <b.version>'},
      {file: 'pom.xml', coordinate: 'g.c:lib', from: '1.0', to: '1.0.1', how: 'DECLARED_VERSION', where: 'x'},
      {file: 'pom.xml', coordinate: 'g.d:lib', from: '1.0', to: '1.0.2', how: 'DECLARED_VERSION', where: 'x'}],
    ...extra};
}

test('ranking: KEV first, then CVSS, then EPSS, then advisories corrected; unknown signals last', () => {
  const ctx = load();
  const actions = run(ctx, 'decisionActions(s, "compatible", p)', {s: report(), p: patch()});
  assert.deepEqual([...actions].map(a => a.title), ['Log4j2', 'Tomcat', 'Lib (g.a)', 'Lib (g.c)', 'Lib (g.b)', 'Lib (g.d)', 'Parent Spring Boot'],
    'Spring Boot property names the action; identical artifact names get their group id');
  const [log4j, tomcat, a, c, b, d, parent] = actions;
  assert.equal(log4j.kev, 1); assert.deepEqual([...log4j.kevCves], ['CVE-2021-44228']);
  assert.equal(log4j.severity, 10); assert.equal(log4j.fixed, 2); assert.equal(log4j.files.size, 2);
  assert.equal(tomcat.kev, 0); assert.equal(tomcat.severity, 9.8);
  assert.equal(a.epss, 0.4, 'same CVSS: higher EPSS first');
  assert.equal(c.fixed, 2, 'same CVSS and EPSS: more advisories corrected first');
  assert.equal(b.fixed, 1);
  assert.equal(d.severity, null, 'unknown CVSS after known ones');
  assert.equal(d.fixed, 0, 'advisory left at the target is not counted as corrected');
  assert.equal(parent.parent, true);
  assert.equal(log4j.kind, 'Mineure'); assert.equal(tomcat.kind, 'Corrective'); assert.equal(b.kind, 'Majeure');
  assert.equal(parent.kind, 'Mineure', 'computed from the numbers when the engine gave no change type');
});

test('fix state: every figure comes from the report or the patch (changing the data changes the page)', () => {
  const ctx = load();
  const html = run(ctx, 'decisionHtml(s)', {s: report()});
  assert.match(html, /data-state="fix"/);
  assert.match(html, /3 avis restants <span>sur 8<\/span>/);
  assert.match(html, /5 avis distincts de moins/);
  assert.match(html, /62,5 %/);
  assert.match(html, /<progress class="bar compatible" max="8" value="3"/);
  assert.match(html, /<progress class="bar extended" max="8" value="2"/);
  assert.match(html, /Commencez par Log4j2 \(exploitation observée\)/);
  assert.match(html, /Exploitation observée · KEV/);
  assert.match(html, /connus après import du projet/, 'files unknown before the project is imported');
  const other = run(ctx, 'decisionHtml(s)', {s: report({remediationPlan: {overrides: {...report().remediationPlan.overrides, distinctAdvisories: 20,
    compatible: {...report().remediationPlan.overrides.compatible, predictedAdvisoriesAfter: 11}}}})});
  assert.match(other, /11 avis restants <span>sur 20<\/span>/);
  assert.match(other, /45,0 %/);
  assert.doesNotMatch(html + other, /\bstyle="/, 'no inline style: the page Content-Security-Policy forbids it');
});

test('fix state with the real patch: files, locations and property names from the engine', () => {
  const ctx = load();
  const html = run(ctx, 'decisionHtml(s, p, "compatible")', {s: report(), p: patch()});
  assert.match(html, /<b>2 fichiers<\/b><code>pom.xml<\/code><code>core\/pom.xml<\/code>/);
  assert.match(html, /propriété Spring Boot · log4j2.version/);
  assert.match(html, /<code>core\/pom.xml<\/code><span>version déclarée<\/span>/, 'no property name where a version is declared');
  assert.match(html, /propriété du projet · b.version/);
  assert.match(html, /Patch produit : 2 fichier\(s\) modifié\(s\) sur 3/);
  assert.match(html, /figurent toutes dans les fichiers du patch/);
  assert.match(html, /Voir les 2 autres actions/);
  assert.match(html, /Lib \(g.a\)/);
});

test('adjusted state: estimate of the patch actually produced, corrections left out named', () => {
  const ctx = load();
  const html = run(ctx, 'decisionHtml(s, p, "compatible")', {s: report(), p: patch({estimateAdjusted: true, predictedAdvisoriesAfter: 5, unplacedCorrections: ['g.d:lib']})});
  assert.match(html, /data-state="adjusted"/);
  assert.match(html, /Estimation ajustée/);
  assert.match(html, /5 avis restants <span>sur 8<\/span>/);
  assert.match(html, /1 correction\(s\) ne figurent pas dans le patch \(g.d:lib\)/);
});

test('clean state: N / N verified, no correction', () => {
  const ctx = load();
  const html = run(ctx, 'decisionHtml(s)', {s: report({vulnerabilities: [], componentCount: 58, osvCoverage: {available: true, total: 58, queried: 58}})});
  assert.match(html, /data-state="clean"/);
  assert.match(html, /58 \/ 58/);
  assert.match(html, /Aucun correctif à appliquer/);
});

test('partial state: never « no known vulnerability », verified count shown, no patch', () => {
  const ctx = load();
  for (const s of [report({status: 'PARTIAL', vulnerabilities: [], osvCoverage: {available: true, total: 8, queried: 3}}),
                   report({status: 'CHECKED', vulnerabilities: [], osvCoverage: {available: true, total: 8, queried: 3}})]) {
    const html = run(ctx, 'decisionHtml(s)', {s});
    assert.match(html, /data-state="partial"/);
    assert.match(html, /3 \/ 8 vérifiées/);
    assert.match(html, /5 dépendances restent à vérifier/);
    assert.match(html, /ne vaut pas validation/);
    assert.doesNotMatch(html, /Aucun avis OSV correspondant|Aucun correctif à appliquer/);
  }
  const found = run(ctx, 'decisionHtml(s)', {s: report({status: 'PARTIAL', osvCoverage: {available: true, total: 40, queried: 30}})});
  assert.match(found, /8 avis trouvés sur les dépendances interrogées/);
  assert.doesNotMatch(found, /restants/, 'no estimate on an incomplete analysis');
});

test('offline, mismatch and manual states', () => {
  const ctx = load();
  const offline = run(ctx, 'decisionHtml(s)', {s: report({status: 'NOT_CHECKED', vulnerabilities: []})});
  assert.match(offline, /data-state="offline"/); assert.match(offline, /Le nombre d’avis est inconnu/); assert.match(offline, /40 composants/);
  const mismatch = run(ctx, 'decisionHtml(s, p)', {s: report(), p: patch({projectMatch: false})});
  assert.match(mismatch, /data-state="mismatch"/); assert.match(mismatch, /« shop »/); assert.match(mismatch, /Téléchargement désactivé/);
  assert.doesNotMatch(mismatch, /pom-download/);
  const manual = run(ctx, 'decisionHtml(s)', {s: report({remediationPlan: {overrides: {available: false}}})});
  assert.match(manual, /data-state="manual"/); assert.match(manual, /8 avis distincts sans correctif automatique/);
});

test('report layout: decision first, patch import only when corrections exist, former screens in « Avancé »', () => {
  const ctx = load();
  const nodes = new Map();
  ctx.document = {getElementById: id => { if (!nodes.has(id)) nodes.set(id, {innerHTML: '', textContent: '', querySelector: () => null, querySelectorAll: () => [], addEventListener() {}}); return nodes.get(id); }, addEventListener() {}};
  const render = s => { ctx.s = s; try { vm.runInContext('renderDetail(s)', ctx); } catch (e) { /* event wiring needs a DOM */ } return nodes.get('detail-panel').innerHTML; };
  const html = render(report());
  assert.ok(html.indexOf('decision-area') < html.indexOf('advanced-report'), 'decision before the advanced section');
  assert.ok(html.indexOf('class="decision-patch"') > 0 && html.indexOf('class="decision-patch"') < html.indexOf('advanced-report'));
  assert.ok(html.indexOf('Les prochaines décisions') > html.indexOf('advanced-report'), 'former summary kept, inside « Avancé »');
  assert.ok(html.indexOf('Correctifs prêts à copier') > html.indexOf('advanced-report'));
  assert.ok(html.indexOf('report-actions') > html.indexOf('</details>'), 'exports stay visible');
  const clean = render(report({vulnerabilities: [], osvCoverage: {available: true, total: 40, queried: 40}}));
  assert.doesNotMatch(clean, /class="decision-patch"/, 'no project import when nothing is to fix');
});
