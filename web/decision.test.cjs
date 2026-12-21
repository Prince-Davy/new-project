'use strict';
// LegacyGuard 2.3 decision view: six states, computed ranking, figures taken from the report and the patch only.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {test} = require('node:test');

function load() {
  const ctx = vm.createContext({console, TextEncoder, document: {getElementById: () => null, addEventListener() {}}, sessionStorage: {getItem: () => null, setItem() {}, removeItem() {}}, fetch: async () => ({ok: false, json: async () => ({})})});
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
  assert.match(html, /1 correction du bloc ne figure pas dans le patch \(g.d:lib\) : ses avis restent comptés/);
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

// ---- Contre-audit de la PR n° 39 : un test de non-régression par défaut ----

// Same shape as the engine's report for OverrideSnippetsTests.sample(); overrides and patch come from the engine itself
// (tests/fixtures/boot-parent-unplaced.json, checked against the engine by ProjectPatcherTests.engineFixtures).
const engineFixture = JSON.parse(fs.readFileSync(__dirname + '/../tests/fixtures/boot-parent-unplaced.json', 'utf8'));
function sampleReport() {
  const v = (id, component, version) => ({id, component, version, aliases: [], withdrawn: false, cvssBaseScore: 7.5});
  return {id: '55555555-5555-4555-8555-555555555555', project: 'overrides', status: 'CHECKED', componentCount: 40, springBootVersion: '2.5.0',
    createdAt: '2026-12-19T00:00:00Z', vulnerabilityCount: 6,
    vulnerabilities: [v('GHSA-t1', 'org.apache.tomcat.embed:tomcat-embed-core', '9.0.46'), v('GHSA-l1', 'ch.qos.logback:logback-core', '1.2.3'),
      v('GHSA-l2', 'ch.qos.logback:logback-core', '1.2.3'), v('GHSA-b1', 'org.springframework.boot:spring-boot', '2.5.0'),
      v('GHSA-g1', 'com.google.guava:guava', '29.0-jre'), v('GHSA-j1', 'com.fasterxml.jackson.core:jackson-databind', '2.12.3')],
    remediationPlan: {overrides: engineFixture.overrides}, recommendations: [], warnings: []};
}

test('n° 1 — parent Spring Boot non placé (moteur réel) : patch produit et estimation théorique distingués, aucun message vide', () => {
  const ctx = load();
  const s = sampleReport(), p = engineFixture.patch;
  const theory = engineFixture.overrides.compatible.predictedAdvisoriesAfter, produced = p.predictedAdvisoriesAfter;
  const all = engineFixture.overrides.distinctAdvisories;
  assert.ok(produced > theory && p.estimateAdjusted === true && p.unplacedCorrections.length === 0, 'premises of the engine case');
  const html = run(ctx, 'decisionHtml(s, p, "compatible")', {s, p});
  assert.match(html, /data-state="adjusted"/);
  assert.match(html, /Patch produit · mode compatible · estimation ajustée/);
  assert.match(html, new RegExp(`<h2>${produced} avis restants <span>sur ${all}</span>`));
  // Headline, its percentage and the « produced » bar are the same scenario.
  const pct = run(ctx, `decisionPercent(${all - produced}, ${all})`);
  assert.ok(html.includes(`baisse estimée de <b>${pct}</b>`));
  assert.ok(html.includes(`<span>Patch produit · compatible<b>${produced} avis · −${pct}</b></span><progress class="bar produced" max="${all}" value="${produced}"`));
  // The block figures remain, labelled as theoretical, never as the result.
  assert.ok(html.includes(`<span>Estimation théorique · compatible<b>${theory} avis`));
  assert.doesNotMatch(html, /<span>Compatible<b>/);
  assert.match(html, /La montée du parent Spring Boot vers 2\.7\.18 n’a pas pu être placée dans les fichiers importés/);
  assert.ok(html.includes(`Estimation théorique du bloc compatible : ${theory} avis restants ; patch réellement produit : ${produced}.`));
  assert.doesNotMatch(html, /\(\)/);
  assert.doesNotMatch(html, /\b0 correction/);
  // The parent stays an action, marked as not placed instead of disappearing.
  assert.match(html, /<b>Parent Spring Boot<\/b>[\s\S]*?2\.5\.0 <span>→<\/span> <b>2\.7\.18<\/b>[\s\S]*?<b>Non placé<\/b>/);
});

test('n° 1 — sans import, les chiffres sont présentés comme une estimation théorique', () => {
  const ctx = load();
  const html = run(ctx, 'decisionHtml(s)', {s: sampleReport()});
  assert.match(html, /Estimation théorique · patch compatible/);
  assert.doesNotMatch(html, /Patch produit/);
  assert.doesNotMatch(html, /Non placé/);
});

// Minimal DOM: every render of the detail panel creates a new decision area and new patch buttons, as the browser does.
function liveApp(responses) {
  const nodes = new Map(), pending = [];
  const node = (id) => ({id, innerHTML: '', textContent: '', value: '', dataset: {}, files: [], addEventListener() {},
    querySelector() { return null; }, querySelectorAll() { return []; }, scrollIntoView() {}});
  let buttons = [];
  const detail = node('detail-panel');
  let html = '';
  Object.defineProperty(detail, 'innerHTML', {get: () => html, set(value) {
    html = value;
    const area = node('decision-area');
    area.innerHTML = (value.match(/<div class="decision-view" data-state="[a-z]+">/) || [''])[0] + 'rendu-initial:' + (value.match(/class="detail-project">([^<]*)</) || [])[1];
    nodes.set('decision-area', area);
    const output = node('pom-patch-result');
    const box = {querySelector: (sel) => sel === '.pom-patch-result' ? output : sel === '.pom-dir' ? {files: []}
      : sel === '.pom-file' ? {files: [{size: 20, text: async () => '<project></project>'}]} : null};
    buttons = ['compatible', 'extended'].map(mode => ({dataset: {mode}, closest: () => box, output,
      addEventListener(event, callback) { this.click = callback; }}));
  }});
  detail.querySelectorAll = (sel) => sel === '.pom-patch-run' ? buttons : [];
  nodes.set('detail-panel', detail);
  const ctx = vm.createContext({console, Blob, Date, String, Map, Number, encodeURIComponent, TextEncoder, setTimeout: () => 0, clearTimeout() {},
    document: {getElementById: id => { if (!nodes.has(id)) nodes.set(id, node(id)); return nodes.get(id); }, addEventListener() {}},
    sessionStorage: {getItem: () => null, setItem() {}, removeItem() {}},
    fetch: (path) => new Promise(resolve => pending.push({path, resolve: (body) => resolve({ok: true, status: 200, json: async () => body})}))});
  vm.runInContext(fs.readFileSync(__dirname + '/decision.js', 'utf8') + '\n' + fs.readFileSync(__dirname + '/app.js', 'utf8'), ctx);
  const open = (s) => { ctx.__s = s; vm.runInContext('selected = __s; renderDetail(selected);', ctx); return buttons; };
  const settle = () => new Promise(resolve => setImmediate(resolve));
  return {ctx, open, pending, settle, area: () => nodes.get('decision-area')};
}

test('n° 2 — une réponse de patch arrivée après l’ouverture d’un autre rapport est ignorée', async () => {
  const app = liveApp();
  const a = sampleReport(), b = {...sampleReport(), id: '66666666-6666-4666-8666-666666666666', project: 'demo'};
  const [compatibleA] = app.open(a);
  compatibleA.click();
  await app.settle();
  assert.equal(app.pending.length, 1);
  assert.match(app.pending[0].path, /55555555-5555-4555-8555-555555555555\/project-patch\?mode=compatible/);
  app.open(b);
  const before = app.area().innerHTML;
  assert.match(before, /rendu-initial:demo/);
  app.pending[0].resolve(engineFixture.patch);
  await app.settle(); await app.settle();
  assert.equal(app.area().innerHTML, before, 'la synthèse de demo n’est pas remplacée par celle du rapport précédent');
  assert.doesNotMatch(app.area().innerHTML, /Patch produit/);
  assert.match(compatibleA.output.textContent, /Correction en cours/, 'le résultat obsolète n’est pas affiché non plus');
});

test('n° 2 — compatible puis étendu, réponses dans l’ordre inverse : seule la dernière demande s’affiche', async () => {
  const app = liveApp();
  const [compatible, extended] = app.open(sampleReport());
  compatible.click(); await app.settle();
  extended.click(); await app.settle();
  assert.deepEqual(app.pending.map(r => r.path.split('mode=')[1]), ['compatible', 'extended']);
  app.pending[1].resolve({...engineFixture.patch, mode: 'extended', estimateAdjusted: false, predictedAdvisoriesAfter: 2});
  await app.settle(); await app.settle();
  assert.match(app.area().innerHTML, /Patch produit · mode étendu/);
  const shown = app.area().innerHTML;
  app.pending[0].resolve(engineFixture.patch);
  await app.settle(); await app.settle();
  assert.equal(app.area().innerHTML, shown, 'la réponse compatible, plus ancienne, n’écrase pas le résultat étendu');
});

test('n° 3 — analyse partielle avec correctifs : import du projet et PR GitHub conservés dans Avancé, avec avertissement', () => {
  const app = liveApp();
  const s = {...sampleReport(), status: 'PARTIAL', osvCoverage: {available: true, total: 40, queried: 31}};
  app.open(s);
  const html = app.ctx.document.getElementById('detail-panel').innerHTML;
  assert.match(html, /data-state="partial"/);
  assert.doesNotMatch(html, /class="decision-patch"/, 'pas présenté comme la décision principale');
  const advanced = html.slice(html.indexOf('<details class="advanced-report"'));
  assert.match(advanced, /^<details class="advanced-report"><summary>Avancé[\s\S]*?<details class="partial-import">/);
  assert.match(advanced, /Analyse incomplète : le patch ne corrige que les avis trouvés sur les dépendances interrogées/);
  assert.match(advanced, /class="pom-patch-run" data-mode="compatible"/);
  assert.match(advanced, /class="gh-pr-run"/);
});

test('n° 4 — preuves du pipeline (PetClinic, SHA-256) repliées dans Avancé, après les rapports', () => {
  const page = fs.readFileSync(__dirname + '/index.html', 'utf8');
  const reports = page.indexOf('<section class="content-grid">');
  const folded = page.indexOf('<details class="advanced-tools"');
  const panel = page.indexOf('id="evidence-review-panel"');
  assert.ok(reports > 0 && folded > reports && panel > folded, 'ordre : rapports, puis Avancé, puis le panneau');
  assert.match(page.slice(folded, page.indexOf('>', folded) + 1), /^<details class="advanced-tools" id="advanced-tools">$/, 'fermé par défaut');
  assert.ok(page.indexOf('</details>', panel) > panel, 'le panneau est à l’intérieur de la section repliée');
  for (const hook of ['evidence-zip', 'evidence-sha', 'evidence-ack', 'evidence-import-button', 'evidence-result']) assert.match(page, new RegExp(hook));
});

// ---- Contre-audit de cc5a3d9 : propriétés ${env.…} non modifiables (réponse réelle du moteur) ----
const envFixture = JSON.parse(fs.readFileSync(__dirname + '/../tests/fixtures/env-properties-unplaced.json', 'utf8'));
const actionRows = (html) => html.split('<details class="action"').slice(1).map(row => row.slice(0, row.indexOf('</summary>')));

test('n° 5 — action non placée : jamais « avis corrigé », avis restés ouverts affichés', () => {
  const ctx = load();
  const html = run(ctx, 'decisionHtml(s, p, "compatible")', {s: {...sampleReport(), springBootVersion: '2.5.0'}, p: envFixture.patch});
  const unplaced = actionRows(html).filter(r => r.includes('<b>Non placé</b>'));
  assert.ok(unplaced.length >= 2, 'logback et tomcat-embed-core sont marqués non placés');
  for (const row of unplaced) {
    assert.doesNotMatch(row, /avis corrigé/, 'une action absente du patch ne corrige rien');
    assert.match(row, /\d+ avis non corrigés? par le patch/);
  }
  assert.ok(unplaced.some(r => r.includes('<b>Logback</b>')));
});

test('n° 5 — composant placé et composant non placé : jamais dans la même action, même sous une propriété Spring Boot commune', () => {
  const ctx = load();
  const s = {...sampleReport(), springBootVersion: '2.5.0'};
  // Real engine data: tomcat-embed-el placed in pom.xml, tomcat-embed-core left out.
  let rows = actionRows(run(ctx, 'decisionHtml(s, p, "compatible")', {s, p: envFixture.patch})).filter(r => /Tomcat/.test(r));
  assert.equal(rows.length, 2);
  assert.match(rows.find(r => !r.includes('Non placé')), /<code>pom\.xml<\/code>/);
  assert.match(rows.find(r => r.includes('Non placé')), /1 avis non corrigé par le patch/);
  // Same data where both artifacts are governed by tomcat.version: still two actions, the left-out part named by its artifact.
  const shared = JSON.parse(JSON.stringify(envFixture.overrides));
  for (const e of shared.compatible.entries) if (e.coordinate.startsWith('org.apache.tomcat.embed:')) e.bootProperty = 'tomcat.version';
  const html = run(ctx, 'decisionHtml(s, p, "compatible")', {s: {...s, remediationPlan: {overrides: shared}}, p: envFixture.patch});
  rows = actionRows(html).filter(r => /Tomcat/.test(r));
  assert.equal(rows.length, 2, 'tomcat.version scindée : partie placée / partie non placée');
  const placed = rows.find(r => !r.includes('Non placé')), left = rows.find(r => r.includes('Non placé'));
  assert.match(placed, /<b>Tomcat<\/b>/);
  assert.match(placed, /<code>pom\.xml<\/code>/);
  assert.doesNotMatch(placed, /avis corrigé/, 'tomcat-embed-el n’a aucun avis : l’avis de tomcat-embed-core n’est pas revendiqué');
  assert.match(left, /<b>Tomcat · tomcat-embed-core<\/b>/);
  assert.match(left, /1 avis non corrigé par le patch/);
  assert.doesNotMatch(left, /avis corrigé(?! par)/);
  // Headline stays the engine figure; the left-out corrections are named.
  assert.match(html, new RegExp(`<h2>${envFixture.patch.predictedAdvisoriesAfter} avis restants`));
  assert.match(html, /2 corrections du bloc ne figurent pas dans le patch \(ch\.qos\.logback:logback-core, org\.apache\.tomcat\.embed:tomcat-embed-core\)/);
});

// ---- 2.3.1, contre-audit n° 2 : après init --open, le rapport de cette analyse, jamais un autre ----
function launchApp({launch, remembered, scans}) {
  const nodes = new Map();
  const node = (id) => ({id, innerHTML: '', textContent: '', value: '', dataset: {}, files: [], classList: {add() {}, remove() {}, toggle() {}},
    addEventListener() {}, querySelector() { return null; }, querySelectorAll() { return []; }, scrollIntoView() {}});
  const requested = [];
  const byId = new Map(scans.map(s => [s.id, s]));
  const respond = (path) => {
    requested.push(path);
    if (path === '/api/v1/scans') return scans.map(({id, project, createdAt, status}) => ({id, project, createdAt, status}));
    const m = path.match(/^\/api\/v1\/scans\/([^/]+)(\/compare)?$/);
    if (m && m[2]) return {comparable: false};
    if (m && byId.has(decodeURIComponent(m[1]))) return byId.get(decodeURIComponent(m[1]));
    return {error: 'not found'};
  };
  const store = new Map(remembered ? [['legacyguard:selectedScanId', remembered]] : []);
  const window = {LegacyGuardAuth: {getLaunchScan: () => launch, withAuth: (o) => o, can: () => true, expired() {}}};
  const ctx = vm.createContext({console, Blob, Date, String, Map, Number, encodeURIComponent, TextEncoder, decodeURIComponent, setTimeout: () => 0, clearTimeout() {}, window,
    document: {getElementById: id => { if (!nodes.has(id)) nodes.set(id, node(id)); return nodes.get(id); }, addEventListener() {}, createElement: () => node('x')},
    sessionStorage: {getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: k => store.delete(k)},
    fetch: async (path) => { const body = respond(path); return {ok: !body.error, status: body.error ? 404 : 200, json: async () => body}; }});
  vm.runInContext(fs.readFileSync(__dirname + '/decision.js', 'utf8') + '\n' + fs.readFileSync(__dirname + '/app.js', 'utf8'), ctx);
  return {ctx, requested, panel: () => nodes.get('detail-panel').innerHTML, selectedId: () => vm.runInContext('selected?.id ?? null', ctx), store};
}
const launchReport = (id, project, createdAt) => ({...sampleReport(), id, project, createdAt});

test('n° 2 — init --open : le rapport de cette analyse est sélectionné, même si une analyse plus récente ou mémorisée existe', async () => {
  const B = launchReport('bbbbbbbb-0000-4000-8000-00000000000b', 'projet-b', '2026-12-20T10:00:00Z');
  const A = launchReport('aaaaaaaa-0000-4000-8000-00000000000a', 'projet-a', '2026-12-20T11:00:00Z');
  const app = launchApp({launch: B.id, remembered: A.id, scans: [A, B]});
  await vm.runInContext('refresh()', app.ctx);
  assert.equal(app.selectedId(), B.id);
  assert.ok(!app.requested.includes(`/api/v1/scans/${A.id}`), 'le rapport A n’est jamais chargé');
  // Later refreshes keep the person's own choice: the launch report is only the first selection.
  await vm.runInContext(`openScan('${A.id}', false)`, app.ctx);
  await vm.runInContext('refresh()', app.ctx);
  assert.equal(app.selectedId(), A.id);
});

test('n° 2 — init --open : rapport introuvable, aucun autre rapport affiché à sa place', async () => {
  const A = launchReport('aaaaaaaa-0000-4000-8000-00000000000a', 'projet-a', '2026-12-20T11:00:00Z');
  const app = launchApp({launch: 'bbbbbbbb-0000-4000-8000-00000000000b', remembered: A.id, scans: [A]});
  await vm.runInContext('refresh()', app.ctx);
  assert.equal(app.selectedId(), null);
  assert.match(app.panel(), /Le rapport de cette analyse est introuvable/);
  assert.match(app.panel(), /aucun autre rapport n’est affiché à sa place/);
  assert.ok(!app.requested.some(p => p.startsWith(`/api/v1/scans/${A.id}`)), 'pas de substitution par A');
  assert.equal(app.store.has('legacyguard:selectedScanId'), false);
});

test('n° 2 — sans init --open, la sélection habituelle est inchangée (mémorisée, sinon la plus récente)', async () => {
  const B = launchReport('bbbbbbbb-0000-4000-8000-00000000000b', 'projet-b', '2026-12-20T10:00:00Z');
  const A = launchReport('aaaaaaaa-0000-4000-8000-00000000000a', 'projet-a', '2026-12-20T11:00:00Z');
  let app = launchApp({launch: null, remembered: B.id, scans: [A, B]});
  await vm.runInContext('refresh()', app.ctx);
  assert.equal(app.selectedId(), B.id);
  app = launchApp({launch: null, remembered: null, scans: [A, B]});
  await vm.runInContext('refresh()', app.ctx);
  assert.equal(app.selectedId(), A.id);
});

test('2.3.2 patch state: generated only, compatibility points listed and escaped, nothing claimed', () => {
  const ctx = load();
  const patch = {changes: [], files: [], predictedAdvisoriesAfter: 43,
    verification: {generated: true, compiled: 'NOT_VERIFIED', tested: 'NOT_VERIFIED', reanalysed: 'NOT_VERIFIED'},
    compatibility: [
      {id: 'MYSQL_COORDINATES', applied: true, title: 'Pilote MySQL : nouvelles coordonnées dans le patch', detail: 'x', locations: ['pom.xml']},
      {id: 'H2_V2', applied: false, title: 'H2 1.4.200 → 2.1.214 <b>', detail: 'ALTER TABLE visits ALTER COLUMN id RESTART WITH 5;',
        locations: Array.from({length: 10}, (_, i) => `db/h2/schema.sql:${i + 1}`)}
    ]};
  const html = run(ctx, 'decisionPatchState(p)', {p: patch});
  assert.match(html, /généré · compilation non vérifiée · tests non vérifiés · nouvelle analyse à faire/);
  assert.match(html, /À vérifier avant d’appliquer \(1\) : la compatibilité n’est pas démontrée/);
  assert.match(html, /Inclus dans le patch : Pilote MySQL/);
  assert.match(html, /RESTART WITH 5/);
  assert.match(html, /… \(2 de plus\)/);
  assert.doesNotMatch(html, /validée|validés|effectuée|est démontrée/);
  assert.match(html, /2\.1\.214 &lt;b&gt;<\/b>/);
  assert.equal(run(ctx, 'decisionPatchState(null)'), '');
  assert.equal(run(ctx, 'decisionPatchState({changes: []})'), '', 'older results: no state invented');
  // The decision view and the patch panel both show it; the patch panel does not repeat the points as notes.
  const view = run(ctx, 'decisionHtml(s, p, "extended")', {s: report(), p: patch});
  assert.match(view, /compat-check/);
  const panel = run(ctx, 'projectPatchResult(p)', {p: {...patch, notes: ['[à vérifier] H2 1.4.200 → 2.1.214 : texte', 'Java 8 déclaré']}});
  assert.match(panel, /Java 8 déclaré/);
  assert.doesNotMatch(panel, /\[à vérifier\]/);
});

test('2.3.2 project import: configuration files and SQL scripts read, capped, never counted as build files', () => {
  const ctx = load();
  const f = p => ({webkitRelativePath: 'petclinic/' + p, name: p.split('/').pop(), size: 10});
  const entries = run(ctx, 'projectPomEntries(files).map(e => e.path)', {files: [f('pom.xml'), f('src/main/resources/application.properties'),
    f('src/main/resources/db/h2/schema.sql'), f('src/main/resources/messages.properties'), f('src/test/resources/application.properties'),
    f('target/classes/application.properties'), f('api/src/main/resources/application-prod.yml')]});
  assert.deepEqual([...entries].sort(), ['api/src/main/resources/application-prod.yml', 'pom.xml', 'src/main/resources/application.properties',
    'src/main/resources/db/h2/schema.sql'].sort());
});

test('PR 45 counter-audit: project upload — builds all sent or refused, resources by the engine rule, omissions counted, request under 24 MiB', async () => {
  const ctx = load();
  const entry = (path, size, text) => ({path, file: {size}, text: text ?? 'x'.repeat(size)});
  const read = e => Promise.resolve(e.text);
  // 1 pom.xml + 300 small SQL scripts: accepted, 100 read in path order, 200 counted.
  const many = [entry('pom.xml', 40, '<project></project>')];
  for (let i = 0; i < 300; i++) many.push(entry(`src/main/resources/db/V${String(i).padStart(3, '0')}.sql`, 9, 'SELECT 1;'));
  many.push(entry('src/main/resources/application.properties', 30, 'spring.datasource.data=classpath:x'));
  const r = await run(ctx, 'projectPayload(e, read)', {e: [...many].reverse(), read});
  assert.equal(r.error, undefined);
  const body = JSON.parse(r.json);
  assert.equal(body.files.length, 1 + 100);
  assert.equal(body.files[1].path, 'src/main/resources/application.properties', 'application files first');
  assert.equal(body.files[2].path, 'src/main/resources/db/V000.sql', 'then SQL scripts by path');
  assert.deepEqual({...body.omitted}, {application: 0, sql: 201});
  // A resource over 512 KiB or unreadable is counted, never a reason to stop.
  const odd = await run(ctx, 'projectPayload(e, read)', {e: [entry('pom.xml', 20, '<project></project>'), entry('src/main/resources/big.sql', 3 * 1024 * 1024),
    {path: 'src/main/resources/bad.sql', file: {size: 3}}], read: e => e.text === undefined ? Promise.reject(new Error('unreadable')) : Promise.resolve(e.text)});
  assert.deepEqual({...JSON.parse(odd.json).omitted}, {application: 0, sql: 2});
  // Near the transport limit: 16 MiB of build files + 8 MiB of scripts → scripts dropped from the end, counted, body under 24 MiB.
  const heavy = [];
  for (let i = 0; i < 8; i++) heavy.push(entry(`m${i}/pom.xml`, 2 * 1024 * 1024 - 100));
  for (let i = 0; i < 16; i++) heavy.push(entry(`src/main/resources/s${String(i).padStart(2, '0')}.sql`, 512 * 1024));
  const h = await run(ctx, 'projectPayload(e, read)', {e: heavy, read});
  const size = new TextEncoder().encode(h.json).length;
  assert.ok(size <= 24 * 1024 * 1024, `request of ${size} bytes`);
  assert.equal(JSON.parse(h.json).files.filter(f => f.path.endsWith('pom.xml')).length, 8, 'every build file sent');
  assert.ok(h.omitted.sql > 0 && h.omitted.sql + h.sent === 16, JSON.stringify(h.omitted));
  // Build files: refused explicitly past their own budget.
  assert.match((await run(ctx, 'projectPayload(e, read)', {e: [entry('pom.xml', 3 * 1024 * 1024)], read})).error, /pom.xml dépasse 2 Mo/);
  const tooMany = [];
  for (let i = 0; i < 301; i++) tooMany.push(entry(`m${i}/pom.xml`, 10));
  assert.match((await run(ctx, 'projectPayload(e, read)', {e: tooMany, read})).error, /300 maximum/);
});

test('lot 1: report detail — patch, GitHub, verification and deletion follow the server operations', () => {
  const ctx = load();
  const disabled = {};
  const button = name => ({set disabled(v) { disabled[name] = v; }, get disabled() { return disabled[name]; }, title: '', hidden: false});
  const nodes = {del: button('del'), patch: button('patch'), pr: button('pr'), verify: button('verify'), github: {hidden: false}};
  const detail = {querySelector: sel => sel === '#delete-scan' ? nodes.del : sel === '.github-pr' ? nodes.github : null,
    querySelectorAll: sel => sel === '.verify-candidate' ? [nodes.verify] : sel === '.pom-patch-run' ? [nodes.patch] : sel === '.gh-pr-run' ? [nodes.pr] : []};
  const ops = {REPORT_DELETE: {allowed: false, reason: 'UNAVAILABLE', message: 'Fonction non disponible dans la distribution « java-patch » : suppression.'},
    PATCH_PROJECT: {allowed: true, reason: 'ALLOWED'}, TARGET_VERIFY: {allowed: true, reason: 'ALLOWED'},
    GITHUB_PR: {allowed: false, reason: 'UNAVAILABLE', message: 'Fonction non disponible dans la distribution « java-patch » : ouverture de pull request GitHub.'}};
  const auth = {allows: o => !!ops[o]?.allowed, why: o => ops[o]?.message || '', reason: o => ops[o]?.reason || 'UNAVAILABLE'};
  run(ctx, 'applyOperations(detail, auth)', {detail, auth});
  assert.equal(nodes.del.disabled, true);
  assert.match(nodes.del.title, /« java-patch »/);
  assert.equal(nodes.patch.disabled, false);
  assert.equal(nodes.verify.disabled, false);
  assert.equal(nodes.pr.disabled, true);
  assert.equal(nodes.github.hidden, true, 'a function absent from the distribution is hidden, not merely disabled');
  // A role refusal keeps the section visible, button disabled with the role message.
  ops.GITHUB_PR = {allowed: false, reason: 'ROLE', message: 'Opération réservée au validateur'};
  nodes.github.hidden = false;
  run(ctx, 'applyOperations(detail, auth)', {detail, auth});
  assert.equal(nodes.github.hidden, false);
  assert.equal(nodes.pr.title, 'Opération réservée au validateur');
});

test('PR 46 counter-audit: no instruction to import the project where patch generation is not available', () => {
  const ctx = load();
  const html = run(ctx, 'decisionHtml(s, null, "compatible", {patchImport: false})', {s: report()});
  assert.doesNotMatch(html, /Importez le dossier du projet|connus après import du projet|importer le dossier/);
  assert.match(html, /génération de patch n’est pas disponible/);
  // Where it is available (or refused only by the role), the 2.3.2 wording stays.
  assert.match(run(ctx, 'decisionHtml(s, null, "compatible")', {s: report()}), /Importez le dossier du projet pour obtenir le patch réel/);
});

// ---- 3.0 lot 1B : tickets n° 47 et n° 48 (contre-vérification de la PR n° 46), sur le rendu réel du rapport ----

// The report detail as app.js renders it, with the session's operations as the server sends them (never recomputed here).
function renderWith(ops, s) {
  const ctx = load();
  const nodes = new Map();
  ctx.document = {getElementById: id => { if (!nodes.has(id)) nodes.set(id, {innerHTML: '', textContent: '', querySelector: () => null, querySelectorAll: () => [], addEventListener() {}}); return nodes.get(id); }, addEventListener() {}};
  ctx.window = {LegacyGuardAuth: {allows: o => !!ops[o]?.allowed, why: o => ops[o]?.message || '', reason: o => ops[o]?.reason || 'UNAVAILABLE',
    can: () => true, withAuth: o => o, expired() {}, getLaunchScan: () => null}};
  ctx.s = s;
  try { vm.runInContext('renderDetail(s)', ctx); } catch (e) { /* event wiring needs a DOM */ }
  return nodes.get('detail-panel').innerHTML;
}
const allowed = {allowed: true, reason: 'ALLOWED'};
const partialReport = () => report({status: 'PARTIAL', osvCoverage: {available: true, total: 40, queried: 30}});

test('ticket 47: partial analysis — the import section offers a GitHub pull request only when GITHUB_PR is allowed', () => {
  const javaPatch = renderWith({PATCH_PROJECT: allowed, GITHUB_PR: {allowed: false, reason: 'UNAVAILABLE',
    message: 'Fonction non disponible dans la distribution « java-patch » : ouverture de pull request GitHub.'}}, partialReport());
  const summary = html => (html.match(/<details class="partial-import"><summary>([^<]*)<\/summary>/) || [])[1];
  assert.ok(summary(javaPatch), 'the partial-import section is rendered');
  assert.doesNotMatch(summary(javaPatch), /GitHub|PR/, 'java-patch: no pull request offered');
  const standard = renderWith({PATCH_PROJECT: allowed, GITHUB_PR: allowed}, partialReport());
  assert.equal(summary(standard), 'Importer le projet ou ouvrir une PR GitHub malgré l’analyse incomplète', 'standard: 2.3.2 wording unchanged');
});

test('ticket 48: patch unavailable — the decision note says why, mission or distribution, in the server’s words', () => {
  const byMission = renderWith({PATCH_PROJECT: {allowed: false, reason: 'UNAVAILABLE',
    message: 'Fonction non activée pour la mission « consultation » (distribution « standard ») : génération de patch Maven ou Gradle.'}}, report());
  const byDistribution = renderWith({PATCH_PROJECT: {allowed: false, reason: 'UNAVAILABLE',
    message: 'Fonction non disponible dans la distribution « consultation » : génération de patch Maven ou Gradle.'}}, report());
  assert.match(byMission, /non activée pour la mission « consultation » \(distribution « standard »\)/);
  assert.doesNotMatch(byMission, /pas disponible dans cette distribution/, 'a mission restriction is not called a distribution restriction');
  assert.match(byDistribution, /non disponible dans la distribution « consultation »/);
  assert.notEqual(byMission.match(/Estimation théorique du bloc de correction\.[^<]*/)[0], byDistribution.match(/Estimation théorique du bloc de correction\.[^<]*/)[0]);
  for (const html of [byMission, byDistribution]) assert.doesNotMatch(html, /Importez le dossier du projet/);
});
