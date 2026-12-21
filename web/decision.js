'use strict';
// LegacyGuard 2.3 decision view: what to do first, computed only from the analysis and, once the project is imported,
// from the patch the engine actually produced. No business figure is written here: counts, versions, files, change
// types, KEV, CVSS and EPSS all come from the report or the patch result.

const DECISION_HOW = {PARENT:'parent Spring Boot', BOOT_PROPERTY:'propriété Spring Boot', PROJECT_PROPERTY:'propriété du projet',
  INHERITED_PROPERTY:'propriété héritée redéfinie', DECLARED_VERSION:'version déclarée', DEPENDENCY_MANAGEMENT_ADDED:'ajout dependencyManagement',
  CATALOG_VERSION:'catalogue de versions', CONSTRAINT_ADDED:'ajout contrainte Gradle'};
const DECISION_KIND = {PATCH:'Corrective', MINOR:'Mineure', MAJOR:'Majeure'};
const DECISION_TOP = 5;

function decisionEsc(text) {
  return String(text ?? '').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}
function decisionPercent(part, total) {
  if (!(total > 0)) return '—';
  const value = 100 * part / total;
  // Never round a probability or a reduction up to a certainty (0.99999 is not « 100,0 % »).
  if (value > 99.9 && value < 100) return '> 99,9 %';
  return value.toFixed(1).replace('.', ',') + ' %';
}
function decisionInt(value) {
  return Number.isFinite(Number(value)) ? Number(value) : 0;
}

// Change type from the version numbers when the engine did not give one: same rule as the engine (first, then second number).
function decisionKind(from, to, engineChange) {
  if (DECISION_KIND[engineChange]) return DECISION_KIND[engineChange];
  const parse = v => /^[0-9]+(\.[0-9]+)+/.test(String(v)) ? String(v).match(/^[0-9]+(\.[0-9]+)*/)[0].split('.').map(Number) : null;
  const a = parse(from), b = parse(to);
  if (!a || !b) return 'À qualifier';
  return a[0] !== b[0] ? 'Majeure' : (a[1] ?? 0) !== (b[1] ?? 0) ? 'Mineure' : 'Corrective';
}

// « tomcat.version » → « Tomcat », « jackson-bom.version » → « Jackson », « org.apache.commons:commons-text » → « Commons Text ».
function decisionTitle(key) {
  const base = String(key).includes(':') ? String(key).split(':').pop() : String(key).replace(/\.version$/, '');
  const words = base.replace(/-bom$/, '').split(/[-_.]+/).filter(Boolean);
  return words.map(w => /^[0-9]/.test(w) ? w : w.charAt(0).toUpperCase() + w.slice(1)).join(' ') || String(key);
}

// Same rule as the engine (ProjectPatcher.reconcile): the Spring Boot parent target counts as missing when the block plans it
// and no PARENT change was placed; unplaced corrections are listed by the engine itself.
function decisionMissing(s, patch) {
  const target = String(s?.remediationPlan?.overrides?.springBootParent || '');
  const changes = Array.isArray(patch?.changes) ? patch.changes : [];
  const parent = target && target !== String(s?.springBootVersion || '') && !changes.some(c => c.how === 'PARENT') ? target : '';
  const corrections = Array.isArray(patch?.unplacedCorrections) ? patch.unplacedCorrections.map(String).filter(Boolean) : [];
  return {parent, corrections};
}

function decisionBlock(s, mode) {
  const o = s?.remediationPlan?.overrides;
  return o && o.available === true ? (o[mode] || null) : null;
}

// Actions grouped by what is changed together: a Spring Boot property (all artifacts it governs), the parent, or one coordinate.
function decisionGroups(s, mode = 'compatible', patch = null) {
  const block = decisionBlock(s, mode);
  const entries = Array.isArray(block?.entries) ? block.entries : [];
  const entryOf = new Map(entries.map(e => [String(e.coordinate), e]));
  const groups = new Map();
  // A correction the patch could not place never shares an action with placed ones, even under the same Spring Boot property:
  // otherwise the action would claim the advisories of a component the patch leaves unchanged.
  const add = (c, file, location, unplaced = false) => {
    const coordinate = String(c.coordinate || '');
    const entry = entryOf.get(coordinate);
    const parent = c.how === 'PARENT';
    const key = (unplaced ? 'unplaced|' : '') + (parent ? 'parent' : entry?.bootProperty ? 'property:' + entry.bootProperty : 'coordinate:' + coordinate);
    const id = key + '|' + c.from + '|' + c.to;
    if (!groups.has(id)) groups.set(id, {id, title: parent ? 'Parent Spring Boot' : decisionTitle(entry?.bootProperty || coordinate),
      detail: parent ? 'spring-boot-starter-parent' : entry?.bootProperty || coordinate.split(':').pop(),
      from: String(c.from || ''), to: String(c.to || ''), parent, unplaced, coordinates: new Set(), files: new Map(), entries: [], kind: ''});
    const g = groups.get(id);
    g.coordinates.add(coordinate);
    if (entry && !g.entries.includes(entry)) g.entries.push(entry);
    g.kind = g.kind || decisionKind(g.from, g.to, entry?.change);
    if (file) {
      if (!g.files.has(file)) g.files.set(file, new Set());
      if (location) g.files.get(file).add(location);
    }
  };
  if (patch && Array.isArray(patch.changes)) {
    for (const c of patch.changes) {
      // Property name only where a property is what changes (« propriété <tomcat.version> » in the engine's own words).
      const property = /PROPERTY$/.test(String(c.how)) ? (String(c.where || '').match(/<([^<>]+)>/) || [])[1] : '';
      add(c, String(c.file || ''), [DECISION_HOW[c.how] || c.how, property].filter(Boolean).join(' · '));
    }
    // What the block planned but the patch could not place stays visible as an action, marked as not placed.
    const missing = decisionMissing(s, patch);
    if (missing.parent)
      add({coordinate: 'org.springframework.boot:spring-boot-starter-parent', from: s.springBootVersion || 'non détecté', to: missing.parent, how: 'PARENT'}, '', '', true);
    for (const coordinate of missing.corrections) {
      const e = entryOf.get(coordinate);
      if (e) add({coordinate, from: e.from, to: e.to}, '', '', true);
    }
  } else {
    const target = s?.remediationPlan?.overrides?.springBootParent;
    if (target && s.springBootVersion && target !== s.springBootVersion)
      add({coordinate: 'org.springframework.boot:spring-boot-starter-parent', from: s.springBootVersion, to: target, how: 'PARENT'}, '', '');
    for (const e of entries) add({coordinate: e.coordinate, from: e.from, to: e.to}, '', '');
  }
  return [...groups.values()];
}

// Signals of the advisories each action addresses: KEV, highest CVSS, highest EPSS, advisories the target leaves behind.
function decisionSignals(group, s) {
  const vulns = (Array.isArray(s?.vulnerabilities) ? s.vulnerabilities : [])
    .filter(v => !v.withdrawn && group.coordinates.has(String(v.component)) && String(v.version) === group.from);
  const kevAvailable = s?.kevEvidence?.available === true;
  const kevCves = [...new Set(vulns.flatMap(v => typeof kevMatches === 'function' ? kevMatches(v, s.kevEvidence) : []))];
  const scores = vulns.map(v => v.cvssBaseScore).filter(x => typeof x === 'number' && Number.isFinite(x));
  const epss = vulns.map(v => typeof epssFor === 'function' ? epssFor(v, s.epssEvidence)?.epss : null).filter(x => typeof x === 'number');
  const ids = new Set(vulns.map(v => String(v.id)));
  let fixed = null;
  // Not in the patch: nothing is corrected by it, whatever the block planned.
  if (group.entries.length && ids.size && !group.unplaced) {
    const remaining = new Set(group.entries.flatMap(e => Array.isArray(e.remainingAdvisories) ? e.remainingAdvisories.map(String) : []));
    fixed = [...ids].filter(id => !remaining.has(id)).length;
  }
  return {
    kev: !vulns.length || !kevAvailable ? null : kevCves.length ? 1 : 0,
    kevCves,
    severity: scores.length ? Math.max(...scores) : null,
    epss: epss.length ? Math.max(...epss) : null,
    fixed,
    advisories: ids.size,
    open: group.unplaced ? ids.size : null
  };
}

// KEV, then CVSS, then EPSS, then advisories addressed; unknown values after known ones; then files, parent, name.
function decisionCompare(a, b) {
  for (const key of ['kev', 'severity', 'epss', 'fixed']) {
    const delta = (b[key] ?? -1) - (a[key] ?? -1);
    if (delta) return delta;
  }
  return b.files.size - a.files.size || Number(b.parent) - Number(a.parent) || a.title.localeCompare(b.title, 'fr');
}

function decisionActions(s, mode = 'compatible', patch = null) {
  const groups = decisionGroups(s, mode, patch);
  // Two actions must never share a name: same artifact name in different groups gets its group id.
  const count = new Map();
  const tally = () => { count.clear(); for (const g of groups) count.set(g.title, (count.get(g.title) || 0) + 1); };
  tally();
  // The part of a property left out of the patch is named by its artifacts (« Tomcat · tomcat-embed-core »).
  for (const g of groups) if (g.unplaced && !g.parent && count.get(g.title) > 1)
    g.title += ' · ' + [...g.coordinates].map(c => c.split(':').pop()).join(', ');
  tally();
  for (const g of groups) if (count.get(g.title) > 1 && g.coordinates.size === 1 && !g.parent) {
    const coordinate = [...g.coordinates][0];
    g.title += ' (' + coordinate.split(':')[0] + ')';
  }
  return groups.map(g => ({...g, ...decisionSignals(g, s)})).sort(decisionCompare);
}

function decisionState(s, patch = null) {
  if (!s || s.status === 'NOT_CHECKED') return 'offline';
  const c = s.osvCoverage;
  const complete = s.status === 'CHECKED' && (!c || c.available !== true || decisionInt(c.queried) >= decisionInt(c.total));
  if (patch && patch.projectMatch === false) return 'mismatch';
  if (!complete) return 'partial';
  if (!(s.vulnerabilities || []).length) return 'clean';
  if (!decisionBlock(s, 'compatible')) return 'manual';
  return patch?.estimateAdjusted === true ? 'adjusted' : 'fix';
}

function decisionActionRow(a, index, patchImport = true) {
  const facts = [a.kevCves.join(', '), a.severity != null ? 'CVSS ' + String(a.severity).replace('.', ',') : '',
    a.epss != null ? 'EPSS ' + decisionPercent(a.epss, 1) : '', a.fixed != null ? a.fixed + ' avis corrigé' + (a.fixed > 1 ? 's' : '') : '',
    a.open ? a.open + ' avis non corrigé' + (a.open > 1 ? 's' : '') + ' par le patch' : ''].filter(Boolean);
  const files = [...a.files.entries()].sort((x, y) => x[0].split('/').length - y[0].split('/').length || x[0].localeCompare(y[0]));
  const filesCell = a.unplaced
    ? '<b>Non placé</b><small>absent du patch produit : à faire à la main</small>'
    : files.length
    ? `<b>${files.length} fichier${files.length > 1 ? 's' : ''}</b>${files.map(([p]) => `<code>${decisionEsc(p)}</code>`).join('')}`
    : patchImport ? '<b>Fichiers</b><small>connus après import du projet</small>'
    : '<b>Fichiers</b><small>voir les blocs à copier</small>';
  const explain = files.length ? files.map(([p, where]) => `<div><code>${decisionEsc(p)}</code><span>${decisionEsc([...where].join(' · '))}</span></div>`).join('')
    : `<div><span>${decisionEsc(a.detail)}</span></div>`;
  return `<details class="action" data-action="${decisionEsc(a.id)}"><summary><span class="rank">${index + 1}</span><span class="group"><b>${decisionEsc(a.title)}</b>${a.kev === 1 ? '<span class="kev">Exploitation observée · KEV</span>' : ''}<small>${decisionEsc(facts.join(' · ') || a.detail)}</small></span><span class="versions">${decisionEsc(a.from)} <span>→</span> <b>${decisionEsc(a.to)}</b><small>${decisionEsc(a.kind)}</small></span><span class="files">${filesCell}</span></summary>
    <div class="explain">${explain}<p>${decisionEsc([...a.coordinates].map(c => c.split(':').pop()).join(' · '))}</p></div></details>`;
}

function decisionBanner(title, text, warning, button) {
  return `<article class="banner"><h2>${decisionEsc(title)}</h2><p>${decisionEsc(text)}</p><div class="notice warning">${decisionEsc(warning)}</div><button type="button" disabled>${decisionEsc(button)}</button></article>`;
}

// The state of a produced patch, never more than what was shown: generated; compilation, tests and a new analysis are
// left to the team. Compatibility points that the patch does not settle are listed before anything else.
function decisionPatchState(patch) {
  if (!patch || !patch.verification || patch.verification.generated !== true) return '';
  const v = patch.verification;
  const shown = x => x === 'PASSED' ? 'validée' : 'non vérifiée';
  const items = (Array.isArray(patch.compatibility) ? patch.compatibility : []).filter(n => n && n.applied !== true);
  const applied = (Array.isArray(patch.compatibility) ? patch.compatibility : []).filter(n => n && n.applied === true);
  const where = n => Array.isArray(n.locations) && n.locations.length
    ? `<small>${n.locations.slice(0, 8).map(decisionEsc).join(', ')}${n.locations.length > 8 ? ` … (${n.locations.length - 8} de plus)` : ''}</small>` : '';
  return `<p class="note patch-state"><b>État du patch :</b> généré · compilation ${shown(v.compiled)} · tests ${v.tested === 'PASSED' ? 'validés' : 'non vérifiés'} · nouvelle analyse ${v.reanalysed === 'PASSED' ? 'effectuée' : 'à faire'}.</p>`
    + applied.map(n => `<p class="note">Inclus dans le patch : ${decisionEsc(n.title)}.</p>`).join('')
    + (items.length ? `<div class="notice warning compat-check"><b>À vérifier avant d’appliquer (${items.length}) : la compatibilité n’est pas démontrée.</b><ul>${items.map(n =>
        `<li><b>${decisionEsc(n.title)}</b> — ${decisionEsc(n.detail)} ${where(n)}</li>`).join('')}</ul></div>` : '');
}

// options.patchImport: false when the server says patch generation is not available here (distribution or mission):
// no instruction to import the project is then given, the copy blocks of the report are pointed to instead.
// options.patchUnavailable: the server's reason for that (ticket 48), which tells a mission apart from a distribution.
function decisionHtml(s, patch = null, mode = 'compatible', options = {}) {
  const patchImport = options.patchImport !== false;
  const state = decisionState(s, patch);
  const total = decisionInt(s?.componentCount);
  const c = s?.osvCoverage;
  if (state === 'offline')
    return `<div class="decision-view" data-state="offline"><span class="badge amber">OSV non interrogé</span>${decisionBanner('Le nombre d’avis est inconnu',
      `Seul le contenu du SBOM a été lu (${total} composants). Les avis OSV, le catalogue KEV et les scores EPSS n’ont pas été consultés.`,
      'Pour obtenir des propositions de correction, lancez une analyse en ligne autorisée de ce SBOM.', 'Correction indisponible')}</div>`;
  if (state === 'mismatch')
    return `<div class="decision-view" data-state="mismatch"><span class="badge amber">Identité incompatible</span>${decisionBanner('Le projet importé ne correspond pas au rapport',
      `Les fichiers importés ne contiennent pas le projet analysé « ${s.project} ». Le téléchargement est désactivé pour éviter de modifier une autre application.`,
      `Sélectionnez le dossier de « ${s.project} » ou générez un nouvel inventaire à partir du projet importé.`, 'Téléchargement désactivé')}</div>`;
  if (state === 'partial') {
    const queried = decisionInt(c?.queried), all = decisionInt(c?.total) || total, missing = Math.max(0, all - queried);
    const found = (s.vulnerabilities || []).length;
    return `<div class="decision-view" data-state="partial"><span class="badge amber">${queried} / ${all} vérifiées</span>${decisionBanner(
      `${missing} dépendance${missing > 1 ? 's' : ''} reste${missing > 1 ? 'nt' : ''} à vérifier`,
      (found ? `${found} avis trouvés sur les dépendances interrogées.` : `Aucun avis détecté sur les ${queried} dépendance(s) interrogée(s).`) + ' Ce résultat ne vaut pas validation.',
      'Contrôlez les coordonnées manquantes et l’accès à OSV, puis relancez l’analyse. En ligne de commande, l’absence de correctif se termine avec le code 3.',
      found ? 'Correction à confirmer après analyse complète' : 'Aucun patch disponible')}</div>`;
  }
  if (state === 'clean')
    return `<div class="decision-view" data-state="clean"><span class="badge">Contrôle OSV complet</span><section class="decision-hero clean"><div><div class="decision good">✓ &nbsp; Aucun avis OSV correspondant</div><h2>Aucun correctif à appliquer</h2><p>Les ${total} dépendances de cet inventaire ont été contrôlées. Aucun avis connu ne correspond aux versions analysées.</p></div><div class="circle"><strong>${total} / ${total}</strong><small>composants vérifiés</small></div></section>
      <div class="pair"><article><div class="eyebrow">Prochaine étape</div><h3>Conserver ce rapport</h3><p>Utilisez-le comme point de comparaison. Relancez l’analyse après une modification des dépendances ou avant la prochaine livraison.</p></article><article><div class="eyebrow">Périmètre du contrôle</div><h3>Ce que couvre ce résultat</h3><p>La recherche porte sur les versions présentes dans l’inventaire. La configuration, le code métier et les conditions réelles d’exécution restent hors périmètre.</p></article></div></div>`;
  const distinct = new Set((s.vulnerabilities || []).map(v => String(v.id))).size;
  if (state === 'manual')
    return `<div class="decision-view" data-state="manual"><span class="badge amber">Revue manuelle</span>${decisionBanner(`${distinct} avis distincts sans correctif automatique`,
      'Aucune version corrigée publiée ne permet de proposer un patch. Les avis sont détaillés dans la section avancée.',
      'Examinez chaque avis : mise à jour majeure, remplacement de la dépendance ou mesure compensatoire.', 'Aucun patch disponible')}</div>`;
  const o = s.remediationPlan.overrides;
  const all = decisionInt(o.distinctAdvisories) || distinct;
  const compatible = decisionBlock(s, 'compatible'), extended = decisionBlock(s, 'extended');
  const current = patch && Array.isArray(patch.changes) ? patch : null;
  const theory = decisionBlock(s, mode);
  const theoretical = decisionInt(theory?.predictedAdvisoriesAfter);
  // Once a project is imported, the headline is the patch actually produced; the block figures stay labelled as theoretical.
  const after = current ? decisionInt(current.predictedAdvisoriesAfter) : theoretical;
  const adjusted = current?.estimateAdjusted === true;
  const missing = current ? decisionMissing(s, current) : {parent: '', corrections: []};
  const modeName = mode === 'extended' ? 'étendu' : 'compatible';
  // <progress> rather than inline widths: the page's Content-Security-Policy forbids inline styles.
  const bar = (label, value, tone) => `<span>${decisionEsc(label)}<b>${value} avis${tone === 'before' ? '' : ' · −' + decisionPercent(all - value, all)}</b></span><progress class="bar ${tone}" max="${all}" value="${value}" aria-label="${decisionEsc(label)} : ${value} avis sur ${all}">${value}/${all}</progress>`;
  const actions = decisionActions(s, mode, current);
  const filesChanged = current ? (current.files || []).filter(f => f.changed).length : null;
  const shown = missing.corrections.slice(0, 4).join(', ') + (missing.corrections.length > 4 ? '…' : '');
  const notes = [];
  if (current && missing.parent)
    notes.push(`La montée du parent Spring Boot vers ${missing.parent} n’a pas pu être placée dans les fichiers importés (parent absent ou version non littérale). Les avis des dépendances qu’elle devait corriger restent comptés.`);
  if (current && missing.corrections.length)
    notes.push(missing.corrections.length > 1
      ? `${missing.corrections.length} corrections du bloc ne figurent pas dans le patch (${shown}) : leurs avis restent comptés.`
      : `1 correction du bloc ne figure pas dans le patch (${shown}) : ses avis restent comptés.`);
  if (adjusted && !notes.length)
    notes.push('Une partie des corrections prévues ne figure pas dans le patch produit : leurs avis restent comptés.');
  if (adjusted)
    notes.push(`Estimation théorique du bloc ${modeName} : ${theoretical} avis restants ; patch réellement produit : ${after}.`);
  else if (current)
    notes.push('Les corrections prévues figurent toutes dans les fichiers du patch. Le résultat reste à mesurer après compilation et nouvelle analyse.');
  else if (patchImport)
    notes.push('Estimation théorique du bloc de correction. Importez le dossier du projet pour obtenir le patch réel, ses fichiers et une estimation ajustée si besoin.');
  else if (options.patchUnavailable)
    notes.push(`Estimation théorique du bloc de correction. ${String(options.patchUnavailable).replace(/[.\s]+$/, '')}. Les versions cibles et les blocs à copier sont dans la partie avancée du rapport.`);
  else
    notes.push('Estimation théorique du bloc de correction. La génération de patch n’est pas disponible dans cette distribution : les versions cibles et les blocs à copier sont dans la partie avancée du rapport.');
  const theoryBars = (compatible ? bar('Estimation théorique · compatible', decisionInt(compatible.predictedAdvisoriesAfter), 'compatible') : '')
    + (extended ? bar('Estimation théorique · étendu', decisionInt(extended.predictedAdvisoriesAfter), 'extended') : '');
  const bars = bar('Avant correction', all, 'before') + (current ? bar(`Patch produit · ${modeName}`, after, 'produced') : '') + theoryBars;
  const eyebrow = current ? `Patch produit · mode ${modeName}${adjusted ? ' · estimation ajustée' : ''}` : `Estimation théorique · patch ${modeName}`;
  const top = actions.slice(0, DECISION_TOP).map((a, i) => decisionActionRow(a, i, patchImport)).join('');
  const rest = actions.slice(DECISION_TOP).map((a, i) => decisionActionRow(a, i + DECISION_TOP, patchImport)).join('');
  const first = actions[0];
  return `<div class="decision-view" data-state="${state}"><span class="badge amber">${adjusted ? 'Estimation ajustée' : 'Correctifs à examiner'}</span>
    <section class="decision-hero"><div><div class="eyebrow">${decisionEsc(eyebrow)}</div><h2>${after} avis restants <span>sur ${all}</span></h2>
    <p>${all - after} avis distincts de moins après application, soit une baisse estimée de <b>${decisionPercent(all - after, all)}</b>.</p>${notes.map(n => `<p class="note">${decisionEsc(n)}</p>`).join('')}${decisionPatchState(current)}</div>
    <div class="numbers">${bars}
    ${filesChanged != null ? `<p class="comparison">Patch produit : ${filesChanged} fichier(s) modifié(s) sur ${(current.files || []).length}.</p>` : ''}</div></section>
    <div class="sub"><h3>${Math.min(DECISION_TOP, actions.length)} action${actions.length > 1 ? 's' : ''} à examiner</h3><p>${total} composants · ${(s.vulnerabilities || []).length} occurrences · ${all} avis distincts</p></div>
    ${first ? `<div class="notice"><b>Commencez par ${decisionEsc(first.title)}${first.kev === 1 ? ' (exploitation observée)' : ''}.</b>Classement calculé : exploitation observée (CISA KEV), puis gravité CVSS maximale, score EPSS maximal et nombre d’avis corrigés ; les valeurs inconnues passent après.</div>` : ''}
    <article class="queue">${top}</article>${rest ? `<details class="more"><summary>Voir les ${actions.length - DECISION_TOP} autres actions</summary><div class="queue">${rest}</div></details>` : ''}
    <details><summary>Comment les actions sont-elles classées ?</summary><div><p>Chaque action regroupe ce qui change ensemble : une propriété Spring Boot et toutes les dépendances qu’elle gouverne, le parent, ou une dépendance. Les fichiers viennent du patch réellement produit.</p><p>« Exploitation observée » signale une CVE du catalogue CISA KEV : une exploitation documentée dans la nature, pas une attaque sur ce projet. Le type de version (corrective, mineure, majeure) est calculé à partir des numéros et ne prédit pas l’effort de test.</p></div></details></div>`;
}

if (typeof module !== 'undefined') module.exports = {decisionPatchState, decisionMissing, decisionKind, decisionTitle, decisionGroups, decisionActions, decisionState, decisionHtml};
