'use strict';
const api = '/api/v1/scans';
const el = (id) => document.getElementById(id);
let scans = [];
let selected = null;
// Each report display and each patch request gets a new number: a response for an older one is ignored.
let patchRequestSeq = 0;
const selectionKey = 'legacyguard:selectedScanId';

function rememberSelection(id) {
  try {
    if (id) sessionStorage.setItem(selectionKey, id);
    else sessionStorage.removeItem(selectionKey);
  } catch { /* Browser storage may be disabled. Selection still works in memory. */ }
}
function rememberedSelection() {
  try { return sessionStorage.getItem(selectionKey); }
  catch { return null; }
}

// Presentation-only translation of known historical engine messages.
function localizedReportText(value) {
  if (typeof window !== 'undefined' && window.LegacyGuardFrench?.message) {
    return window.LegacyGuardFrench.message(value);
  }
  return value;
}
function localizedCode(group, value) {
  if (typeof window !== 'undefined' && window.LegacyGuardFrench?.label) {
    return window.LegacyGuardFrench.label(group, value);
  }
  return value;
}
// Lot 1C-1: language of the delivered report, chosen apart from the interface language (kept in memory only).
let reportLanguage = 'fr';
function reportHref(base) { return reportLanguage === 'en' ? `${base}?lang=en` : base; }
function escapeHtml(text) {
  return String(text ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function showToast(message, error = false) {
  const box = el('toast');
  box.textContent = message;
  box.className = `show${error ? ' error' : ''}`;
  if (showToast.t) clearTimeout(showToast.t);
  showToast.t = setTimeout(() => { box.className = ''; }, 4800);
}
async function request(path, options = {}) {
  const response = await fetch(path, (typeof window !== 'undefined' && window.LegacyGuardAuth) ? window.LegacyGuardAuth.withAuth(options) : options);
  let body;
  try { body = await response.json(); } catch { body = {}; }
  if (response.status === 401 && typeof window !== 'undefined' && window.LegacyGuardAuth?.expired) {
    window.LegacyGuardAuth.expired();
    throw new Error('Session expirée : reconnectez-vous avec un code temporaire.');
  }
  if (!response.ok) throw new Error(body.error || `Erreur HTTP ${response.status}`);
  return body;
}
function statusText(status) {
  return ({CHECKED:'Vérifié',PARTIAL:'Partiel',NOT_CHECKED:'Non vérifié'})[status] || status;
}
function dateText(date) {
  try { return new Date(date).toLocaleDateString('fr-FR',{day:'2-digit',month:'short',year:'numeric'}); }
  catch { return date || '—'; }
}
// Dashboard metrics intentionally distinguish projects, latest inventories and historical findings.
// A project is identified by its normalized name until proper project IDs are introduced.
function dashboardMetrics(reports) {
  const latestByProject = new Map();
  const historicalFindings = new Set();
  let checkedScans = 0;
  let partialScans = 0;
  for (const scan of reports) {
    const project = String(scan.project || '').trim().toLocaleLowerCase('fr-FR') || String(scan.id || '');
    const current = latestByProject.get(project);
    if (!current || String(scan.createdAt || '') > String(current.createdAt || '')) {
      latestByProject.set(project, scan);
    }
    if (scan.status === 'CHECKED' || scan.status === 'PARTIAL') {
      if (scan.status === 'CHECKED') checkedScans++;
      else partialScans++;
      // Valid OSV matches may be reported even when details or a different
      // dependency failed. Do not silently hide these findings.
      for (const v of scan.vulnerabilities || []) {
        if (!v || !v.id) continue;
        // Same GHSA on the same component in repeated scans counts once.
        historicalFindings.add(JSON.stringify([project, String(v.component || ''), String(v.id)]));
      }
    }
  }
  return {
    applications: latestByProject.size,
    components: [...latestByProject.values()].reduce((n, s) => n + (Number(s.componentCount) || 0), 0),
    advisories: historicalFindings.size,
    checkedScans,
    partialScans
  };
}
function renderSummary() {
  const metrics = dashboardMetrics(scans);
  el('m-apps').textContent = metrics.applications.toLocaleString('fr-FR');
  el('m-deps').textContent = metrics.components.toLocaleString('fr-FR');
  el('m-vulns').textContent = metrics.advisories.toLocaleString('fr-FR');
  el('m-checked').textContent = (metrics.checkedScans + metrics.partialScans).toLocaleString('fr-FR');
  const breakdown = el('m-scan-breakdown');
  if (breakdown) breakdown.textContent = `${metrics.checkedScans} complète${metrics.checkedScans === 1 ? '' : 's'} · ${metrics.partialScans} partielle${metrics.partialScans === 1 ? '' : 's'}`;
  el('scan-count').textContent = `${scans.length} rapport${scans.length === 1 ? '' : 's'}`;
}
function renderList() {
  if (!scans.length) {
    el('scans-body').innerHTML = '<tr><td colspan="6"><div class="empty-table">Aucune analyse. Importez un SBOM ou chargez la démo.</div></td></tr>';
    return;
  }
  el('scans-body').innerHTML = scans.map((s) => `<tr><td>${escapeHtml(s.project)}</td><td>${s.componentCount}</td><td>${s.vulnerabilityCount}</td><td><span class="status ${escapeHtml(s.status)}">${statusText(s.status)}</span></td><td>${escapeHtml(dateText(s.createdAt))}</td><td><button class="row-action" data-open="${escapeHtml(s.id)}" aria-label="Afficher le rapport ${escapeHtml(s.project)}">Voir →</button></td></tr>`).join('');
  el('scans-body').querySelectorAll('[data-open]').forEach((button) => {
    button.addEventListener('click', () => openScan(button.dataset.open));
  });
}
function priorityOrder(v) {
  return ({P0:0,P1:1,P2:2,P3:3,REVIEW:4})[v.triage || 'REVIEW'] ?? 4;
}
function priorityText(v) {
  return ({P0:'P0 · Critique (source ou CVSS)',P1:'P1 · Haute (source ou CVSS)',P2:'P2 · Moyenne (source ou CVSS)',P3:'P3 · Basse (source ou CVSS)',REVIEW:'À qualifier'})[v.triage] || 'À qualifier';
}
function candidateResultText(result) {
  const matched = Array.isArray(result.matchingAdvisoryIds) ? result.matchingAdvisoryIds.length : 0;
  const persistent = Array.isArray(result.originalMatchesStillPresent) ? result.originalMatchesStillPresent.length : 0;
  if (result.verdict === 'OSV_MATCHES_FOUND') return `OSV trouve encore ${matched} avis sur cette version (dont ${persistent} déjà présents dans le scan initial). Ce candidat ne doit pas être considéré comme corrigé. Aucun test de compatibilité effectué.`;
  if (result.verdict === 'NO_OSV_MATCHES') return 'Aucun avis OSV trouvé pour cette coordonnée et cette version à la date du contrôle. Ce résultat ne prouve ni la correction complète, ni la compatibilité ou la sécurité de l’application.';
  return `Contrôle non concluant : ${String(result.reason || 'couverture OSV insuffisante')}. Aucune validation de correction.`;
}
function renderOsvCoverage(s) {
  const coverage = s.osvCoverage;
  const total = coverage?.total;
  const queried = coverage?.queried;
  const known = coverage?.available === true && Number.isSafeInteger(total) &&
    Number.isSafeInteger(queried) && total >= 0 && total <= 10000 &&
    queried >= 0 && queried <= total;
  if (!known) {
    return `<section class="osv-coverage" aria-label="Périmètre du contrôle OSV">
      <h4>Couverture de la recherche OSV</h4>
      <p>Mesure indisponible pour ce rapport historique. Le statut enregistré ne prouve pas une couverture complète du SBOM.</p>
    </section>`;
  }
  const unqueried = total - queried;
  let message = '';
  if (s.status === 'NOT_CHECKED') {
    message = 'Recherche OSV non demandée. Aucune dépendance interrogée.';
  } else if (s.status === 'PARTIAL') {
    message = 'Recherche incomplète : examiner les avertissements et les composants non interrogés.';
  } else if (s.status === 'CHECKED' && unqueried === 0 && total > 0) {
    message = 'Toutes les entrées de cet inventaire ont été interrogées ; cela ne prouve pas la sécurité de l’application.';
  } else {
    message = 'Couverture à examiner : le statut et les compteurs ne permettent pas de conclure.';
  }
  return `<section class="osv-coverage" aria-label="Périmètre du contrôle OSV">
    <div class="osv-coverage-head"><h4>Couverture de la recherche OSV</h4><strong>${queried} / ${total} composants</strong></div>
    <progress class="osv-coverage-meter" value="${queried}" max="${Math.max(total, 1)}">${queried} / ${total}</progress>
    <p>${unqueried} composant${unqueried === 1 ? '' : 's'} non interrogé${unqueried === 1 ? '' : 's'}. ${message}</p>
    <p class="osv-coverage-limit">Indicateur limité au SBOM fourni et aux réponses de recherche OSV, sans preuve d’exhaustivité, de non-exploitabilité ni de compatibilité des correctifs.</p>
  </section>`;
}
const OSV_GAP_LABELS = Object.freeze({
  MISSING_COORDINATES:['Coordonnées Maven incomplètes','Vérifier groupId/artifactId dans le SBOM et sa génération Maven.'],
  MISSING_VERSION:['Version absente','Générer un SBOM avec les versions Maven réellement résolues.'],
  UNSUPPORTED_ECOSYSTEM:['Écosystème non pris en charge par ce contrôle Maven','Utiliser un analyseur compatible avec cet écosystème ; ne pas le déclarer Maven artificiellement.'],
  QUERY_LIMIT:['Limite de 1 000 requêtes atteinte','Réaliser des contrôles par périmètre réduit ; vérifier les dépendances restantes.'],
  OSV_REQUEST_FAILED:['Requête OSV interrompue','Contrôler la connectivité et la disponibilité d’OSV, puis relancer.'],
  OSV_INVALID_RESPONSE:['Réponse OSV inexploitable','Examiner la réponse OSV et réessayer la recherche.'],
  OSV_PAGINATION_LIMIT:['Pagination OSV inachevée','Réduire le périmètre ou compléter la recherche manuellement.'],
  NOT_ATTEMPTED_AFTER_FAILURE:['Non interrogé après une interruption','Relancer l’analyse après résolution de l’erreur précédente.'],
  NOT_REQUESTED:['Recherche OSV non activée','Relancer l’analyse en activant la recherche OSV en ligne.']
});
function renderOsvGaps(s) {
  const diagnostics = s.osvDiagnostics;
  if (diagnostics?.available !== true || !Array.isArray(diagnostics.gaps)) {
    return '<section class="osv-gaps-summary"><h4>Dépendances non interrogées · Diagnostic OSV</h4><p>Motifs indisponibles pour cet ancien rapport. Relancer une analyse OSV pour obtenir le détail par dépendance.</p></section>';
  }
  const gaps = diagnostics.gaps;
  const expected = s.osvCoverage?.available === true ? s.osvCoverage.total - s.osvCoverage.queried : null;
  if (expected !== null && expected !== gaps.length) {
    return '<section class="osv-gaps-summary"><h4>Dépendances non interrogées · Diagnostic OSV</h4><p>Incohérence entre les compteurs et les motifs. Diagnostic non fiable : réimporter le SBOM et relancer.</p></section>';
  }
  if (gaps.length === 0) {
    return '<section class="osv-gaps-summary"><h4>Dépendances non interrogées · Diagnostic OSV</h4><p>Aucune entrée non interrogée documentée. La couverture ne prouve ni l’exhaustivité du SBOM ni la complétude des fiches de vulnérabilité.</p></section>';
  }
  const rows = gaps.slice(0,100).map(gap => {
    const [label,action] = OSV_GAP_LABELS[gap.reason] || ['Motif non reconnu','Examiner cette entrée et relancer la recherche.'];
    const index = Number.isSafeInteger(gap.index) && gap.index >= 0 ? gap.index + 1 : '—';
    return '<tr><td>' + index + '</td><td>' + escapeHtml(gap.component || 'Inconnu')
      + ' <small>@ ' + escapeHtml(gap.version || 'Version absente') + '</small></td><td>'
      + escapeHtml(label) + '</td><td>' + escapeHtml(action) + '</td></tr>';
  }).join('');
  const truncated = gaps.length > 100
    ? '<p class="osv-gaps-limit">100 lignes affichées sur ' + gaps.length + ' : utilisez le CSV pour la liste complète.</p>' : '';
  return '<section class="osv-gaps-summary" aria-label="Composants non interrogés par OSV"><h4>Dépendances non interrogées · Diagnostic OSV</h4>'
    + '<details class="osv-gaps"><summary>Examiner les ' + gaps.length + ' entrées et les actions recommandées</summary>'
    + '<div class="osv-gaps-scroll"><table><thead><tr><th>Entrée SBOM</th><th>Composant</th><th>Motif</th><th>Action recommandée</th></tr></thead><tbody>'
    + rows + '</tbody></table></div>' + truncated
    + '<p class="osv-gaps-limit">Une absence d’interrogation OSV n’indique pas qu’une dépendance est vulnérable.</p></details></section>';
}
function kevMatches(v, evidence) {
  if (evidence?.available !== true || !evidence.matchedCves ||
      typeof evidence.matchedCves !== 'object') return [];
  const ids = [v.id, ...(Array.isArray(v.aliases) ? v.aliases : [])];
  return [...new Set(ids.map(x => String(x || '').trim().toUpperCase())
    .filter(x => /^CVE-[0-9]{4}-[0-9]{4,19}$/.test(x)))]
    .filter(x => Object.prototype.hasOwnProperty.call(evidence.matchedCves, x));
}
const EPSS_ATTENTION = 0.10;
// Highest FIRST EPSS score among the advisory CVE ids, or null when the snapshot has none.
function epssFor(v, evidence) {
  if (v.withdrawn || evidence?.available !== true || !evidence.scores || typeof evidence.scores !== 'object') return null;
  let best = null;
  for (const raw of [v.id, ...(Array.isArray(v.aliases) ? v.aliases : [])]) {
    const id = String(raw || '').trim().toUpperCase();
    if (!Object.prototype.hasOwnProperty.call(evidence.scores, id)) continue;
    const score = evidence.scores[id];
    if (!score || typeof score.epss !== 'number' || typeof score.percentile !== 'number') continue;
    if (!best || score.epss > best.epss) best = score;
  }
  return best;
}
function epssValue(v, s) {
  const score = epssFor(v, s.epssEvidence);
  return score ? score.epss : -1;
}
function percentFr(value) {
  return (value * 100).toFixed(1).replace('.', ',') + ' %';
}
// 0 = CISA KEV, 1 = EPSS at or above 10 %, 2 = everything else.
function kevSort(v, s) {
  if (kevMatches(v, s.kevEvidence).length) return 0;
  return epssValue(v, s) >= EPSS_ATTENTION ? 1 : 2;
}
function epssSummary(vulnerabilities, s) {
  const components = new Map();
  let count = 0;
  for (const v of vulnerabilities) {
    if (kevSort(v, s) !== 1) continue;
    count++;
    const name = String(v.component || '').split(':').pop() + ' ' + String(v.version || '');
    components.set(name, Math.max(components.has(name) ? components.get(name) : -1, epssValue(v, s)));
  }
  if (!count) return null;
  const names = [...components.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(e => e[0]);
  const listed = names.slice(0, 3).join(', ') + (names.length > 3 ? ' (+' + (names.length - 3) + ')' : '');
  return 'EPSS ≥ 10 % : ' + count + ' avis hors KEV avec une probabilité élevée d’exploitation sous 30 jours (' +
    listed + ') ; à traiter juste après les failles KEV.';
}
const KEV_SUMMARY_LINES = 3;
function cvssScore(v) {
  return typeof v.cvssBaseScore === 'number' && Number.isFinite(v.cvssBaseScore) ? v.cvssBaseScore : -1;
}
// One entry per family (groupId + version) with every KEV-listed CVE, highest CVSS first.
function kevComponentGroups(vulnerabilities, evidence) {
  const groups = new Map();
  for (const v of vulnerabilities) {
    if (v.withdrawn) continue;
    const cves = kevMatches(v, evidence);
    if (!cves.length) continue;
    const component = String(v.component);
    const group = component.includes(':') ? component.slice(0, component.indexOf(':')) : component;
    const key = group + '\u0000' + String(v.version);
    if (!groups.has(key)) groups.set(key, {group, version: String(v.version), members: new Set(), scores: new Map()});
    const g = groups.get(key);
    g.members.add(component);
    for (const cve of cves) g.scores.set(cve, Math.max(g.scores.has(cve) ? g.scores.get(cve) : -1, cvssScore(v)));
  }
  return [...groups.values()].map(g => {
    const cves = [...g.scores.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(e => e[0]);
    const members = [...g.members].sort();
    const component = members.length === 1 ? members[0]
      : g.group + ' (' + members.map(m => m.slice(m.indexOf(':') + 1)).join(', ') + ')';
    return {component, version: g.version, cves, maxCvss: Math.max(...g.scores.values())};
  }).sort((a, b) => b.maxCvss - a.maxCvss || a.component.localeCompare(b.component) || a.version.localeCompare(b.version));
}
const CHANGE_LABELS = {PATCH:'correctif sur la branche actuelle', MINOR:'montée de version mineure', MAJOR:'montée de version MAJEURE'};
// Remediation target computed from OSV affected ranges (and Maven Central when checked).
function remediationTarget(p) {
  const target = String(p.minimumCommonCandidate || '');
  const verify = (version, label) => `<button type="button" class="verify-candidate" data-component="${escapeHtml(p.component)}" data-installed="${escapeHtml(p.currentVersion)}" data-candidate="${escapeHtml(version)}">${label}</button><span class="candidate-result" role="status" aria-live="polite"></span>`;
  if (p.minimumCommonCandidateStatus !== 'RANGES_CLEAR_FOR_KNOWN_ADVISORIES') {
    if (target) return `<p class="candidate-threshold">Premier seuil commun documenté par les événements OSV : <strong>${escapeHtml(target)}</strong> · <em>À contrôler, non certifié comme version corrigée.</em> ${verify(target, 'Tester ce seuil sur OSV')}</p>`;
    return `<p class="candidate-threshold">${escapeHtml(p.targetNote || 'Seuil commun non déterminable à partir des métadonnées OSV : revue humaine nécessaire.')}</p>`;
  }
  const change = CHANGE_LABELS[p.recommendedChange] || 'changement à qualifier';
  const published = (p.releaseCheck === 'MAVEN_CENTRAL' ? 'publiée sur Maven Central' : 'existence sur Maven Central non vérifiée')
    + (p.targetCheckedOnOsv ? ' · contrôlée sur OSV' : '');
  let html = `<p class="candidate-threshold${p.majorUpgradeRequired ? ' major' : ''}">Version cible : <strong>${escapeHtml(target)}</strong> · ${escapeHtml(change)} · ${escapeHtml(published)} · hors de toutes les plages affectées des avis connus. ${verify(target, 'Contrôler sur OSV')}</p>`;
  if (p.targetNote) html += `<p class="vuln-hint">${escapeHtml(p.targetNote)}</p>`;
  const best = p.bestOnCurrentMajor || {};
  if (best.version) {
    const left = Array.isArray(best.remainingAdvisories) ? best.remainingAdvisories : [];
    html += `<p class="vuln-hint">Pour rester sur la version majeure actuelle : <strong>${escapeHtml(best.version)}</strong> · ${left.length} avis resteraient ouverts${left.length ? ' (' + escapeHtml(left.slice(0, 6).join(', ')) + (left.length > 6 ? '…' : '') + ')' : ''}.</p>`;
  }
  const f = p.family || {};
  if (f.groupId) {
    const stay = f.familyStayOnMajor || {};
    const stayLeft = Array.isArray(stay.remainingAdvisories) ? stay.remainingAdvisories.length : 0;
    html += `<p class="vuln-hint family">Famille ${escapeHtml(f.groupId)} ${escapeHtml(f.installedVersion)} : ${escapeHtml(f.note || '')}${stay.version ? ` Pour rester sur la version majeure : ${escapeHtml(stay.version)} (${stayLeft} avis resteraient ouverts sur la famille).` : ''}</p>`;
  }
  return html;
}
// "Upgrade Spring Boot instead of 30 dependencies": advisories cleared by each Spring Boot line.
function springBootPanel(sb) {
  if (!sb || sb.available !== true || !Array.isArray(sb.options) || !sb.options.length) return '';
  const total = Number(sb.totalAdvisories) || 0;
  const rows = sb.options.map(o => {
    const tags = [];
    if (o.version === sb.bestSameMajor) tags.push('meilleure option sans changement de version majeure');
    if (o.version === sb.fullFixOnBomManaged) tags.push('corrige tout ce que gère Spring Boot');
    const outside = Array.isArray(o.outsideBom) ? o.outsideBom.length : 0;
    return `<tr${tags.length ? ' class="boot-highlight"' : ''}><td><strong>${escapeHtml(o.version)}</strong>${tags.length ? '<br><small>' + escapeHtml(tags.join(' · ')) + '</small>' : ''}</td><td>${escapeHtml(({PATCH:'Correctif',MINOR:'Mineure',MAJOR:'MAJEURE'})[o.change] || o.change)}</td><td>${Number(o.clearedAdvisories) || 0} / ${total}</td><td>${Number(o.remainingOnBomManaged) || 0}</td><td>${outside}</td><td><small>${escapeHtml(o.migrationNote || '')}</small></td></tr>`;
  }).join('');
  return `<section class="boot-plan" aria-label="Options Spring Boot"><h5>Monter Spring Boot plutôt que chaque dépendance</h5><p>${escapeHtml(sb.summaryLine || '')}</p><div class="graph-table-wrap"><table class="graph-table"><thead><tr><th>Spring Boot</th><th>Changement</th><th>Avis corrigés</th><th>Restants (gérés par Boot)</th><th>Dépendances hors BOM</th><th>Migration</th></tr></thead><tbody>${rows}</tbody></table></div><p class="vuln-hint">${escapeHtml(sb.notice || '')}</p></section>`;
}
// Dependencies a block brings in, and versions it moves as a side effect (read from published POMs during the scan).
function incomingHtml(b) {
  if (!b || b.incomingChecked !== true) return '';
  const incoming = Array.isArray(b.incoming) ? b.incoming : [], shifted = Array.isArray(b.shifted) ? b.shifted : [];
  const via = v => escapeHtml(String(v || '').replace('@', ' '));
  const rows = incoming.map(i => {
    const ids = Array.isArray(i.advisoryIds) ? i.advisoryIds : [];
    return `<li><strong>${escapeHtml(i.coordinate)} ${escapeHtml(i.version)}</strong>, apportée par ${via(i.via)}${ids.length ? ` · <span class="kev-badge">${ids.length} avis : ${escapeHtml(ids.join(', '))}</span>` : ' · aucun avis connu'}</li>`;
  }).join('');
  const moved = shifted.map(x => `<li>${escapeHtml(x.coordinate)} ${escapeHtml(x.from)} → <strong>${escapeHtml(x.to)}</strong></li>`).join('');
  const caution = b.incomingComplete === true ? '' : '<p class="vuln-hint">Liste possiblement incomplète : certains POM publiés n\'ont pas pu être lus pendant l\'analyse.</p>';
  if (!rows && !moved) return `<p class="vuln-hint">Aucune nouvelle dépendance apportée par ces versions.</p>${caution}`;
  return `${rows ? `<h6>Nouvelles dépendances apportées (${incoming.length})</h6><ul class="beyond-list">${rows}</ul>` : ''}
    ${moved ? `<h6>Versions déplacées par effet de bord (${shifted.length})</h6><ul class="beyond-list">${moved}</ul>` : ''}${caution}`;
}
// Copy-ready overrides: a compatible block (recommended) and an extended block (to test).
function overridesPanel(o) {
  if (!o || o.available !== true) return '';
  const total = Number(o.distinctAdvisories) || 0;
  const block = (b, key, title, open) => {
    if (!b) return '';
    const entries = (Array.isArray(b.entries) ? b.entries : []).filter(e => !e.familySibling).length;
    const beyond = (Array.isArray(b.beyondThisBlock) ? b.beyondThisBlock : []).map(x =>
      `<li><strong>${escapeHtml(x.family)}</strong>${x.fullTarget ? ' → ' + escapeHtml(x.fullTarget) : ''} : ${escapeHtml(x.note)}</li>`).join('');
    const code = (id, text) => text ? `<div class="snippet"><button type="button" class="copy-snippet" data-copy="${id}">Copier</button><pre><code id="${id}">${escapeHtml(text)}</code></pre></div>` : '';
    return `<details class="override-block"${open ? ' open' : ''}><summary>${escapeHtml(title)} · ${entries} dépendance(s) · estimation après application : <strong>${Number(b.predictedAdvisoriesAfter) || 0} avis</strong> sur ${total}</summary>
      <p class="vuln-hint">${escapeHtml(b.notice || '')}</p>
      <h6>Maven</h6>${code(key + '-maven', b.maven)}${code(key + '-maven-props', b.mavenProperties)}
      <h6>Gradle</h6>${code(key + '-gradle', b.gradle)}${code(key + '-gradle-props', b.gradleProperties)}
      ${incomingHtml(b)}
      ${beyond ? `<h6>Non inclus dans ce bloc</h6><ul class="beyond-list">${beyond}</ul>` : ''}</details>`;
  };
  return `<section class="override-plan" aria-label="Correctifs prêts à copier"><h5>Correctifs prêts à copier</h5>
    <p class="vuln-hint">Estimation fondée sur les avis OSV des versions installées, des versions cibles, des nouvelles dépendances qu'elles apportent et des versions qu'elles déplacent par effet de bord (POM publiés lus et contrôlés pendant l'analyse). Après application : compiler, tester et relancer l'analyse. Pour corriger directement le projet, utilisez « Examiner le patch » en haut du rapport.</p>
    ${block(o.compatible, 'ov-compatible', 'Bloc compatible avec la pile actuelle (recommandé)', true)}
    ${block(o.extended, 'ov-extended', 'Bloc étendu, à tester', false)}</section>`;
}
// Project import and GitHub pull request: shown with the decision view when the analysis has corrections.
function projectImportForm(o) {
  if (!o || o.available !== true) return '';
  return `<div class="pom-patch"><h6>Corriger directement votre projet Maven ou Gradle</h6>
      <p class="vuln-hint">Importez le dossier du projet (pom.xml, ou build.gradle(.kts), settings.gradle(.kts), gradle.properties et catalogue <code>gradle/libs.versions.toml</code>, modules compris) ou un seul pom.xml : chaque version est modifiée là où elle est écrite (plugin ou parent Spring Boot, propriété, catalogue, dépendance, dependencyManagement ou contrainte), le reste est conservé. Les fichiers sont traités en mémoire, jamais enregistrés.</p>
      <label class="pom-input">Dossier du projet <input type="file" class="pom-dir" webkitdirectory multiple aria-label="Dossier du projet Maven ou Gradle"></label>
      <label class="pom-input">ou un pom.xml <input type="file" class="pom-file" accept=".xml,application/xml,text/xml" aria-label="pom.xml du projet"></label>
      <div class="pom-actions"><button type="button" class="pom-patch-run" data-mode="compatible">Corriger avec le bloc compatible</button>
      <button type="button" class="pom-patch-run" data-mode="extended">Corriger avec le bloc étendu</button></div>
      <div class="pom-patch-result" role="status" aria-live="polite"></div>
      <details class="github-pr"><summary>Ouvrir directement une pull request GitHub</summary>
      <p class="vuln-hint">LegacyGuard lit les fichiers de build Maven ou Gradle de la branche, applique la correction et ouvre une pull request depuis une nouvelle branche <code>legacyguard/…</code> : rien n'est poussé sur la branche de base. Jeton à granularité fine limité à ce dépôt, droits Contents et Pull requests en écriture. Il sert à cette seule requête et n'est jamais enregistré.</p>
      <label class="pom-input">Dépôt <input type="text" class="gh-repo" placeholder="acme/erp" autocomplete="off" spellcheck="false"></label>
      <label class="pom-input">Branche de base <input type="text" class="gh-branch" placeholder="branche par défaut" autocomplete="off" spellcheck="false"></label>
      <label class="pom-input">Jeton GitHub <input type="password" class="gh-token" autocomplete="off" spellcheck="false"></label>
      <label class="pom-input"><input type="checkbox" class="gh-draft" checked> brouillon</label>
      <div class="pom-actions"><button type="button" class="gh-pr-run" data-mode="compatible">Ouvrir la PR (bloc compatible)</button>
      <button type="button" class="gh-pr-run" data-mode="extended">Ouvrir la PR (bloc étendu)</button></div>
      <div class="gh-pr-result" role="status" aria-live="polite"></div></details></div>`;
}
const POM_SKIPPED_DIRS = new Set(['target', 'build', 'node_modules', '.git', '.idea', '.mvn', 'out', '.gradle']);
// Maven or Gradle build files LegacyGuard edits (same list as ProjectPatcher.isBuildFile).
// Read only, never patched: application properties and SQL scripts let the patch warn about Spring Boot migrations.
function isResourceFile(path) {
  const at = path.startsWith('src/main/resources/') ? 0 : path.indexOf('/src/main/resources/') + 1;
  if (at <= 0 && !path.startsWith('src/main/resources/')) return false;
  const rest = path.slice(at + 'src/main/resources/'.length), name = rest.split('/').pop();
  return (!rest.includes('/') && /^application[A-Za-z0-9_.-]*\.(properties|ya?ml)$/.test(name)) || name.endsWith('.sql');
}
function isBuildFile(path) {
  const parts = path.split('/'), name = parts[parts.length - 1];
  return name === 'pom.xml' || ['build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts', 'gradle.properties'].includes(name)
    || (parts.length >= 2 && parts[parts.length - 2] === 'gradle' && name.endsWith('.versions.toml'));
}
// Limits shared with the engine (ProjectPatcher): build files all sent or refused; resources read only, by a fixed
// rule, the others counted as not read. The request stays under the server's 24 MiB, measured in UTF-8 bytes.
const PROJECT_LIMITS = {builds: 300, buildFile: 2 * 1024 * 1024, buildTotal: 16 * 1024 * 1024,
  resources: 100, resourceFile: 512 * 1024, resourceTotal: 8 * 1024 * 1024, request: 24 * 1024 * 1024 - 64 * 1024};
function projectBuildError(builds) {
  if (!builds.length) return 'Choisissez d’abord le dossier du projet (Maven ou Gradle) ou son pom.xml.';
  if (builds.length > PROJECT_LIMITS.builds) return `Trop de fichiers de build (${PROJECT_LIMITS.builds} maximum).`;
  const big = builds.find(e => e.file.size > PROJECT_LIMITS.buildFile);
  if (big) return `${big.path} dépasse 2 Mo.`;
  if (builds.reduce((n, e) => n + e.file.size, 0) > PROJECT_LIMITS.buildTotal) return 'Projet trop volumineux (16 Mo de fichiers de build maximum).';
  return '';
}
// Same order and limits as ProjectPatcher.resourcesToRead: application files, then SQL scripts, each by path.
function resourceOrder(a, b) {
  const ka = a.path.endsWith('.sql') ? 1 : 0, kb = b.path.endsWith('.sql') ? 1 : 0;
  return ka - kb || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}
function resourcesToSend(resources) {
  const keep = [];
  let total = 0;
  for (const r of [...resources].sort(resourceOrder)) {
    if (r.file.size > PROJECT_LIMITS.resourceFile || keep.length >= PROJECT_LIMITS.resources || total + r.file.size > PROJECT_LIMITS.resourceTotal) continue;
    keep.push(r);
    total += r.file.size;
  }
  return keep;
}
// {json} of the request, or {error}. Resources that do not fit (limits, unreadable, transport) are dropped from the
// end and counted by kind in "omitted", so the result says what was not read: never a silent cut.
async function projectPayload(entries, readText) {
  const builds = entries.filter(e => isBuildFile(e.path)), resources = entries.filter(e => !isBuildFile(e.path) && isResourceFile(e.path));
  const refused = projectBuildError(builds);
  if (refused) return {error: refused};
  const files = [];
  for (const b of builds) files.push({path: b.path, content: await readText(b)});
  const sent = [];
  for (const r of resourcesToSend(resources)) {
    try { sent.push({path: r.path, content: await readText(r)}); } catch (unreadable) { /* counted below */ }
  }
  const size = text => new TextEncoder().encode(text).length;
  const json = list => JSON.stringify({files: files.concat(list), omitted: omittedOf(resources, list)});
  const base = size(json([]));
  if (base > PROJECT_LIMITS.request) return {error: 'Projet trop volumineux pour une requête (24 Mo maximum avec les fichiers de build).'};
  // Each resource costs its own JSON plus a comma; the 64 KiB margin covers the change in the omission counts.
  let total = base + sent.reduce((n, f) => n + size(JSON.stringify(f)) + 1, 0);
  while (sent.length && total > PROJECT_LIMITS.request) total -= size(JSON.stringify(sent.pop())) + 1;
  let body = json(sent);
  while (sent.length && size(body) > PROJECT_LIMITS.request) { sent.pop(); body = json(sent); }
  return {json: body, sent: sent.length, omitted: omittedOf(resources, sent)};
}
function omittedOf(resources, sent) {
  const done = new Set(sent.map(f => f.path));
  const left = resources.filter(r => !done.has(r.path));
  return {application: left.filter(r => !r.path.endsWith('.sql')).length, sql: left.filter(r => r.path.endsWith('.sql')).length};
}
// Build files of an imported folder, with paths relative to the project root (its top folder removed).
function projectPomEntries(files) {
  const out = [];
  for (const f of files) {
    const parts = String(f.webkitRelativePath || f.name).split('/').filter(Boolean);
    if (parts.length > 1) parts.shift();
    if (!(isBuildFile(parts.join('/')) || isResourceFile(parts.join('/'))) || parts.slice(0, -1).some(p => POM_SKIPPED_DIRS.has(p))) continue;
    out.push({path: parts.join('/'), file: f});
  }
  return out.sort((a, b) => a.path.split('/').length - b.path.split('/').length || a.path.localeCompare(b.path));
}
function diffHtml(text) {
  return String(text || '').split('\n').map(line => {
    const kind = line.startsWith('+') && !line.startsWith('+++') ? 'diff-add' : line.startsWith('-') && !line.startsWith('---') ? 'diff-del'
      : line.startsWith('@@') ? 'diff-hunk' : line.startsWith('diff --git') ? 'diff-file' : '';
    return `<span class="${kind}">${escapeHtml(line)}</span>`;
  }).join('\n');
}
// Result of /project-patch: modules, changes per file, notes, per-file diffs, combined git patch.
function projectPatchResult(r) {
  const how = {PARENT:'parent Spring Boot', BOOT_PROPERTY:'propriété Spring Boot', PROJECT_PROPERTY:'propriété du projet',
    INHERITED_PROPERTY:'propriété héritée redéfinie', DECLARED_VERSION:'version déclarée', DEPENDENCY_MANAGEMENT_ADDED:'ajout dependencyManagement',
    CATALOG_VERSION:'catalogue de versions', CONSTRAINT_ADDED:'ajout contrainte Gradle'};
  const gradle = r.buildSystem === 'gradle';
  const list = v => Array.isArray(v) ? v : [];
  const files = list(r.files), changed = files.filter(f => f.changed), modules = list(r.modules);
  const changes = list(r.changes).map(c =>
    `<tr><td><code>${escapeHtml(c.file)}</code></td><td>${escapeHtml(c.coordinate)}</td><td>${escapeHtml(c.from)} → <strong>${escapeHtml(c.to)}</strong></td><td>${escapeHtml(how[c.how] || c.how)}</td><td><small>${escapeHtml(c.where)}</small></td></tr>`).join('');
  // Compatibility points have their own block (decisionPatchState); the notes keep everything else.
  const compatText = /^\[(à vérifier|appliqué dans le patch)\] /;
  const notes = list(r.notes).filter(n => !(typeof decisionPatchState === 'function' && compatText.test(String(n))))
    .map(n => `<li>${escapeHtml(n)}</li>`).join('');
  const state = typeof decisionPatchState === 'function' ? decisionPatchState(r) : '';
  const tree = modules.map(m => `<li><code>${escapeHtml(m.path)}</code> · ${escapeHtml(m.coordinate)} · parent ${m.localParent ? `<code>${escapeHtml(m.parent)}</code>` : escapeHtml(m.parent || 'aucun')}${m.springBoot ? ' · Spring Boot' : ''}</li>`).join('');
  const perFile = changed.map((f, i) => `<details class="pom-file-diff"><summary><code>${escapeHtml(f.path)}</code></summary>
      <button type="button" class="pom-download-file" data-index="${i}">Télécharger ce fichier</button>
      <pre class="pom-diff"><code>${diffHtml(f.diff)}</code></pre></details>`).join('');
  const summary = `<strong>${changed.length} fichier(s) modifié(s)</strong> sur ${files.length} · ${list(r.changes).length} modification(s) · estimation après application : <strong>${Number(r.predictedAdvisoriesAfter) || 0} avis distincts</strong>${r.distinctAdvisories ? ' sur ' + (Number(r.distinctAdvisories) || 0) : ''}${r.estimateAdjusted ? ' (ajustée au patch réellement produit)' : ''}${r.javaVersion ? ' · Java ' + escapeHtml(r.javaVersion) + ' détecté' : ''}`;
  // Another project's files: the patch is shown for review but never offered for download.
  const wrongProject = r.projectMatch === false;
  const warnings = (wrongProject ? '<p class="risk-caveat"><strong>Ces fichiers ne contiennent pas le projet analysé :</strong> téléchargement désactivé. Importez le dossier du projet correspondant au SBOM.</p>' : '')
    + (r.analysisComplete === false ? '<p class="risk-caveat"><strong>Analyse incomplète :</strong> une partie des dépendances n’a pas été vérifiée sur OSV ; ce résultat ne vaut pas validation.</p>' : '');
  const none = r.analysisComplete === false ? '<p>Aucune modification automatique possible avec les dépendances vérifiées.</p>'
    : '<p>Aucune modification nécessaire : les versions sont déjà au niveau du bloc.</p>';
  return `${warnings}<p>${summary}</p>
    ${state}
    ${notes ? `<ul class="beyond-list">${notes}</ul>` : ''}
    ${incomingHtml(r)}
    ${modules.length > 1 ? `<details class="pom-modules"><summary>${modules.length} ${gradle ? 'projets Gradle lus (racine et sous-projets)' : 'pom.xml lus (parents et modules)'}</summary><ul>${tree}</ul></details>` : ''}
    <div class="graph-table-wrap"><table class="graph-table"><thead><tr><th>Fichier</th><th>Dépendance</th><th>Version</th><th>Modifiée via</th><th>Où</th></tr></thead><tbody>${changes}</tbody></table></div>
    ${changed.length && !wrongProject ? `<div class="snippet"><button type="button" class="pom-download-patch">Télécharger le patch (git apply)</button> <button type="button" class="pom-copy-patch">Copier le patch</button>
    <p class="vuln-hint">À la racine du projet : <code>git apply legacyguard.patch</code></p>${perFile}</div>` : changed.length ? `<div class="snippet">${perFile.replace(/<button type="button" class="pom-download-file"[^>]*>[^<]*<\/button>/g, '')}</div>` : none}`;
}
// 3.0 lot 1: buttons follow the operations the server decided for this session (distribution ∩ mission ∩ role).
// A function absent from the distribution or mission is hidden; a role refusal stays visible, disabled, with its reason.
function applyOperations(detail, auth) {
  const gate = (elements, name) => elements.forEach(element => { element.disabled = !auth.allows(name); element.title = auth.allows(name) ? '' : auth.why(name); });
  const del = detail.querySelector('#delete-scan');
  if (del) gate([del], 'REPORT_DELETE');
  gate(detail.querySelectorAll('.verify-candidate'), 'TARGET_VERIFY');
  gate(detail.querySelectorAll('.pom-patch-run'), 'PATCH_PROJECT');
  gate(detail.querySelectorAll('.gh-pr-run'), 'GITHUB_PR');
  const absent = name => !auth.allows(name) && auth.reason(name) === 'UNAVAILABLE';
  const github = detail.querySelector('.github-pr');
  if (github) github.hidden = absent('GITHUB_PR');
  const importer = detail.querySelector('.pom-patch');
  if (importer && absent('PATCH_PROJECT')) {
    importer.hidden = true;
    const note = typeof document !== 'undefined' && document.createElement ? document.createElement('p') : null;
    if (note && importer.parentNode) { note.className = 'vuln-hint'; note.textContent = auth.why('PATCH_PROJECT'); importer.parentNode.insertBefore(note, importer); }
  }
}
// Result of /github-pr: link to the pull request, or why nothing was opened.
function githubPrResult(r) {
  const notes = (Array.isArray(r.notes) ? r.notes : []).map(n => `<li>${escapeHtml(n)}</li>`).join('');
  const estimate = `estimation après fusion : <strong>${Number(r.predictedAdvisoriesAfter) || 0} avis distincts</strong>${r.distinctAdvisories ? ' sur ' + (Number(r.distinctAdvisories) || 0) : ''}`;
  if (r.status === 'ALREADY_OPEN') {
    const open = /^https:\/\//.test(String(r.url || '')) ? String(r.url) : '';
    return `<p>La pull request n° ${Number(r.number) || 0} propose déjà exactement ces modifications${open ? ` : <a href="${escapeHtml(open)}" target="_blank" rel="noopener noreferrer">${escapeHtml(open)}</a>` : ''}. Aucune nouvelle branche ni pull request créée.</p>`;
  }
  if (r.status === 'NOTHING_TO_DO' && r.analysisComplete === false)
    return `<p class="risk-caveat"><strong>Analyse incomplète :</strong> aucune modification automatique possible avec les dépendances vérifiées sur la branche <code>${escapeHtml(r.baseBranch)}</code> de ${escapeHtml(r.repository)}. Une partie des dépendances n’a pas été vérifiée sur OSV : ce résultat ne vaut pas validation. Aucune branche ni pull request créée.</p>${notes ? `<ul class="beyond-list">${notes}</ul>` : ''}`;
  if (r.status === 'NOTHING_TO_DO')
    return `<p>Rien à corriger sur la branche <code>${escapeHtml(r.baseBranch)}</code> de ${escapeHtml(r.repository)} : les versions sont déjà au niveau du bloc. Aucune branche ni pull request créée.</p>`;
  const url = /^https:\/\//.test(String(r.url || '')) ? String(r.url) : '';
  const partial = r.analysisComplete === false ? '<p class="risk-caveat"><strong>Analyse incomplète :</strong> une partie des dépendances n’a pas été vérifiée sur OSV ; l’estimation ne porte que sur les dépendances vérifiées.</p>' : '';
  return `${partial}<p><strong>Pull request n° ${Number(r.number) || 0} ouverte</strong>${url ? ` : <a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(url)}</a>` : ''}</p>
    <p>Branche <code>${escapeHtml(r.branch)}</code> → <code>${escapeHtml(r.baseBranch)}</code> · ${Number(r.filesChanged) || 0} ${r.buildSystem === 'gradle' ? 'fichier(s) Gradle' : 'pom.xml'} modifié(s) sur ${Number(r.pomFiles) || 0} · ${Number(r.changes) || 0} modification(s) · ${estimate}</p>
    ${notes ? `<ul class="beyond-list">${notes}</ul>` : ''}`;
}
function downloadText(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], {type}));
  const link = document.createElement('a');
  link.href = url; link.download = name; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
function pilotTopActions(s) {
  const values = [];
  const vulnerabilities = Array.isArray(s.vulnerabilities) ? s.vulnerabilities : [];
  const kevGroups = kevComponentGroups(vulnerabilities, s.kevEvidence);
  const namedKev = kevGroups.length <= KEV_SUMMARY_LINES ? kevGroups.length : KEV_SUMMARY_LINES - 1;
  for (const g of kevGroups.slice(0, namedKev)) values.push('CISA KEV : ' + g.component + ' @ ' + g.version +
    ' — ' + g.cves.join(', ') +
    ' ; exploitation observée dans la nature. Qualifier l’exposition et traiter en priorité.');
  const hiddenKev = kevGroups.length - namedKev;
  if (hiddenKev > 0) values.push('CISA KEV : ' + hiddenKev + (hiddenKev === 1 ? ' autre composant' : ' autres composants') +
    ' avec exploitation observée ; voir le détail des avis.');
  const epssLine = epssSummary(vulnerabilities, s);
  if (epssLine) values.push(epssLine);
  const boot = s.remediationPlan?.springBoot;
  if (boot?.available === true && boot.summaryLine) values.push(boot.summaryLine);
  const severe = vulnerabilities.filter(v => !v.withdrawn && (v.triage === 'P0' || v.triage === 'P1')).length;
  const uncertain = vulnerabilities.filter(v => !v.enriched || v.withdrawn ||
    !v.severity || v.severity === 'UNKNOWN' || v.severity === 'NONE').length;
  const fixes = vulnerabilities.filter(v => !v.withdrawn && Array.isArray(v.fixedVersions) && v.fixedVersions.length).length;
  if (s.status === 'PARTIAL') values.push('Compléter les interrogations et les fiches OSV : résultat partiel, certaines gravités peuvent manquer.');
  if (s.status === 'NOT_CHECKED') values.push('Effectuer une analyse OSV autorisée : aucune vulnérabilité n’a été contrôlée en mode hors ligne.');
  if (severe > 0) values.push('Qualifier ' + severe + ' avis critiques ou hauts : vérifier l’exposition, l’atteignabilité et l’usage métier.');
  if (uncertain > 0) values.push('Examiner ' + uncertain + ' avis sans gravité exploitable, non enrichis ou retirés.');
  if (fixes > 0) values.push('Vérifier les versions candidates OSV contre tous les avis avant toute migration : aucune correction n’est certifiée.');
  if (s.springBootVersion?.startsWith('2.')) values.push('Évaluer la migration Spring Boot 2 vers 3 : Jakarta, sécurité, dépendances et tests.');
  values.push('Préparer une branche de correction et valider compilation, tests et nouveau SBOM avant livraison.');
  return values.slice(0, 5);
}
// A patch response may only update the view of the report it was requested for, and only if no newer request started.
function patchResponseCurrent(token, scanId) {
  return token === patchRequestSeq && selected?.id === scanId;
}
function renderDetail(s) {
  patchRequestSeq++;
  const detail = el('detail-panel');
  const recs = (s.recommendations || []).map((r) => `<li>${escapeHtml(localizedReportText(r))}</li>`).join('');
  const topFive = pilotTopActions(s).map(action => `<li>${escapeHtml(action)}</li>`).join('');
  const warns = (s.warnings || []).map((w) => `<div class="warning-list">${escapeHtml(localizedReportText(w))}</div>`).join('');
  const grouped = new Map();
  for (const v of s.vulnerabilities || []) {
    const component = String(v.component || 'Composant inconnu');
    const version = String(v.version || 'Version inconnue');
    const key = `${component}\u0000${version}`;
    if (!grouped.has(key)) grouped.set(key, {component, version, items: []});
    grouped.get(key).items.push(v);
  }
  const groups = [...grouped.values()].sort((a, b) => {
    const ak=Math.min(...a.items.map(v => kevSort(v, s))), bk=Math.min(...b.items.map(v => kevSort(v, s)));
    const ar=Math.min(...a.items.map(priorityOrder)), br=Math.min(...b.items.map(priorityOrder));
    const ae=Math.max(...a.items.map(v => epssValue(v, s))), be=Math.max(...b.items.map(v => epssValue(v, s)));
    return ak - bk || ar - br || be - ae || b.items.length - a.items.length;
  });
  const vulnerabilities = groups.map((group, i) => {
    const items = [...group.items].sort((a,b) =>
      kevSort(a, s) - kevSort(b, s) || priorityOrder(a) - priorityOrder(b) || epssValue(b, s) - epssValue(a, s));
    const rows = items.map((v) => {
      const aliases = (v.aliases || []).length ? `<div class="vuln-meta">CVE / aliases : ${escapeHtml(v.aliases.join(', '))}</div>` : '';
      const fix = (v.fixedVersions || []).length ? `Versions 'fixed' citées par OSV : <strong>${escapeHtml(v.fixedVersions.join(', '))}</strong>` : 'Aucune version corrigée documentée pour ce composant dans cette fiche OSV.';
      const severity = v.severity || 'UNKNOWN';
      const summary = v.summary ? `<p>${escapeHtml(v.summary)}</p>` : '<p>Résumé indisponible : consulter la fiche source.</p>';
      const scoreAvailable = typeof v.cvssBaseScore === 'number' && Number.isFinite(v.cvssBaseScore)
        && v.cvssBaseScore >= 0 && v.cvssBaseScore <= 10;
      const cvss = scoreAvailable
        ? `<div class="vuln-meta">Score de base CVSS v${escapeHtml(v.cvssVersion || '3.x')} : <strong>${v.cvssBaseScore.toFixed(1)}/10</strong> (calcul du vecteur OSV ; pas un score de risque métier).</div>`
        : v.cvssVector
        ? `<div class="vuln-meta warn">Vecteur CVSS enregistré mais non interprété : ${escapeHtml(v.cvssVector)}</div>`
        : '';
      const provenance = `<div class="vuln-meta">Gravité : ${escapeHtml(severity)} · Provenance : ${escapeHtml(v.severitySource || 'non documentée')}.</div>`;
      const kev = kevMatches(v, s.kevEvidence);
      const kevBadge = !v.withdrawn && kev.length
        ? `<span class="kev-badge" title="CISA KEV : exploitation observée dans la nature, pas nécessairement sur votre application.">CISA KEV · Exploitation observée</span><div class="vuln-meta">CVE confirmée(s) : ${escapeHtml(kev.join(', '))}. Ajout au catalogue : ${escapeHtml(s.kevEvidence.matchedCves[kev[0]] || 'date inconnue')}.</div>`
        : '';
      const epss = epssFor(v, s.epssEvidence);
      const epssLine = epss
        ? `<div class="vuln-meta${epss.epss >= EPSS_ATTENTION ? ' epss-high' : ''}">EPSS (FIRST) : <strong>${escapeHtml(percentFr(epss.epss))}</strong> de probabilité d’exploitation sous 30 jours · percentile ${escapeHtml(percentFr(epss.percentile))}.</div>`
        : '';
      return `<li data-vuln-item data-severity="${escapeHtml(severity)}" class="vuln-item"><div class="vuln-head"><a target="_blank" rel="noopener noreferrer" href="https://osv.dev/vulnerability/${encodeURIComponent(String(v.id || ''))}">${escapeHtml(v.id)}</a><span class="priority-label priority-${escapeHtml(v.triage || 'REVIEW')}">${escapeHtml(priorityText(v))}</span>${kevBadge}</div>${summary}${aliases}${provenance}${epssLine}<div class="vuln-meta">${fix}</div>${cvss}${!v.enriched ? '<div class="vuln-meta warn">Détail non enrichi : seule la correspondance OSV est disponible.</div>' : ''}</li>`;
    }).join('');
    return `<details class="vuln-group"${i === 0 ? ' open' : ''}><summary><span>${escapeHtml(group.component)} <small>@ ${escapeHtml(group.version)}</small></span><span class="panel-count">${group.items.length} avis</span></summary><ul class="recs vuln-list">${rows}</ul></details>`;
  }).join('');
  const migration = (s.migrationPlan || []).map(step => `<li><strong>${escapeHtml(step.phase)} — ${escapeHtml(step.title)}</strong><p>${escapeHtml(step.rationale)}</p><small>À vérifier : ${escapeHtml(step.verification)}</small></li>`).join('');
  const remediations = (s.remediationPlan?.plans || []).map((p) => {
    const versions = (p.candidates || []).slice(0, 6).map(c => {
      const kind = ({PATCH:'Correctif de version',MINOR:'Évolution mineure',MAJOR:'Migration majeure',UNKNOWN:'Compatibilité inconnue'})[c.changeType] || 'À qualifier';
      return `<li><strong>${escapeHtml(c.version)}</strong> · ${escapeHtml(kind)} · ${Number(c.citedByCount) || 0} fiche(s) OSV citent cette version · <em>Non testée</em><div class="candidate-action"><button type="button" class="verify-candidate" data-component="${escapeHtml(p.component)}" data-installed="${escapeHtml(p.currentVersion)}" data-candidate="${escapeHtml(c.version)}">Contrôler cette version sur OSV</button><div class="candidate-result" role="status" aria-live="polite"></div></div></li>`;
    }).join('');
    const status = p.evidenceStatus === 'COMPLETE_METADATA' ? 'Métadonnées disponibles (pas une validation)' : 'Métadonnées incomplètes';
    const common = remediationTarget(p);
    return `<details class="remediation-group"><summary><strong>${escapeHtml(p.component)}</strong> @ ${escapeHtml(p.currentVersion)} · ${Number(p.advisoryCount) || 0} avis · ${escapeHtml(p.priority)}</summary><div class="remediation-body"><p class="vuln-hint">${escapeHtml(status)}. Aucune mise à jour automatique.</p>${common}${versions ? `<p>Versions candidates issues des fiches OSV :</p><ul class="recs">${versions}</ul>` : '<p>Aucune version candidate exploitable dans les fiches sources.</p>'}<p class="graph-impact">Impact du graphe déclaré : ${(p.dependencyImpact?.classifications || []).map(escapeHtml).join(', ') || 'inconnu'} · Parents directs connus : ${Number(p.dependencyImpact?.immediateParents?.length)||0} · Gestion BOM : inconnue.</p><p class="vuln-hint">${escapeHtml(localizedReportText(p.warning || ''))}</p><ol class="recs">${(p.checklist || []).map(step => `<li>${escapeHtml(localizedReportText(step))}</li>`).join('')}</ol></div></details>`;
  }).join('');
  const graph = s.dependencyAnalysis || {status:'UNAVAILABLE', summary:{}, components:[], versionVariants:[], warnings:['Graphe non disponible dans cet ancien rapport.']};
  const graphCounts = graph.summary || {};
  const graphRows = (graph.components || []).slice(0, 100).map(c => {
    const kind = ({DIRECT_DECLARED:'Directe déclarée',TRANSITIVE_DECLARED:'Transitive déclarée',UNCLASSIFIED:'Non classée'})[c.classification] || 'Non classée';
    const path = (c.examplePath || []).join(' → ');
    return `<tr><td>${escapeHtml(c.component)}</td><td>${escapeHtml(c.version)}</td><td>${escapeHtml(kind)}</td><td class="graph-path">${escapeHtml(path || 'Chemin inconnu')}</td></tr>`;
  }).join('');
  const variantRows = (graph.versionVariants || []).map(v => `<li><b>${escapeHtml(v.component)}</b> : ${escapeHtml((v.versions || []).join(', '))}</li>`).join('');
  const graphSection = `<h4 class="detail-subheading">Relations entre dépendances</h4>
    <p class="risk-caveat">Relations directes/transitives selon CycloneDX uniquement. Aucun build exécuté, ni compatibilité Maven ni gestion par BOM validée.</p>
    <p class="graph-status">État : <strong>${escapeHtml(localizedCode('status',graph.status))}</strong> · Directes : <strong>${Number(graphCounts.directDependencies)||0}</strong> · Transitives : <strong>${Number(graphCounts.transitiveDependencies)||0}</strong> · Non classées : <strong>${Number(graphCounts.unclassifiedComponents)||0}</strong> · Références inconnues : <strong>${Number(graphCounts.unresolvedRefs)||0}</strong></p>
    ${(graph.warnings || []).map(w => `<p class="graph-warning">${escapeHtml(localizedReportText(w))}</p>`).join('')}
    ${variantRows ? `<details class="graph-variants"><summary>Versions multiples détectées (${(graph.versionVariants||[]).length}) — conflit Maven non prouvé</summary><ul>${variantRows}</ul></details>` : ''}
    ${graphRows ? `<details class="graph-variants"><summary>Explorer les dépendances classées (${(graph.components||[]).length})</summary><div class="graph-table-wrap"><table class="graph-table"><thead><tr><th>Composant</th><th>Version</th><th>Classement</th><th>Chemin exemple</th></tr></thead><tbody>${graphRows}</tbody></table></div>${(graph.components||[]).length > 100 ? '<p class="graph-warning">Aperçu limité aux 100 premières lignes. Export CSV complet disponible ci-dessous.</p>' : ''}</details>` : '<p class="vuln-hint">Aucune relation exploitable : régénérer un SBOM CycloneDX avec sa section dependencies.</p>'}`;
  const remediationSection = `<h4 class="detail-subheading">Pistes de remédiation</h4>${springBootPanel(s.remediationPlan?.springBoot)}${overridesPanel(s.remediationPlan?.overrides)}<p class="risk-caveat">Cliquez sur « Contrôler cette version sur OSV » pour interroger la version candidate en direct. Des coordonnées Maven seront envoyées à OSV.dev. Le contrôle ne valide pas les dépendances transitives, le BOM, la compilation ou l'exploitabilité. Aucun correctif n'est appliqué automatiquement.</p>${remediations || '<p class="vuln-hint">Aucune proposition disponible : contrôle OSV absent ou sans correspondance.</p>'}`;
  const critical = (s.vulnerabilities || []).filter(v => v.triage === 'P0' || v.triage === 'P1').length;
  const suggestions = (s.vulnerabilities || []).filter(v => (v.fixedVersions || []).length && !v.withdrawn).length;
  const unqualified = (s.vulnerabilities || []).filter(v => !v.enriched || v.withdrawn
    || !v.severity || v.severity === 'UNKNOWN' || v.severity === 'NONE').length;
  const kevCount = (s.vulnerabilities || []).filter(v => !v.withdrawn && kevMatches(v, s.kevEvidence).length).length;
  const epssSummaryText = s.epssEvidence?.available === true
    ? `Scores EPSS (FIRST) du ${escapeHtml(String(s.epssEvidence.scoreDate || '').slice(0, 10))} : probabilité estimée d’activité d’exploitation d’une CVE sur Internet sous 30 jours, pas un score de risque propre à votre application.`
    : 'EPSS non évalué pour ce rapport (source indisponible, données historiques ou aucune CVE). Une CVE sans score n’est pas « à faible risque ».';
  const kevSummary = s.kevEvidence?.available === true
    ? `Catalogue CISA KEV du ${escapeHtml(String(s.kevEvidence.catalogDate || '').slice(0, 10))} · ${kevCount} avis OSV associés à une CVE du catalogue. Un avis absent du catalogue n'est pas nécessairement non exploité.`
    : 'CISA KEV non évalué pour ce rapport (source indisponible, données historiques ou aucun alias CVE exploitable). Aucun résultat négatif ne peut être déduit.';
  // The import form follows the decision when there are fixes to apply; with an incomplete analysis it stays available in Avancé.
  // Patch generation absent from this distribution or mission (server decision): no import form, no instruction to import.
  const auth = typeof window !== 'undefined' ? window.LegacyGuardAuth : null;
  const patchImport = !(auth && auth.allows && !auth.allows('PATCH_PROJECT') && auth.reason('PATCH_PROJECT') === 'UNAVAILABLE');
  // Tickets 47 and 48 (lot 1B): wording from the server's decisions only — its reason when patches are unavailable
  // (distribution or mission), and a pull request offered only where GITHUB_PR is allowed.
  const patchUnavailable = patchImport ? '' : String(auth.why('PATCH_PROJECT') || '');
  const githubOffered = !(auth && auth.allows) || auth.allows('GITHUB_PR');
  const importForm = patchImport ? projectImportForm(s.remediationPlan?.overrides) : '';
  const importState = typeof decisionState === 'function' ? decisionState(s) : 'fix';
  const importInDecision = !!importForm && ['fix', 'adjusted'].includes(importState);
  detail.innerHTML = `<div class="panel-title"><div><span class="eyebrow dark">RAPPORT D'ANALYSE</span><h3>Détail du rapport</h3></div><span class="status ${escapeHtml(s.status)}">${statusText(s.status)}</span></div><div class="detail-body"><h4 class="detail-project">${escapeHtml(s.project)}</h4><div class="detail-caption">Analysé le ${escapeHtml(dateText(s.createdAt))} · Java ${escapeHtml(s.javaVersion || 'non détecté')} · Spring Boot ${escapeHtml(s.springBootVersion || 'non détecté')}</div>${typeof decisionHtml === 'function' ? `<div id="decision-area">${decisionHtml(s, null, 'compatible', {patchImport, patchUnavailable})}</div>` : ''}${importInDecision ? `<details class="decision-patch" open><summary>Examiner le patch · importer le dossier du projet</summary><div>${importForm}</div></details>` : ''}<details class="advanced-report"${typeof decisionHtml === 'function' ? '' : ' open'}><summary>Avancé · indicateurs, avis détaillés, correctifs à copier, graphe et preuves</summary><div>${importForm && !importInDecision ? `<details class="partial-import"><summary>Importer le projet${githubOffered ? ' ou ouvrir une PR GitHub' : ''} malgré l’analyse incomplète</summary><div class="risk-data-warning" role="note">${importState === 'partial' ? 'Analyse incomplète : le patch ne corrige que les avis trouvés sur les dépendances interrogées. Les dépendances non vérifiées peuvent porter d’autres failles ; relancez une analyse complète avant de conclure.' : 'Ce rapport ne présente pas ces corrections comme prioritaires : vérifiez le patch avant de l’appliquer.'}</div>${importForm}</details>` : ''}<div class="detail-stats"><div><span>Composants</span><b>${s.componentCount}</b></div><div><span>Avis OSV</span><b>${s.vulnerabilityCount}</b></div><div><span>Signal /100</span><b>${s.riskScore ?? 'N/A'}</b></div></div><section class="decision-summary" aria-label="Actions prioritaires"><h4>Les prochaines décisions</h4><ol>${topFive}</ol><p>${kevSummary}</p><p>${epssSummaryText}</p><p>La présence dans KEV signifie une exploitation observée dans la nature, pas une exploitation de cette application. Les correctifs et leur compatibilité ne sont pas validés automatiquement.</p></section>${renderOsvCoverage(s)}${renderOsvGaps(s)}<p class="risk-caveat">Le signal /100 est un indicateur volumétrique plafonné à 100. Il ne représente ni un score CVSS, ni une probabilité d'exploitation.</p><div class="insight-grid"><div><strong>${critical}</strong><span>Avis critiques ou hauts (source déclarée ou base CVSS v3 calculée)</span></div><div><strong>${suggestions}</strong><span>Avis avec pistes de versions corrigées, non retirés</span></div><div class="insight-review"><strong>${unqualified}</strong><span>Avis non qualifiés, détails absents ou fiches retirées — revue nécessaire</span></div></div>${unqualified ? `<div class="risk-data-warning" role="note">${unqualified} avis demandent une vérification des métadonnées. Un compteur de gravité haute égal à zéro ne signifie pas absence de vulnérabilités graves.</div>` : ''}<h4 class="detail-subheading">Plan d'action recommandé</h4><ol class="recs">${recs}</ol>${migration ? `<h4 class="detail-subheading">Plan de migration séquencé</h4><ol class="migration-list">${migration}</ol>` : ''}${graphSection}${remediationSection}${vulnerabilities ? `<h4 class="detail-subheading">Avis de sécurité identifiés (${s.vulnerabilityCount})</h4><p class="vuln-hint">Regroupés par dépendance et triés par priorité indicative issue des données OSV ou du calcul CVSS v3. Les avis non qualifiés restent à examiner. Les propositions de version ne garantissent pas la suppression de toutes les failles.</p><div class="vuln-filters"><label>Rechercher un avis<input id="vuln-search" type="search" placeholder="CVE, GHSA, composant, résumé…" autocomplete="off"></label><label>Sévérité qualifiée<select id="vuln-severity"><option value="ALL">Toutes</option><option value="CRITICAL">Critique</option><option value="HIGH">Haute</option><option value="MEDIUM">Moyenne</option><option value="LOW">Basse</option><option value="UNKNOWN">Inconnue</option><option value="NONE">CVSS 0.0 (à examiner)</option></select></label></div><p class="vuln-hint" id="vuln-filter-count"></p><div id="vuln-groups">${vulnerabilities}</div>` : '<p class="vuln-hint">Aucun avis répertorié dans le périmètre interrogé. Cela ne constitue pas un certificat de sécurité.</p>'}<div id="scan-comparison" class="comparison-panel"></div><h4 class="detail-subheading">Périmètre et limites</h4>${warns}</div></details><div class="report-actions"><label class="report-lang">Langue du rapport<select id="report-lang"><option value="fr"${reportLanguage === 'fr' ? ' selected' : ''}>Français</option><option value="en" lang="en"${reportLanguage === 'en' ? ' selected' : ''}>English</option></select></label><a data-report-base="${api}/${encodeURIComponent(s.id)}/summary" href="${reportHref(`${api}/${encodeURIComponent(s.id)}/summary`)}" download>↧ Synthèse dirigeant (A4)</a><a data-report-base="${api}/${encodeURIComponent(s.id)}/report" href="${reportHref(`${api}/${encodeURIComponent(s.id)}/report`)}" download>↧ Rapport HTML / PDF</a><a data-report-base="${api}/${encodeURIComponent(s.id)}/vulnerabilities.csv" href="${reportHref(`${api}/${encodeURIComponent(s.id)}/vulnerabilities.csv`)}" download>↧ Export CSV</a><a data-report-base="${api}/${encodeURIComponent(s.id)}/remediations.csv" href="${reportHref(`${api}/${encodeURIComponent(s.id)}/remediations.csv`)}" download>↧ Plan de remédiation CSV</a><a data-report-base="${api}/${encodeURIComponent(s.id)}/dependencies.csv" href="${reportHref(`${api}/${encodeURIComponent(s.id)}/dependencies.csv`)}" download>↧ Graphe CSV</a><a data-report-base="${api}/${encodeURIComponent(s.id)}/osv-gaps.csv" href="${reportHref(`${api}/${encodeURIComponent(s.id)}/osv-gaps.csv`)}" download>↧ Dépendances non interrogées CSV</a><button type="button" id="delete-scan">Supprimer</button></div></div>`;
  if (typeof window !== 'undefined' && window.LegacyGuardAuth && window.LegacyGuardAuth.allows) applyOperations(detail, window.LegacyGuardAuth);
  el('report-lang')?.addEventListener('change', event => {
    reportLanguage = event.target.value === 'en' ? 'en' : 'fr';
    for (const link of detail.querySelectorAll('.report-actions a[data-report-base]')) link.href = reportHref(link.dataset.reportBase);
  });
  if (typeof window !== 'undefined' && window.LegacyGuardMavenEvidence) {
    window.LegacyGuardMavenEvidence.mount(s.id, s.project);
  }
  const filter = () => {
    const q = String(el('vuln-search')?.value || '').trim().toLowerCase();
    const severity = el('vuln-severity')?.value || 'ALL';
    let visible=0;
    for (const group of detail.querySelectorAll('.vuln-group')) {
      let count=0;
      const name=group.querySelector('summary')?.textContent?.toLowerCase() || '';
      for (const li of group.querySelectorAll('[data-vuln-item]')) {
        const matched = (severity==='ALL' || li.dataset.severity === severity) && (!q || li.textContent.toLowerCase().includes(q) || name.includes(q));
        li.hidden = !matched;
        if (matched) {count++;visible++;}
      }
      group.hidden = count===0;
    }
    const label=el('vuln-filter-count');
    if (label) label.textContent = `${visible} avis affiché${visible===1?'':'s'} sur ${(s.vulnerabilities||[]).length}`;
  };
  if (vulnerabilities) {
    el('vuln-search').addEventListener('input', filter);
    el('vuln-severity').addEventListener('change', filter);
    filter();
  }
  detail.querySelectorAll('.gh-pr-run').forEach(button => {
    button.addEventListener('click', async () => {
      const box = button.closest('.github-pr');
      const output = box.querySelector('.gh-pr-result');
      const tokenField = box.querySelector('.gh-token');
      const repository = box.querySelector('.gh-repo').value.trim(), token = tokenField.value.trim();
      if (!repository || !token) { output.textContent = 'Indiquez le dépôt (propriétaire/dépôt) et un jeton GitHub.'; return; }
      tokenField.value = '';
      box.querySelectorAll('.gh-pr-run').forEach(b => { b.disabled = true; });
      output.textContent = 'Lecture du dépôt, correction et ouverture de la pull request…';
      try {
        const result = await request(`${api}/${encodeURIComponent(s.id)}/github-pr`, {method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({repository, baseBranch: box.querySelector('.gh-branch').value.trim(), mode: button.dataset.mode, token,
            draft: box.querySelector('.gh-draft').checked})});
        output.innerHTML = githubPrResult(result);
      } catch (error) {
        output.textContent = error.message;
      } finally {
        box.querySelectorAll('.gh-pr-run').forEach(b => { b.disabled = false; });
      }
    });
  });
  detail.querySelectorAll('.pom-patch-run').forEach(button => {
    button.addEventListener('click', async () => {
      const box = button.closest('.pom-patch');
      const output = box.querySelector('.pom-patch-result');
      const folder = projectPomEntries(box.querySelector('.pom-dir').files || []);
      const single = box.querySelector('.pom-file').files[0];
      const all = folder.length ? folder : single ? [{path: 'pom.xml', file: single}] : [];
      const builds = all.filter(e => isBuildFile(e.path));
      const refused = projectBuildError(builds);
      if (refused) { output.textContent = refused; return; }
      output.textContent = `Correction en cours (${builds.length} fichier(s) de build)…`;
      const token = ++patchRequestSeq, scanId = s.id;
      try {
        const body = await projectPayload(all, e => e.file.text());
        if (body.error) { output.textContent = body.error; return; }
        const result = await request(`${api}/${encodeURIComponent(scanId)}/project-patch?mode=${encodeURIComponent(button.dataset.mode)}`,
          {method: 'POST', headers: {'Content-Type': 'application/json'}, body: body.json});
        // Another report was opened, or a newer patch was requested, while this one was running: its result is obsolete.
        if (!patchResponseCurrent(token, scanId)) return;
        output.innerHTML = projectPatchResult(result);
        // The decision view now follows the patch actually produced: its files, its estimate, the project check.
        const area = el('decision-area');
        if (area && typeof decisionHtml === 'function') area.innerHTML = decisionHtml(s, result, button.dataset.mode);
        const changed = (Array.isArray(result.files) ? result.files : []).filter(f => f.changed);
        output.querySelector('.pom-download-patch')?.addEventListener('click', () => downloadText('legacyguard.patch', result.patch, 'text/x-diff'));
        output.querySelectorAll('.pom-download-file').forEach(b => b.addEventListener('click', () => {
          const f = changed[Number(b.dataset.index)];
          if (!f) return;
          const name = f.path.split('/').pop();
          const prefix = f.path.includes('/') ? f.path.slice(0, f.path.length - name.length - 1).replace(/\//g, '-') + '-' : '';
          downloadText(prefix + name, f.patchedPom, name === 'pom.xml' ? 'application/xml' : 'text/plain');
        }));
        output.querySelector('.pom-copy-patch')?.addEventListener('click', async event => {
          const copy = event.currentTarget;
          try { await navigator.clipboard.writeText(result.patch); copy.textContent = 'Copié'; }
          catch { copy.textContent = 'Copie impossible'; }
          setTimeout(() => { copy.textContent = 'Copier le patch'; }, 2000);
        });
      } catch (error) {
        if (patchResponseCurrent(token, scanId)) output.textContent = error.message;
      }
    });
  });
  detail.querySelectorAll('.copy-snippet').forEach(button => {
    button.addEventListener('click', async () => {
      const code = document.getElementById(button.dataset.copy);
      if (!code) return;
      try { await navigator.clipboard.writeText(code.textContent); button.textContent = 'Copié'; }
      catch { button.textContent = 'Copie impossible : sélectionner le texte'; }
      setTimeout(() => { button.textContent = 'Copier'; }, 2000);
    });
  });
  detail.querySelectorAll('.verify-candidate').forEach(button => {
    button.addEventListener('click', async () => {
      // The result area follows its own button (main target in a paragraph, other candidates in list items).
      const next = button.nextElementSibling;
      const container = next?.classList.contains('candidate-result') ? next
        : (button.closest('.candidate-action, li, p')?.querySelector('.candidate-result') || null);
      if (!container) return;
      button.disabled = true;
      container.textContent = 'Interrogation OSV en cours...';
      try {
        const result = await request(`${api}/${encodeURIComponent(s.id)}/verify-candidate`, {
          method:'POST', headers:{'Content-Type':'application/json'},
          body:JSON.stringify({component:button.dataset.component,currentVersion:button.dataset.installed,candidateVersion:button.dataset.candidate})
        });
        if (selected?.id === s.id) container.textContent = candidateResultText(result);
      } catch (err) {
        if (selected?.id === s.id) container.textContent = `Contrôle non concluant : ${err.message}`;
      } finally { button.disabled = false; }
    });
  });
  el('delete-scan').addEventListener('click', async () => {
    if (!confirm(`Supprimer définitivement le rapport « ${s.project} » ?`)) return;
    try { await request(`${api}/${encodeURIComponent(s.id)}`, {method:'DELETE'}); selected = null; rememberSelection(null); showEmptyDetail(); await refresh(); showToast('Rapport supprimé.'); }
    catch (err) { showToast(err.message, true); }
  });
}
async function showComparison(id) {
  try {
    const diff = await request(`${api}/${encodeURIComponent(id)}/compare`);
    if (selected?.id !== id) return;
    const root = el('scan-comparison');
    if (!root) return;
    if (!diff.comparable) {
      root.innerHTML = `<h4 class="detail-subheading">Évolution entre analyses</h4><p class="vuln-hint">${escapeHtml(localizedReportText(diff.message || 'Comparaison indisponible.'))}</p>`;
      return;
    }
    const added = Array.isArray(diff.newMatches) ? diff.newMatches.length : 0;
    const missing = Array.isArray(diff.noLongerMatched) ? diff.noLongerMatched.length : 0;
    root.innerHTML = `<h4 class="detail-subheading">Évolution depuis le contrôle précédent</h4><div class="insight-grid"><div><strong>${added}</strong><span>Nouvelles correspondances</span></div><div><strong>${missing}</strong><span>Correspondances absentes du scan actuel</span></div></div><p class="risk-caveat">Une correspondance absente ne prouve pas qu'une vulnérabilité est corrigée.</p>`;
  } catch { /* Comparison is a secondary view; never obstruct the scan report. */ }
}
function showEmptyDetail() {
  el('detail-panel').innerHTML = '<div class="panel-title"><div><span class="eyebrow dark">DÉTAIL DE L’ANALYSE</span><h3>Détail du rapport</h3></div></div><div class="detail-empty"><div class="empty-icon">⬡</div><h4>Aucun rapport sélectionné</h4><p>Choisissez une analyse pour afficher son état, ses recommandations et son inventaire.</p></div>';
}
// init --open: the report of that very run is shown first; if it is missing, nothing else is shown in its place.
let launchPending = true;
function launchScanId() {
  return typeof window !== 'undefined' && window.LegacyGuardAuth?.getLaunchScan ? window.LegacyGuardAuth.getLaunchScan() : null;
}
function showLaunchMissing(id) {
  el('detail-panel').innerHTML = `<div class="panel-title"><div><span class="eyebrow dark">DÉTAIL DE L’ANALYSE</span><h3>Rapport introuvable</h3></div></div><div class="detail-empty"><div class="empty-icon">⬡</div><h4>Le rapport de cette analyse est introuvable</h4><p>Le rapport produit par <code>init --open</code> (${escapeHtml(id)}) n’est pas dans la liste : aucun autre rapport n’est affiché à sa place. Relancez <code>init</code>, ou choisissez explicitement une analyse dans la liste.</p></div>`;
}
async function refresh() {
  try {
    scans = await request(api);
    renderSummary(); renderList();
    const launch = launchPending ? launchScanId() : null;
    launchPending = false;
    if (launch && !selected) {
      if (scans.some((s) => s.id === launch)) await openScan(launch, false);
      else { rememberSelection(null); showLaunchMissing(launch); }
      return;
    }
    const id = selected?.id || rememberedSelection();
    const next = scans.find((s) => s.id === id) || scans[0];
    if (next) {
      if (selected?.id === next.id) { renderDetail(selected); showComparison(selected.id); }
      else await openScan(next.id, false);
    } else {
      selected = null;
      rememberSelection(null);
      showEmptyDetail();
    }
  } catch (err) { showToast(`Chargement impossible : ${err.message}`, true); }
}
async function openScan(id, scroll = true) {
  try {
    selected = await request(`${api}/${encodeURIComponent(id)}`);
    rememberSelection(selected.id);
    renderDetail(selected);
    showComparison(selected.id);
    if (scroll) el('detail-panel').scrollIntoView({behavior:'smooth',block:'nearest'});
  } catch (err) { showToast(err.message, true); }
}
function openDialog() { el('scan-dialog').showModal(); }
function closeDialog() { el('scan-dialog').close(); }
async function submitSbom(body, online = false) {
  if (new Blob([body]).size > 2 * 1024 * 1024) throw new Error('Fichier trop volumineux (2 Mio maximum).');
  const scan = await request(`${api}?online=${online}`, {method:'POST', headers:{'Content-Type':'application/json'}, body});
  await refresh();
  await openScan(scan.id);
  return scan;
}
async function importDemo() {
  try {
    showToast('Import de la démonstration...');
    const response = await fetch('/sample');
    if (!response.ok) throw new Error('Échantillon indisponible');
    const scan = await submitSbom(await response.text(), false);
    showToast(`Démonstration « ${scan.project} » créée (OSV non vérifié).`);
  } catch (err) { showToast(err.message, true); }
}
function setup() {
  ['top-new','hero-new','nav-new'].forEach((id) => el(id).addEventListener('click', openDialog));
  ['hero-demo','how-demo'].forEach((id) => el(id).addEventListener('click', importDemo));
  ['dialog-close','dialog-cancel'].forEach((id) => el(id).addEventListener('click', closeDialog));
  const input = el('sbom-file');
  input.addEventListener('change', () => { el('file-name').textContent = input.files[0]?.name || ''; });
  const drop = el('drop-zone');
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('drag'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
  drop.addEventListener('drop', (e) => {
    e.preventDefault(); drop.classList.remove('drag');
    if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; input.dispatchEvent(new Event('change')); }
  });
  el('upload-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const file = input.files[0];
    if (!file) return showToast('Choisissez un fichier CycloneDX JSON.', true);
    const button = el('submit-scan');
    button.disabled = true; button.textContent = 'Analyse en cours...';
    try {
      const scan = await submitSbom(await file.text(), el('online-check').checked);
      closeDialog(); input.value = ''; el('file-name').textContent = '';
      showToast(`Analyse « ${scan.project} » terminée (${statusText(scan.status)}).`);
    } catch (err) { showToast(err.message, true); }
    finally { button.disabled = false; button.textContent = 'Analyser le SBOM ↗'; }
  });
  const logout = el('logout-local'); if(logout && typeof window !== 'undefined' && window.LegacyGuardAuth) logout.addEventListener('click',()=>window.LegacyGuardAuth.logout().catch(err=>showToast(err.message,true)));
  refresh();
}
document.addEventListener('DOMContentLoaded', () => {
  const auth = (typeof window !== 'undefined') ? window.LegacyGuardAuth : null;
  if (auth) auth.start().then(() => { setup(); auth.applyRoleUI(); });
  else setup();
});