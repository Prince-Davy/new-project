'use strict';
const api = '/api/v1/scans';
const el = (id) => document.getElementById(id);
let scans = [];
let selected = null;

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
  const response = await fetch(path, options);
  let body;
  try { body = await response.json(); } catch { body = {}; }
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
function renderSummary() {
  el('m-apps').textContent = scans.length;
  el('m-deps').textContent = scans.reduce((n, s) => n + (s.componentCount || 0), 0).toLocaleString('fr-FR');
  el('m-vulns').textContent = scans.reduce((n, s) => n + (s.vulnerabilityCount || 0), 0);
  el('m-checked').textContent = scans.filter((s) => s.status === 'CHECKED').length;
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
function renderDetail(s) {
  const detail = el('detail-panel');
  const recs = (s.recommendations || []).map((r) => `<li>${escapeHtml(r)}</li>`).join('');
  const warns = (s.warnings || []).map((w) => `<div class="warning-list">${escapeHtml(w)}</div>`).join('');
  const vulns = (s.vulnerabilities || []).slice(0, 20).map((v) => `<li><strong>${escapeHtml(v.id)}</strong> — ${escapeHtml(v.component)} @ ${escapeHtml(v.version)}</li>`).join('');
  detail.innerHTML = `<div class="panel-title"><div><span class="eyebrow dark">ASSESSMENT DETAILS</span><h3>Détail du rapport</h3></div><span class="status ${escapeHtml(s.status)}">${statusText(s.status)}</span></div><div class="detail-body"><h4 class="detail-project">${escapeHtml(s.project)}</h4><div class="detail-caption">Analysé le ${escapeHtml(dateText(s.createdAt))} · Java ${escapeHtml(s.javaVersion || 'non détecté')} · Spring Boot ${escapeHtml(s.springBootVersion || 'non détecté')}</div><div class="detail-stats"><div><span>Composants</span><b>${s.componentCount}</b></div><div><span>Advisories</span><b>${s.vulnerabilityCount}</b></div><div><span>Signal /100</span><b>${s.riskScore ?? 'N/A'}</b></div></div><h4 class="detail-subheading">Plan d'action recommandé</h4><ol class="recs">${recs}</ol>${vulns ? `<h4 class="detail-subheading">Vulnérabilités identifiées</h4><ul class="recs">${vulns}</ul>` : ''}<h4 class="detail-subheading">Périmètre et limites</h4>${warns}<div class="report-actions"><a href="${api}/${encodeURIComponent(s.id)}/report" download>↧ Exporter le rapport HTML</a><button type="button" id="delete-scan">Supprimer</button></div></div>`;
  el('delete-scan').addEventListener('click', async () => {
    if (!confirm(`Supprimer définitivement le rapport « ${s.project} » ?`)) return;
    try { await request(`${api}/${encodeURIComponent(s.id)}`, {method:'DELETE'}); selected = null; showEmptyDetail(); await refresh(); showToast('Rapport supprimé.'); }
    catch (err) { showToast(err.message, true); }
  });
}
function showEmptyDetail() {
  el('detail-panel').innerHTML = '<div class="panel-title"><div><span class="eyebrow dark">ASSESSMENT DETAILS</span><h3>Détail du rapport</h3></div></div><div class="detail-empty"><div class="empty-icon">⬡</div><h4>Aucun rapport sélectionné</h4><p>Choisissez une analyse pour afficher son état, ses recommandations et son inventaire.</p></div>';
}
async function refresh() {
  try {
    scans = await request(api);
    renderSummary(); renderList();
    if (selected) {
      const same = scans.find((s) => s.id === selected.id);
      if (!same) { selected = null; showEmptyDetail(); }
    }
  } catch (err) { showToast(`Chargement impossible : ${err.message}`, true); }
}
async function openScan(id) {
  try {
    selected = await request(`${api}/${encodeURIComponent(id)}`);
    renderDetail(selected);
    el('detail-panel').scrollIntoView({behavior:'smooth',block:'nearest'});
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
  refresh();
}
document.addEventListener('DOMContentLoaded', setup);