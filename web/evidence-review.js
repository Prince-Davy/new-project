'use strict';
/* V1.0: local read-only review of a PINNED PUBLIC PetClinic V0.9 audit-bundle ZIP. */
(() => {
  const LIMIT = 2 * 1024 * 1024;
  function validDigest(value) { return /^[0-9a-f]{64}$/.test(String(value || '').trim()); }
  function explain(result) {
    if (!result || result.status !== 'EVIDENCE_CONSISTENT_UNATTESTED') return 'Preuve non vérifiée.';
    const a = result.tests?.baseline || {}, b = result.tests?.candidate || {};
    return `Contrôle : ${Number(result.filesVerified) || 0} fichiers vérifiés ; ` +
      `${Number(a.tests) || 0} tests initiaux, ${Number(b.tests) || 0} tests candidats ; ` +
      `rejeu Docker ${String(result.dockerReplay?.status || '?')} ; OSV ${String(result.osv?.status || '?')}.`;
  }
  function text(tag, value) {
    const node = document.createElement(tag); node.textContent = String(value ?? ''); return node;
  }
  function render(panel, report) {
    const out = panel.querySelector('.evidence-result'); if (!out) return;
    out.replaceChildren();
    out.append(text('p', 'Cohérence vérifiée dans cette archive — origine GitHub non authentifiée par cette seule opération.'));
    out.append(text('p', explain(report)));
    out.append(text('p', `Source publique : ${report.source || '?'} · GitHub run ${report.runId || '?'} · empreinte ${report.manifestSha256 || '?'}.`));
    out.append(text('p', `Modification démontrée : ${report.change?.coordinate || '?'} ${report.change?.before || '?'} → ${report.change?.after || '?'}.`));
    out.append(text('h4', 'Bilan de validation : COHÉRENCE DOCUMENTAIRE — NON ATTESTÉE'));
    const table=document.createElement('table');table.className='evidence-validation-table';
    for (const [label,value] of [
      ['Contrôle des pièces',String(report.filesVerified || 0)+' fichiers · intégrité concordante'],
      ['Tests Maven avant/après',String(report.tests?.baseline?.tests || 0)+' / '+String(report.tests?.candidate?.tests || 0)+' tests (sélection ciblée)'],
      ['Modification autorisée',String(report.change?.coordinate || '?')+' : '+String(report.change?.before || '?')+' → '+String(report.change?.after || '?')],
      ['Rejeu conteneur',String(report.dockerReplay?.status || '?')+' · réseau : '+String(report.dockerReplay?.network || '?')],
      ['Couverture de vulnérabilités','OSV '+String(report.osv?.status || '?')+' · contrôle partiel, non certifiant']
    ]) {
      const row=document.createElement('tr');row.append(text('th',label),text('td',value));table.append(row);
    }
    out.append(table);
    const steps=document.createElement('div');steps.className='evidence-next-steps';
    steps.append(text('strong','Prochaines vérifications humaines avant toute correction réelle :'));
    const list=document.createElement('ol');
    for (const item of ['Faire confirmer l’authenticité du run GitHub par une attestation signée.', 'Analyser toutes les dépendances et vulnérabilités pertinentes, pas seulement Bootstrap.', 'Tester les chemins fonctionnels et les environnements de production représentatifs.', 'Obtenir une validation indépendante avant de créer ou fusionner une correction.']) list.append(text('li',item));
    steps.append(list);out.append(steps);
    out.append(text('p', String(report.notice || 'Ce contrôle ne certifie pas la sécurité du projet.')));
  }
  function mount() {
    const panel = document.getElementById('evidence-review-panel'); if (!panel) return;
    const action = panel.querySelector('.evidence-import-button');
    const status = panel.querySelector('.evidence-status');
    const file = panel.querySelector('.evidence-zip');
    const digest = panel.querySelector('.evidence-sha');
    const approval = panel.querySelector('.evidence-ack');
    action?.addEventListener('click', async () => {
      const selected = file?.files?.[0]; const expected = String(digest?.value || '').trim();
      if (!approval?.checked) { status.textContent = 'Confirmez la lecture locale de cette archive publique.'; return; }
      if (!selected) { status.textContent = 'Choisissez l’archive ZIP petclinic-v09-audit-bundle.'; return; }
      if (!validDigest(expected)) { status.textContent = 'Saisissez une empreinte SHA-256 exacte de 64 caractères hexadécimaux, obtenue indépendamment du ZIP.'; return; }
      if (selected.size > LIMIT) { status.textContent = 'Archive supérieure à 2 Mio : refusée.'; return; }
      action.disabled = true;
      status.textContent = 'Vérification locale du manifeste et des preuves…';
      try {
        const response = await fetch('/api/v1/evidence-review', {
          method: 'POST', headers: {'Content-Type':'application/zip','X-Manifest-SHA256':expected},body:selected
        });
        const result = await response.json();
        if(response.status===401 && window.LegacyGuardAuth?.expired)window.LegacyGuardAuth.expired();
        if (!response.ok) throw new Error(result.error || `HTTP ${response.status}`);
        render(panel,result);
        status.textContent = 'Contrôle terminé : fichiers cohérents avec l’empreinte saisie. Aucune mise à jour appliquée.';
      } catch (error) {
        const out = panel.querySelector('.evidence-result'); if (out) out.replaceChildren();
        status.textContent = `Preuve rejetée ou illisible : ${String(error.message || error)}`;
      } finally { action.disabled = false; }
    });
  }
  if (typeof document !== 'undefined') document.addEventListener('DOMContentLoaded',mount);
  if (typeof window !== 'undefined') window.LegacyGuardEvidenceReview = {validDigest,explain,mount};
})();