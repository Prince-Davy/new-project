'use strict';
/* V0.6: read-only local Maven-evidence import and reporting; no build execution. */
(() => {
  const LIMIT = 2 * 1024 * 1024;
  const sectionId = 'maven-evidence-v06';
  const api = '/api/v1/scans';

  function summaryText(result) {
    if (!result || result.status === 'NOT_IMPORTED') return 'Aucune preuve Maven importée pour ce rapport.';
    const s = result.summary || {};
    return `${Number(s.uniqueResolvedEntries) || 0} dépendances résolues dans le graphe fourni ; ` +
      `${Number(s.matchedSbom) || 0} correspondances exactes avec le SBOM ; ` +
      `${Number(s.versionMismatches) || 0} écarts de versions ; ` +
      `${Number(s.missingFromSbom) || 0} absences du SBOM ; ` +
      `${Number(s.managedVersionDifferences) || 0} écarts avec dependencyManagement.`;
  }
  function label(group, code) {
    return window.LegacyGuardFrench?.label
      ? window.LegacyGuardFrench.label(group, code) : String(code ?? '');
  }
  function warningText(raw) {
    return window.LegacyGuardFrench?.message
      ? window.LegacyGuardFrench.message(raw) : String(raw ?? '');
  }
  function text(tag, value, className) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    el.textContent = String(value ?? '');
    return el;
  }
  function render(section, data) {
    const panel = section.querySelector('.maven-result');
    if (!panel) return;
    panel.replaceChildren();
    const h = text('p', summaryText(data),'maven-summary');
    panel.append(h);
    if (!data || data.status === 'NOT_IMPORTED') {
      panel.append(text('p','Exportez dependency:tree en JSON depuis un projet Maven de confiance, puis importez-le ci-dessus.','vuln-hint'));
      return;
    }
    panel.append(text('p',`Diagnostic : ${label('status',data.status)} · Origine : ${label('source',data.source || 'non précisée')}. Aucun correctif ni test de compatibilité réalisé.`, 'risk-caveat'));
    if (data.summary) {
      const s=data.summary;
      panel.append(text('p',`Directes : ${s.direct ?? 0} · Transitives : ${s.transitive ?? 0} · Entrées SBOM non retrouvées : ${s.sbomEntriesNotMatchedInTree ?? 0} · Versions multiples dans l'arbre : ${s.multipleVersionsInTree ?? 0}.`,'vuln-hint'));
    }
    const rows = Array.isArray(data.components) ? data.components : [];
    const issues = rows.filter(r => r.comparison !== 'MATCH' || r.managementMatch === 'DIFFERS_REVIEW_OVERRIDE');
    const details = document.createElement('details');
    details.className='maven-evidence-issues';
    details.append(text('summary',`Examiner les écarts et exceptions (${Math.min(issues.length,60)} ligne(s) affichée(s)${issues.length > 60 ? ' sur '+issues.length : ''})`));
    const ul=document.createElement('ul');ul.className='recs';
    for (const row of issues.slice(0,60)) {
      ul.append(text('li',`${row.component || '?'} @ ${row.resolvedVersion || '?'} — ${label('comparison',row.comparison || 'UNKNOWN')} ; ` +
        `version gérée : ${row.managedVersion || 'inconnue'} ; ${label('management',row.managementMatch || 'UNKNOWN')} ; portée : ${label('scope',row.scope || 'non précisée')}.`));
    }
    details.append(ul);
    panel.append(details);
    if (data.componentsTruncated || issues.length > 60) panel.append(text('p','Aperçu limité : consultez les statistiques complètes et le périmètre du fichier source.','vuln-hint'));
    for (const warning of (Array.isArray(data.warnings)?data.warnings:[]).slice(0,4))
      panel.append(text('p',warningText(warning),'vuln-hint'));
  }
  async function get(id) {
    const response=await fetch(`${api}/${encodeURIComponent(id)}/maven-evidence`);
    const body=await response.json();
    if(response.status===401 && window.LegacyGuardAuth?.expired)window.LegacyGuardAuth.expired();
    if(!response.ok) throw new Error(body.error||`HTTP ${response.status}`);
    return body;
  }
  async function mount(id) {
    const detail=document.getElementById('detail-panel');
    if(!detail) return;
    const body=detail.querySelector('.detail-body');
    if(!body) return;
    let section=detail.querySelector('#'+sectionId);
    if(!section) {
      section=document.createElement('section');
      section.id=sectionId;
      section.className='maven-evidence-panel';
      section.innerHTML=`<h4 class="detail-subheading">Diagnostic Maven V0.6</h4>
        <p class="vuln-hint">Importez des sorties Maven générées depuis le même projet, module et profil que le SBOM. Aucun plugin Maven n'est exécuté par LegacyGuard. Les informations sont locales et ne prouvent pas la compatibilité des correctifs.</p>
        <label class="maven-file-label">Arbre résolu (JSON requis) <input type="file" class="maven-tree-file" accept=".json,application/json"></label>
        <label class="maven-file-label">POM effectif (XML facultatif) <input type="file" class="maven-pom-file" accept=".xml,application/xml,text/xml"></label>
        <button type="button" class="maven-import-button">Importer le diagnostic Maven</button>
        <div class="maven-import-status" role="status" aria-live="polite"></div>
        <div class="maven-result"></div>`;
      const actions=body.querySelector('.report-actions');
      if(actions) body.insertBefore(section,actions);
      else body.append(section);
    }
    const action=section.querySelector('.maven-import-button');
    const status=section.querySelector('.maven-import-status');
    if (window.LegacyGuardAuth && !window.LegacyGuardAuth.can('ADMIN')) {
      action.disabled=true;status.textContent='Import réservé au rôle administrateur.';
    }
    action.addEventListener('click',async()=>{
      const tree=section.querySelector('.maven-tree-file')?.files?.[0];
      const pom=section.querySelector('.maven-pom-file')?.files?.[0];
      if(!tree){status.textContent='Choisissez un fichier dependency-tree.json.';return;}
      if(tree.size>LIMIT||pom?.size>LIMIT){status.textContent='Fichier trop volumineux (2 Mio au maximum pour la requête).';return;}
      action.disabled=true;
      status.textContent='Import du diagnostic en cours…';
      try {
        const source=JSON.parse(await tree.text());
        if(!source || typeof source!=='object' || Array.isArray(source)) throw new Error('Arbre Maven JSON invalide.');
        const payload=JSON.stringify({dependencyTree:source, effectivePom:pom?await pom.text():''});
        if(new Blob([payload]).size>LIMIT) throw new Error('L’ensemble des fichiers dépasse 2 Mio.');
        const options={method:'POST',headers:{'Content-Type':'application/json'},body:payload};
        const response=await fetch(`${api}/${encodeURIComponent(id)}/maven-evidence`,window.LegacyGuardAuth?window.LegacyGuardAuth.withAuth(options):options);
        const result=await response.json();
        if(response.status===401 && window.LegacyGuardAuth?.expired)window.LegacyGuardAuth.expired();
        if(!response.ok)throw new Error(result.error||`HTTP ${response.status}`);
        if(!section.isConnected)return;
        render(section,result);
        status.textContent='Diagnostic Maven enregistré localement ; aucune correction appliquée.';
      } catch(err) {status.textContent=`Import impossible : ${err.message}`;}
      finally {action.disabled=false;}
    });
    try {
      const result=await get(id);
      if(section.isConnected) render(section,result);
    } catch (err) {
      if(section.isConnected) status.textContent=`Diagnostic indisponible : ${err.message}`;
    }
  }
  window.LegacyGuardMavenEvidence={mount,summaryText};
})();