'use strict';
/* V0.6: read-only local Maven-evidence import and reporting; no build execution. */
(() => {
  const LIMIT = 2 * 1024 * 1024;
  const sectionId = 'maven-evidence-v06';
  const api = '/api/v1/scans';
  function validateTreeRoot(source) {
    if (!source || typeof source !== 'object' || Array.isArray(source))
      throw new Error('Arbre Maven invalide : le fichier JSON doit contenir un objet racine.');
    if (typeof source.bomFormat === 'string' && source.bomFormat.toLowerCase() === 'cyclonedx')
      throw new Error('Vous avez choisi un SBOM CycloneDX dans « Arbre résolu ». Sélectionnez plutôt samples/maven-demo-tree.json ou le fichier target/dependency-tree.json généré par Maven.');
    if (source.dependencyTree && typeof source.dependencyTree === 'object')
      throw new Error('Ce JSON contient une enveloppe « dependencyTree ». Choisissez le fichier Maven brut dont la racine contient groupId et artifactId.');
    const group = typeof source.groupId === 'string' ? source.groupId.trim() : '';
    const artifact = typeof source.artifactId === 'string' ? source.artifactId.trim() : '';
    if (!group || !artifact) {
      const missing = !group && !artifact ? 'groupId et artifactId' : !group ? 'groupId' : 'artifactId';
      throw new Error('Arbre Maven invalide : '+missing+' absent(s) à la racine du JSON. Choisissez un export Maven dependency:tree au format JSON, pas un SBOM.');
    }
    return {group, artifact};
  }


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
  const reconciliationLabels = Object.freeze({
    GAPS_FOUND: 'Écarts à examiner',
    CONTEXT_REVIEW: 'Périmètre à confirmer',
    NO_GAPS_OBSERVED: 'Aucun écart observé dans les fichiers fournis'
  });
  const issueLabels = Object.freeze({
    TREE_MISSING_SBOM: {
      title: 'Résolue par Maven, absente du SBOM',
      action: 'Vérifier la génération du SBOM, le périmètre et le module Maven.'
    },
    VERSION_DRIFT: {
      title: 'Version Maven différente du SBOM',
      action: 'Comparer les versions réellement résolues, les profils et les dates de génération.'
    },
    SBOM_ONLY: {
      title: 'Entrée SBOM non retrouvée dans l’arbre fourni',
      action: 'Vérifier les exclusions, les scopes, les profils et le périmètre multi-modules.'
    }
  });
  function reconciliationSummary(audit) {
    if (!audit) return 'Comparaison Maven/SBOM indisponible pour ce diagnostic historique : réimporter les preuves Maven.';
    const s = audit.summary || {};
    const n = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
    return 'Dépendances Maven résolues : ' + n(s.resolvedTreeEntries)
      + ' · SBOM Maven : ' + n(s.sbomMavenEntries)
      + ' · Correspondances exactes : ' + n(s.exactMatches)
      + ' · Absentes du SBOM : ' + n(s.treeMissingFromSbom)
      + ' · Versions divergentes : ' + n(s.versionDrifts)
      + ' · Entrées seulement dans le SBOM : ' + n(s.sbomOnlyEntries) + '.';
  }
  function renderReconciliation(panel, audit) {
    const area = document.createElement('section');
    area.className = 'maven-inventory-v15';
    area.append(text('h4','Concordance de l’inventaire Maven ↔ SBOM', 'detail-subheading'));
    if (!audit || !audit.summary) {
      area.append(text('p', reconciliationSummary(null), 'vuln-hint'));
      panel.append(area);
      return;
    }
    const labelText = reconciliationLabels[audit.status] || 'État non reconnu : examen nécessaire';
    area.append(text('p','Diagnostic : '+labelText+'. Aucun contrôle de la provenance des fichiers, du code ou de la sécurité de l’application.', 'risk-caveat'));
    area.append(text('p',reconciliationSummary(audit), 'maven-summary'));
    const s=audit.summary||{},context=audit.context||{};
    const identity = context.projectNameConsistency === 'MATCH' ? 'Noms de projets concordants'
      : context.projectNameConsistency === 'REVIEW' ? 'Noms de projets différents : vérifier le module'
      : 'Identité des modules non déterminée';
    if (context.projectNameConsistency === 'REVIEW') {
      area.append(text('p','Attention : les noms du rapport SBOM et de l’arbre Maven sont différents. Les chiffres peuvent comparer deux projets distincts ; vérifiez les artefacts avant toute conclusion.', 'maven-identity-warning'));
    }
    area.append(text('p',identity+' · Composants explicitement non-Maven exclus : '+(s.nonMavenExcluded ?? 0)
      +' · PURL Maven manquants : '+(s.assumedMavenWithoutPurl ?? 0)+' · Entrées SBOM incomplètes : '
      +((Number(s.missingCoordinates)||0)+(Number(s.missingVersions)||0))+'.', 'vuln-hint'));
    const issues = Array.isArray(audit.issues) ? audit.issues : [];
    const total = Number.isSafeInteger(s.issueCount) && s.issueCount>=0 ? s.issueCount : issues.length;
    if (total > 0) {
      const details=document.createElement('details');
      details.className='maven-v15-issues';
      const visible=Math.min(60,issues.length);
      details.append(text('summary','Examiner les écarts observés ('+visible+' ligne(s) affichée(s) sur '+total+')'));
      const list=document.createElement('ul');list.className='recs';
      for (const issue of issues.slice(0,60)) {
        const info=issueLabels[issue.type] || {title:'Écart à examiner',action:'Vérifier les artefacts correspondants.'};
        const versions=Array.isArray(issue.sbomVersions) ? issue.sbomVersions.join(', ') : '';
        const additional=Number.isSafeInteger(issue.extraSbomVersions) && issue.extraSbomVersions>0
          ? ' (et '+issue.extraSbomVersions+' autre(s) version(s) dans le SBOM)' : '';
        list.append(text('li',info.title+' : '+(issue.component || '?')+' · Version Maven : '
          +(issue.treeVersion || 'non retrouvée')+' · Versions SBOM : '+(versions || 'absentes')+additional
          +' · Scope Maven : '+(issue.scope || 'non précisé')+'. '+info.action));
      }
      details.append(list);
      area.append(details);
      if (audit.issuesTruncated || total > visible)
        area.append(text('p','Aperçu limité : les statistiques comptabilisent aussi les écarts non affichés.','vuln-hint'));
    } else {
      area.append(text('p','Aucun écart de coordonnées/version observé dans les artefacts fournis. Le périmètre du build reste à confirmer.', 'vuln-hint'));
    }
    area.append(text('p','Même révision, même module, mêmes profils et mêmes scopes non attestés. Les correspondances ne certifient ni exhaustivité, ni correction ni sécurité.', 'risk-caveat'));
    panel.append(area);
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
    renderReconciliation(panel, data.inventoryReconciliation);
    const trace=data.importTrace;
    if (trace && typeof trace==='object') {
      const t=document.createElement('section');t.className='maven-import-trace';
      t.append(text('h4','Traçabilité des fichiers importés', 'detail-subheading'));
      t.append(text('p','Arbre Maven : '+(trace.mavenRoot || 'inconnu')+' @ '+(trace.mavenRootVersion || '?')+
        ' · Projet SBOM : '+(trace.scanProject || 'inconnu')+'.','vuln-hint'));
      t.append(text('p','Empreinte SHA-256 du contenu JSON reçu : '+(trace.dependencyTreeContentSha256 || 'indisponible')+
        ' · Empreinte du texte POM reçu : '+(trace.effectivePomTextSha256 || 'POM absent')+'.','maven-trace-hash'));
      if (trace.declaredGitCommit)
        t.append(text('p','Commit Git déclaré par l’utilisateur (non vérifié) : '+trace.declaredGitCommit,'vuln-hint'));
      if (trace.crossModuleAcknowledged)
        t.append(text('p','Différence de module explicitement acceptée : '+(trace.crossModuleReason || 'motif manquant'), 'maven-identity-warning'));
      t.append(text('p','Ces empreintes attestent uniquement le contenu reçu localement, pas l’authenticité des fichiers ni leur provenance Git. Aucune révision commune n’est vérifiée.','risk-caveat'));
      panel.append(t);
    }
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
  async function mount(id, scanProject = "") {
    const detail=document.getElementById('detail-panel');
    if(!detail) return;
    const body=detail.querySelector('.detail-body');
    if(!body) return;
    let section=detail.querySelector('#'+sectionId);
    if(!section) {
      section=document.createElement('section');
      section.id=sectionId;
      section.className='maven-evidence-panel';
      section.innerHTML=`<h4 class="detail-subheading">Comparaison avec les dépendances Maven</h4>
        <p class="vuln-hint">Importez des sorties Maven générées depuis le même projet, module et profil que le SBOM. Aucun plugin Maven n'est exécuté par LegacyGuard. Les informations sont locales et ne prouvent pas la compatibilité des correctifs.</p>
        <label class="maven-file-label">Arbre résolu (JSON Maven requis) <input type="file" class="maven-tree-file" accept=".json,application/json"></label>
        <p class="vuln-hint">Utilisez <code>samples/maven-demo-tree.json</code> (projet graph-demo) ou <code>target/dependency-tree.json</code> généré par Maven. Ne sélectionnez pas le SBOM CycloneDX ici.</p>
        <label class="maven-file-label">POM effectif (XML facultatif) <input type="file" class="maven-pom-file" accept=".xml,application/xml,text/xml"></label>
        <label class="maven-file-label">Commit Git déclaré (facultatif, non vérifié) <input type="text" class="maven-git-commit" maxlength="40" placeholder="SHA Git de 7 à 40 caractères"></label>
        <div class="maven-mismatch-note" hidden role="alert"></div>
        <label class="maven-mismatch-approval"><input type="checkbox" class="maven-mismatch-ack"> J'ai vérifié qu'il s'agit d'un cas multi-module légitime et j'accepte explicitement cette comparaison si les noms des projets diffèrent.</label>
        <label class="maven-file-label">Justification d'une comparaison entre modules différents (12 à 240 caractères)
          <input type="text" class="maven-mismatch-reason" maxlength="240" placeholder="Ex. Sous-module Maven du même projet et de la même révision"></label>
        <button type="button" class="maven-import-button">Importer le diagnostic Maven</button>
        <div class="maven-import-status" role="status" aria-live="polite"></div>
        <div class="maven-result"></div>`;
      // Inside the advanced section of the 2.3 report, otherwise just before the export buttons.
      const advanced=body.querySelector('.advanced-report > div');
      const actions=body.querySelector('.report-actions');
      if(advanced) advanced.append(section);
      else if(actions) body.insertBefore(section,actions);
      else body.append(section);
    }
    const action=section.querySelector('.maven-import-button');
    const status=section.querySelector('.maven-import-status');
    // 3.0 lot 1: the server decides (distribution ∩ mission ∩ role); a role refusal keeps its message.
    const auth=window.LegacyGuardAuth;
    if (auth && auth.allows ? !auth.allows('MAVEN_EVIDENCE_IMPORT') : auth && !auth.can('ADMIN')) {
      action.disabled=true;
      status.textContent=auth.allows && auth.reason('MAVEN_EVIDENCE_IMPORT')==='UNAVAILABLE' ? auth.why('MAVEN_EVIDENCE_IMPORT') : 'Import réservé au rôle administrateur.';
    }
    action.addEventListener('click',async()=>{
      const tree=section.querySelector('.maven-tree-file')?.files?.[0];
      const pom=section.querySelector('.maven-pom-file')?.files?.[0];
      if(!tree){status.textContent='Choisissez un fichier dependency-tree.json.';return;}
      if(tree.size>LIMIT||pom?.size>LIMIT){status.textContent='Fichier trop volumineux (2 Mio au maximum pour la requête).';return;}
      action.disabled=true;
      status.textContent='Vérification du périmètre Maven…';
      try {
        const contents = await tree.text();
        let source;
        try { source = JSON.parse(contents); }
        catch {
          throw new Error(contents.trim().startsWith('<')
            ? 'Ce fichier semble être du XML. Le POM effectif se sélectionne dans le second champ ; « Arbre résolu » attend du JSON Maven.'
            : 'Le fichier sélectionné ne contient pas un JSON valide. Générez un arbre Maven avec dependency:tree et -DoutputType=json.');
        }
        const {artifact}=validateTreeRoot(source);
        const project=String(scanProject || '').trim();
        const mismatched=project && project!=='Imported SBOM' && artifact &&
          project.toLocaleLowerCase('fr-FR')!==artifact.toLocaleLowerCase('fr-FR');
        const notice=section.querySelector('.maven-mismatch-note');
        if (notice) {
          notice.hidden=!mismatched;
          if(mismatched) notice.textContent='Projet SBOM « '+project+' » ≠ module Maven « '+artifact+' ». Import bloqué par défaut : vérifier les fichiers ou justifier explicitement le cas multi-module.';
        }
        const ack=section.querySelector('.maven-mismatch-ack')?.checked === true;
        const reason=String(section.querySelector('.maven-mismatch-reason')?.value || '').trim();
        if (mismatched && (!ack || reason.length<12 || reason.length>240))
          throw new Error('Les noms des projets diffèrent. Confirmez le cas multi-module et indiquez une justification de 12 à 240 caractères.');
        const gitCommit=String(section.querySelector('.maven-git-commit')?.value || '').trim();
        if(gitCommit && !/^[a-fA-F0-9]{7,40}$/.test(gitCommit))
          throw new Error('SHA Git invalide : 7 à 40 caractères hexadécimaux attendus.');
        const payload=JSON.stringify({dependencyTree:source, effectivePom:pom?await pom.text():'',
          declaredGitCommit:gitCommit,
          ...(mismatched?{acknowledgeProjectMismatch:true, projectMismatchReason:reason}:{})});
        status.textContent='Import du diagnostic en cours…';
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
  window.LegacyGuardMavenEvidence={mount,summaryText,reconciliationSummary,validateTreeRoot};
})();