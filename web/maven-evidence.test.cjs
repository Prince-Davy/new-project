'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const {test}=require('node:test');
const source=fs.readFileSync(__dirname+'/maven-evidence.js','utf8');
const ctx=vm.createContext({window:{},document:{},fetch:()=>{},Blob});
vm.runInContext(source,ctx);
test('Maven import preflight distinguishes SBOM, wrapped JSON and missing Maven identifiers',()=>{
  const validate=ctx.window.LegacyGuardMavenEvidence.validateTreeRoot;
  assert.deepEqual(JSON.parse(JSON.stringify(validate({groupId:'example',artifactId:'graph-demo',children:[]}))),
    {group:'example',artifact:'graph-demo'});
  assert.throws(()=>validate({bomFormat:'CycloneDX',components:[]}),/SBOM CycloneDX/);
  assert.throws(()=>validate({dependencyTree:{groupId:'g',artifactId:'a'}}),/enveloppe/);
  assert.throws(()=>validate({groupId:'g',children:[]}),/artifactId absent/);
  assert.throws(()=>validate({artifactId:'a',children:[]}),/groupId absent/);
  assert.throws(()=>validate([]),/objet racine/);
});
test('Maven evidence summary stays honest when not imported',()=>{
  assert.match(ctx.window.LegacyGuardMavenEvidence.summaryText({status:'NOT_IMPORTED'}),/Aucune preuve/);
});
test('Maven evidence summary reports counts without claiming safety',()=>{
  const msg=ctx.window.LegacyGuardMavenEvidence.summaryText({status:'TREE_ONLY',summary:{uniqueResolvedEntries:10,matchedSbom:8,versionMismatches:1,missingFromSbom:1,managedVersionDifferences:0}});
  assert.match(msg,/10 dépendances/);
  assert.match(msg,/1 écarts de versions/);
  assert.ok(!/sûr|certifié|validé/.test(msg));
});
test('Maven diagnosis renders human labels for version and dependencyManagement differences', async()=>{
  const node=(tag)=>({tag,children:[],textContent:'',className:'',append(...kids){this.children.push(...kids);},replaceChildren(...kids){this.children=kids;}});
  const panel=node('div');
  const action={disabled:false,addEventListener(){}};
  const status=node('div');
  const section={isConnected:true,querySelector(q){
    return q==='.maven-result'?panel:q==='.maven-import-button'?action:q==='.maven-import-status'?status:null;
  }};
  const body=node('div');
  const detail={querySelector(q){return q==='.detail-body'?body:q==='#maven-evidence-v06'?section:null;}};
  const result={
    status:'TREE_AND_EFFECTIVE_POM',source:'MAVEN_USER_GENERATED_ARTIFACTS',
    summary:{uniqueResolvedEntries:5,matchedSbom:3,versionMismatches:1,missingFromSbom:1,managedVersionDifferences:1},
    components:[{component:'example:serializer',resolvedVersion:'3.1.0',
      comparison:'VERSION_MISMATCH',managedVersion:'3.0.0',
      managementMatch:'DIFFERS_REVIEW_OVERRIDE',scope:'compile'}],warnings:[]
  };
  const dom={getElementById:()=>detail,createElement:node};
  const isolate=vm.createContext({window:{},document:dom,
    fetch:async()=>({ok:true,status:200,json:async()=>result}),encodeURIComponent,Blob});
  vm.runInContext(fs.readFileSync(__dirname+'/locale-fr.js','utf8'),isolate);
  vm.runInContext(source,isolate);
  await isolate.window.LegacyGuardMavenEvidence.mount('123');
  const flatten=(x)=>[x.textContent,...(x.children||[]).flatMap(flatten)].join(' ');
  const actual=flatten(panel);
  assert.match(actual,/Arbre Maven et POM effectif importés/);
  assert.match(actual,/Fichiers Maven fournis manuellement/);
  assert.match(actual,/Écart de version avec le SBOM/);
  assert.match(actual,/surcharge possible/);
  assert.match(actual,/portée : compilation/);
  assert.ok(!actual.includes('VERSION_MISMATCH'));
  assert.ok(!actual.includes('DIFFERS_REVIEW_OVERRIDE'));
});


async function renderMavenReconciliationFixture(audit, trace) {
  const node=tag=>({tag,children:[],textContent:'',className:'',append(...kids){this.children.push(...kids);},replaceChildren(...kids){this.children=kids;}});
  const panel=node('div');
  const section={isConnected:true,querySelector(q){
    return q==='.maven-result'?panel:q==='.maven-import-button'?{disabled:false,addEventListener(){}}:
      q==='.maven-import-status'?node('div'):null;
  }};
  const detail={querySelector(q){return q==='.detail-body'?node('div'):q==='#maven-evidence-v06'?section:null;}};
  const result={status:'TREE_ONLY',source:'MAVEN_USER_GENERATED_ARTIFACTS',
    summary:{uniqueResolvedEntries:2,matchedSbom:1,versionMismatches:1,missingFromSbom:0,managedVersionDifferences:0},
    components:[],warnings:[]};
  if(audit !== undefined) result.inventoryReconciliation=audit;
  if(trace !== undefined) result.importTrace=trace;
  const dom={getElementById:()=>detail,createElement:node};
  const isolate=vm.createContext({window:{},document:dom,
    fetch:async()=>({ok:true,status:200,json:async()=>result}),encodeURIComponent,Blob});
  vm.runInContext(source,isolate);
  await isolate.window.LegacyGuardMavenEvidence.mount('123');
  const flatten=x=>[x.textContent,...(x.children||[]).flatMap(flatten)].join(' ');
  return {text:flatten(panel), panel, api:isolate.window.LegacyGuardMavenEvidence};
}

test('V1.5 explains bidirectional Maven/SBOM inventory gaps without security claims',async()=>{
  const audit={status:'GAPS_FOUND',verified:false,
    summary:{resolvedTreeEntries:2,sbomMavenEntries:3,exactMatches:1,treeMissingFromSbom:0,
      versionDrifts:1,sbomOnlyEntries:2,nonMavenExcluded:1,assumedMavenWithoutPurl:0,
      missingCoordinates:0,missingVersions:0,issueCount:3},
    context:{projectNameConsistency:'MATCH'},
    issues:[{type:'VERSION_DRIFT',component:'example:serializer',treeVersion:'3.1',
      sbomVersions:['3.0'],scope:'compile'},
      {type:'SBOM_ONLY',component:'example:serializer',treeVersion:'',sbomVersions:['3.0'],scope:''}],
    issuesTruncated:false};
  const r=await renderMavenReconciliationFixture(audit);
  assert.match(r.text,/Concordance de l’inventaire Maven/);
  assert.match(r.text,/Écarts à examiner/);
  assert.match(r.text,/Versions divergentes : 1/);
  assert.match(r.text,/Entrées seulement dans le SBOM : 2/);
  assert.match(r.text,/Version Maven différente du SBOM/);
  assert.match(r.text,/Comparer les versions réellement résolues/);
  assert.match(r.text,/scopes non attestés/);
  assert.ok(!r.text.includes('NO_GAPS_OBSERVED'));
});

test('V1.5 old Maven evidence remains readable without fabricated reconciliation',async()=>{
  const r=await renderMavenReconciliationFixture(undefined);
  assert.match(r.text,/Comparaison Maven/SBOM indisponible pour ce diagnostic historique/);
  assert.doesNotMatch(r.text,/Aucun écart observé dans les fichiers fournis/);
});

test('V1.5 caps issue display to 60 lines while reporting full counts',async()=>{
  const issues=Array.from({length:130},(_,i)=>({type:'TREE_MISSING_SBOM',
    component:'group:missing-'+i,treeVersion:'1',sbomVersions:[],scope:'runtime'}));
  const audit={status:'GAPS_FOUND',summary:{resolvedTreeEntries:130,sbomMavenEntries:0,
    exactMatches:0,treeMissingFromSbom:130,versionDrifts:0,sbomOnlyEntries:0,
    issueCount:130},context:{projectNameConsistency:'REVIEW'},issues,issuesTruncated:true};
  const r=await renderMavenReconciliationFixture(audit);
  assert.match(r.text,/60 ligne\(s\) affichée\(s\) sur 130/);
  assert.match(r.text,/statistiques comptabilisent aussi les écarts non affichés/);
  assert.ok(!r.text.includes('group:missing-100'));
});

test('V1.5 renders untrusted component names as text nodes, not HTML',async()=>{
  const audit={status:'GAPS_FOUND',summary:{resolvedTreeEntries:1,sbomMavenEntries:0,
    exactMatches:0,treeMissingFromSbom:1,versionDrifts:0,sbomOnlyEntries:0,issueCount:1},
    context:{projectNameConsistency:'UNKNOWN'},
    issues:[{type:'TREE_MISSING_SBOM',component:'<img src=x onerror=alert(1)>',
      treeVersion:'1',sbomVersions:[],scope:'runtime'}]};
  const r=await renderMavenReconciliationFixture(audit);
  assert.match(r.text,/<img src=x onerror=alert\(1\)>/);
  function traverse(n){return [n,...(n.children||[]).flatMap(traverse)];}
  assert.equal(traverse(r.panel).filter(n=>n.tag==='img').length,0);
});

test('V1.6 marks historical cross-project comparison as uncertain', async()=>{
  const audit={status:'GAPS_FOUND',summary:{resolvedTreeEntries:5,sbomMavenEntries:5,exactMatches:0,
    treeMissingFromSbom:5,versionDrifts:0,sbomOnlyEntries:5,issueCount:10},
    context:{projectNameConsistency:'REVIEW'},issues:[]};
  const r=await renderMavenReconciliationFixture(audit);
  assert.match(r.text,/les noms du rapport SBOM et de l’arbre Maven sont différents/);
  assert.match(r.text,/deux projets distincts/);
});

test('V1.6 shows local artifact SHA-256 content fingerprints as unverified, not as attestation',async()=>{
  const trace={scanProject:'graph-demo',mavenRoot:'example:graph-demo',mavenRootVersion:'1.0',
    dependencyTreeContentSha256:'a'.repeat(64),effectivePomTextSha256:'b'.repeat(64),
    declaredGitCommit:'abcdef123456',crossModuleAcknowledged:false,
    artifactOriginVerified:false,sameRevisionVerified:false};
  const r=await renderMavenReconciliationFixture(undefined,trace);
  assert.match(r.text,/Traçabilité des artefacts importés/);
  assert.match(r.text,/example:graph-demo/);
  assert.match(r.text,/Commit Git déclaré par l’utilisateur \(non vérifié\)/);
  assert.match(r.text,/pas l’authenticité des fichiers/);
  assert.match(r.text,/a{64}/);
  assert.match(r.text,/b{64}/);
});

test('V1.6 UI blocks mismatched tree until explicit explanation, then sends audited override',async()=>{
  const node=tag=>({tag,children:[],textContent:'',className:'',append(...kids){this.children.push(...kids);},replaceChildren(...kids){this.children=kids;}});
  const panel=node('div'), status=node('div'), notice={hidden:true,textContent:''};
  const ack={checked:false}, reason={value:''}, commit={value:'abcdef1234567'};
  const treeFile={size:200,text:async()=>JSON.stringify({groupId:'example',artifactId:'graph-demo',version:'1.0',children:[]})};
  const action={disabled:false,handler:null,addEventListener(ev,fn){if(ev==='click')this.handler=fn;}};
  const section={isConnected:true,querySelector(q){
    return ({
      '.maven-result':panel,'.maven-import-button':action,'.maven-import-status':status,
      '.maven-tree-file':{files:[treeFile]},'.maven-pom-file':{files:[]},
      '.maven-mismatch-note':notice,'.maven-mismatch-ack':ack,
      '.maven-mismatch-reason':reason,'.maven-git-commit':commit
    })[q]||null;
  }};
  const detail={querySelector(q){return q==='.detail-body'?node('div'):q==='#maven-evidence-v06'?section:null;}};
  const outgoing=[];
  const fetch=async(url, options)=>{
    if(!options) return {ok:true,status:200,json:async()=>({status:'NOT_IMPORTED'})};
    outgoing.push(JSON.parse(options.body));
    return {ok:true,status:200,json:async()=>({status:'TREE_ONLY',summary:{},components:[],warnings:[]})};
  };
  const ctx=vm.createContext({window:{},document:{getElementById:()=>detail,createElement:node},
    fetch,encodeURIComponent,Blob});
  vm.runInContext(source,ctx);
  await ctx.window.LegacyGuardMavenEvidence.mount('123','legacy-payment-api');
  await action.handler();
  assert.equal(outgoing.length,0,'unauthorized comparison must not be posted');
  assert.equal(notice.hidden,false);
  assert.match(notice.textContent,/legacy-payment-api/);
  assert.match(status.textContent,/Confirmez le cas multi-module/);
  ack.checked=true;
  reason.value='Sous-module réellement lié au même dépôt et même commit.';
  await action.handler();
  assert.equal(outgoing.length,1);
  assert.equal(outgoing[0].acknowledgeProjectMismatch,true);
  assert.equal(outgoing[0].projectMismatchReason,reason.value);
  assert.equal(outgoing[0].declaredGitCommit,commit.value);
});
