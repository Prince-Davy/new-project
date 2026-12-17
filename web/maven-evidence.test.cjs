'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const {test}=require('node:test');
const source=fs.readFileSync(__dirname+'/maven-evidence.js','utf8');
const ctx=vm.createContext({window:{},document:{},fetch:()=>{},Blob});
vm.runInContext(source,ctx);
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
