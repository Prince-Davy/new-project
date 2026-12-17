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