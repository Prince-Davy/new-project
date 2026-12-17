'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const {test}=require('node:test');
const ctx=vm.createContext({window:{}});
vm.runInContext(fs.readFileSync(__dirname+'/locale-fr.js','utf8'),ctx);
const translate=ctx.window.LegacyGuardFrench.message;
test('historic English recommendations translate for existing scans without rewrite',()=>{
  assert.match(translate('No Spring Boot core dependency was identified; verify the framework and build configuration manually.'),/Aucune dépendance principale Spring Boot/);
  assert.match(translate('Run build, unit and integration tests after each dependency or framework migration.'),/tests unitaires/);
});
test('dynamic OSV safety warnings translate with exact counts',()=>{
  assert.match(translate('23 components were not checked against OSV (unsupported or incomplete coordinates)'),/^23 composants/);
  assert.match(translate('Review 7 OSV advisories with declared HIGH/CRITICAL severity first, then validate actual reachability and business exposure.'),/7 avis OSV/);
  assert.match(translate('5 advisories include OSV fixed-version candidates. Validate each candidate against all findings, dependency compatibility and tests; no version is automatically approved.'),/5 avis/);
});
test('unknown external text stays unchanged and must be escaped by renderer',()=>{
  const untrusted='<img src=x onerror=alert(1)>';
  assert.equal(translate(untrusted),untrusted);
  assert.equal(translate(null),'');
  assert.match(translate('Offline mode: vulnerabilities were NOT checked. Zero findings is not a security clearance.'),/hors ligne/);
});