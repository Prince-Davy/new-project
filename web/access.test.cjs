'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {test} = require('node:test');
const source = fs.readFileSync(__dirname + '/access.js','utf8');

function context(role, {logoutFails=false}={}) {
  const requests=[];
  const ctx=vm.createContext({
    window:{location:{reload(){ requests.push('reload'); }}},
    document:{getElementById(){return null;},querySelector(){return null;}},
    fetch:async (url,options={})=>{
      requests.push({url,options});
      if(url==='/api/v1/session' && (!options.method||options.method==='GET'))return {ok:true,json:async()=>({role,csrfToken:'x'.repeat(32)})};
      if(url==='/api/v1/session' && options.method==='DELETE' && logoutFails)return {ok:false,status:500,json:async()=>({error:'error'})};
      return {ok:true,json:async()=>({authenticated:false})};
    }
  });
  vm.runInContext(source,ctx);
  return {api:ctx.window.LegacyGuardAuth,requests};
}

test('unauthorized session cannot alter requests',()=>{
  const {api}=context('VIEWER');
  const result=api.withAuth({method:'POST',headers:{'Content-Type':'application/json'}});
  assert.equal(result.headers['X-CSRF-Token'],undefined);
  assert.equal(api.can('VIEWER'),false);
});
test('viewer role only reads and mutating requests carry real csrf',async()=>{
  const {api,requests}=context('VIEWER');
  await api.start();
  assert.equal(api.can('VIEWER'),true);
  assert.equal(api.can('REVIEWER'),false);
  assert.equal(api.can('ADMIN'),false);
  const result=api.withAuth({method:'POST',headers:{'Content-Type':'application/zip'}});
  assert.equal(result.headers['X-CSRF-Token'],'x'.repeat(32));
  assert.equal(result.headers['Content-Type'],'application/zip');
  assert.equal(result.credentials,'same-origin');
  assert.equal(api.withAuth({}).headers['X-CSRF-Token'],undefined);
  assert.equal(requests[0].url,'/api/v1/session');
});
test('reviewer cannot administer and admin can perform all roles',async()=>{
  const review=context('REVIEWER');await review.api.start();
  assert.equal(review.api.can('REVIEWER'),true);
  assert.equal(review.api.can('ADMIN'),false);
  const admin=context('ADMIN');await admin.api.start();
  assert.equal(admin.api.can('REVIEWER'),true);
  assert.equal(admin.api.can('ADMIN'),true);
  await admin.api.logout();
  assert.equal(admin.api.can('VIEWER'),false);
  assert.equal(admin.requests.at(-2).options.method,'DELETE');
  assert.equal(admin.requests.at(-2).options.headers['X-CSRF-Token'],'x'.repeat(32));
  assert.equal(admin.requests.at(-1),'reload');
});
test('server-side logout error must not falsely invalidate the UI session',async()=>{
  const {api,requests}=context('ADMIN',{logoutFails:true});
  await api.start();
  await assert.rejects(api.logout(),/Déconnexion non confirmée/);
  assert.equal(api.can('ADMIN'),true);
  assert.notEqual(requests.at(-1),'reload');
});
test('expired session clears local role and reloads for a fresh login',async()=>{
  const {api,requests}=context('REVIEWER');
  await api.start();
  api.expired();
  assert.equal(api.can('VIEWER'),false);
  assert.equal(requests.at(-1),'reload');
});

// 3.0 lot 1: the interface shows the decisions the server sends (distribution ∩ mission ∩ role); it never recomputes them.
function sessionWith(role, operations, distribution='consultation') {
  const elements={};
  const element=id=>elements[id]||(elements[id]={id,disabled:false,title:'',hidden:false});
  const ctx=vm.createContext({
    window:{location:{reload(){}}},
    document:{getElementById:element,querySelector:sel=>sel==='.evidence-import-button'?element('evidence-import'):null},
    fetch:async()=>({ok:true,json:async()=>({role,csrfToken:'x'.repeat(32),distribution,mission:distribution,operations})})
  });
  vm.runInContext(source,ctx);
  return {api:ctx.window.LegacyGuardAuth,elements};
}
const op=(allowed,reason='ALLOWED',message)=>({allowed,reason,...(message?{message}:{})});
test('lot 1: allows() and why() follow the server operations, not the role', async()=>{
  const {api,elements}=sessionWith('ADMIN',{
    SBOM_IMPORT:op(false,'UNAVAILABLE','Fonction non disponible dans la distribution « consultation » : enregistrement de rapports et de preuves.'),
    EVIDENCE_REVIEW:op(true), PATCH_PROJECT:op(false,'UNAVAILABLE','Fonction non disponible dans la distribution « consultation » : génération de patch Maven ou Gradle.'),
    REPORT_DELETE:op(false,'UNAVAILABLE','Fonction non disponible dans la distribution « consultation » : suppression de rapports.')});
  await api.start();
  assert.equal(api.can('ADMIN'),true,'the role itself is unchanged');
  assert.equal(api.allows('PATCH_PROJECT'),false,'an administrator does not bring back a function absent from the distribution');
  assert.match(api.why('PATCH_PROJECT'),/distribution « consultation »/);
  assert.equal(api.allows('EVIDENCE_REVIEW'),true);
  assert.equal(api.allows('UNKNOWN_OPERATION'),false,'an operation the server did not send is never allowed');
  assert.equal(api.distribution(),'consultation');
  api.applyRoleUI();
  for (const id of ['top-new','hero-new','nav-new','hero-demo','how-demo']) {
    assert.equal(elements[id].disabled,true,id);
    assert.match(elements[id].title,/distribution « consultation »/);
  }
  assert.equal(elements['evidence-import'].disabled,false);
});
test('lot 1: role refusals keep their existing wording', async()=>{
  const {api,elements}=sessionWith('VIEWER',{SBOM_IMPORT:op(false,'ROLE','Opération réservée à l’administrateur'),
    EVIDENCE_REVIEW:op(false,'ROLE','Opération réservée au validateur')},'standard');
  await api.start();
  api.applyRoleUI();
  assert.equal(elements['top-new'].title,'Opération réservée à l’administrateur');
  assert.equal(elements['evidence-import'].disabled,true);
  assert.equal(elements['evidence-import'].title,'Opération réservée au validateur');
});
test('PR 46 counter-audit: the active distribution and mission are shown next to the role, as sent by the server', async()=>{
  const {api,elements}=sessionWith('ADMIN',{},'consultation');
  await api.start();
  api.applyRoleUI();
  assert.equal(elements['access-role-label'].textContent,'Administrateur · distribution consultation');
  const standard=sessionWith('ADMIN',{},'standard');
  await standard.api.start();
  standard.api.applyRoleUI();
  assert.equal(standard.elements['access-role-label'].textContent,'Administrateur','the standard distribution keeps its 2.3.2 label');
});
