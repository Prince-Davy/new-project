'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {test} = require('node:test');
const source = fs.readFileSync(__dirname + '/access.js','utf8');

function context(role) {
  const requests=[];
  const ctx=vm.createContext({
    window:{location:{reload(){ requests.push('reload'); }}},
    document:{getElementById(){return null;},querySelector(){return null;}},
    fetch:async (url,options={})=>{
      requests.push({url,options});
      if(url==='/api/v1/session' && (!options.method||options.method==='GET'))return {ok:true,json:async()=>({role,csrfToken:'x'.repeat(32)})};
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