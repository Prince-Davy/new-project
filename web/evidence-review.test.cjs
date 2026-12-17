'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {test} = require('node:test');
const ctx = vm.createContext({window:{},document:{addEventListener(){}},fetch(){}});
vm.runInContext(fs.readFileSync(__dirname + '/evidence-review.js','utf8'),ctx);
const review = ctx.window.LegacyGuardEvidenceReview;
test('requires externally obtained full lowercase digest', () => {
  assert.equal(review.validDigest('a'.repeat(64)),true);
  assert.equal(review.validDigest('a'.repeat(63)),false);
  assert.equal(review.validDigest('A'.repeat(64)),false);
  assert.equal(review.validDigest('../bad'),false);
});
test('does not claim security or authentic provenance for consistent evidence', () => {
  const message = review.explain({status:'EVIDENCE_CONSISTENT_UNATTESTED',filesVerified:12,
    tests:{baseline:{tests:6},candidate:{tests:6}},dockerReplay:{status:'PASS'},osv:{status:'INCONCLUSIVE'}});
  assert.match(message,/12 fichiers/);
  assert.match(message,/6 tests initiaux/);
  assert.match(message,/INCONCLUSIVE/);
  assert.doesNotMatch(message,/certifié|sûr|remédiation réussie/i);
});
test('unknown data is never labeled verified', () => {
  assert.match(review.explain({status:'UNKNOWN'}),/non vérifiée/);
});