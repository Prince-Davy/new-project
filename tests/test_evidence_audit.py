"""Deterministic stdlib tests for LegacyGuard V0.9 independent VM audit policy."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1] / 'tools'))
import evidence_audit as audit

HEAD='931963815880137e483b6177086dac14d654ac75'


def write(path, content):
    path.parent.mkdir(parents=True,exist_ok=True)
    if isinstance(content, str): content=content.encode('utf-8')
    path.write_bytes(content)


def default_data():
    return {
     'report':{
       'source':audit.SOURCE, 'sourceCommit':audit.SOURCE_SHA,
       'buildAndInventoryGate':'PASS', 'issues':[], 'automaticPatchOrPullRequest':False,
       'inventory':{'changedCount':1,'truncated':False,'changedCoordinates':[
           {'coordinate':audit.COORDINATE,'before':[audit.BEFORE],'after':[audit.AFTER]}]},
       'patch':{'coordinate':audit.COORDINATE,'property':'webjars-bootstrap.version',
                'from':audit.BEFORE,'to':audit.AFTER,'customerRepositoryModified':False},
       'tests':{'baselineStep':'success','candidateStep':'success',
                'baseline':{'tests':2,'failures':0,'errors':0,'skipped':0,'files':1},
                'candidate':{'tests':2,'failures':0,'errors':0,'skipped':0,'files':1}},
       'security':{'status':'NOT_CHECKED'}},
     'sandbox':{
       'source':audit.SOURCE,'sourceCommit':audit.SOURCE_SHA,
       'verdict':'OFFLINE_CONSTRAINED_REPLAY_PASS','exitCode':0,'network':'none',
       'rootFilesystemReadOnly':True,'capabilitiesDropped':'ALL','noNewPrivileges':True,
       'nonRoot':True,'trustedPublicCommitOnly':True,'untrustedCustomerCodeAllowed':False,
       'imageId':'sha256:'+'a'*64},
     'receipt':{
       'source':audit.SOURCE,'sourceCommit':audit.SOURCE_SHA,'coordinate':audit.COORDINATE,
       'from':audit.BEFORE,'to':audit.AFTER,'automaticallyAppliedToCustomerRepository':False}}


class EvidenceAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.source=self.root/'source';self.source.mkdir()
        self.ctx=audit.context('push',HEAD,'42','1')
        self.data=default_data()
        self.make_files()

    def make_files(self):
        for name, value in [
          ('artifacts/remediation-validation.json',self.data['report']),
          ('artifacts/sandbox-validation.json',self.data['sandbox']),
          ('artifacts/patch-receipt.json',self.data['receipt'])]:
            write(self.source/name,json.dumps(value))
        write(self.source/'artifacts/candidate-pom.patch',
              'diff --git a/pom.xml b/pom.xml\n--- a/pom.xml\n+++ b/pom.xml\n'
              '-    <webjars-bootstrap.version>5.3.8</webjars-bootstrap.version>\n'
              '+    <webjars-bootstrap.version>5.3.9</webjars-bootstrap.version>\n')
        for label,version in [('baseline',audit.BEFORE),('candidate',audit.AFTER)]:
            write(self.source/f'petclinic-{label}/target/bom.json',json.dumps({
                'bomFormat':'CycloneDX','specVersion':'1.6',
                'components':[{'group':'org.webjars.npm','name':'bootstrap','version':version}]}))
            write(self.source/f'petclinic-{label}/target/surefire-reports/TEST-Demo.xml',
                '<testsuite tests="2" failures="0" errors="0" skipped="0"/>')

    def sealed(self):
        bundle=self.root/'bundle'
        sha=audit.seal(self.source,bundle,self.ctx)
        return bundle,sha

    def test_valid_evidence_passes(self):
        bundle,sha=self.sealed()
        receipt=self.root/'verification.json'
        self.assertEqual(audit.verify(bundle,sha,self.ctx,receipt),0)
        r=json.loads(receipt.read_text())
        self.assertEqual(r['verdict'],'INDEPENDENT_EVIDENCE_CHECK_PASS')
        self.assertFalse(r['clientCodeApproved'])
        self.assertFalse(r['runtimeNetworkPhysicallyDisabled'])

    def test_tampering_artifact_bytes_fails_closed(self):
        bundle,sha=self.sealed()
        path=bundle/'artifacts/remediation-validation.json'
        path.write_text(path.read_text().replace('"PASS"','"FAIL"'))
        self.assertEqual(audit.verify(bundle,sha,self.ctx,self.root/'result.json'),1)

    def test_recomputed_manifest_still_rejected_when_prior_job_sha_mismatches(self):
        bundle,sha=self.sealed()
        manifest=json.loads((bundle/'manifest.json').read_text())
        manifest['context']['sourceCommit']='f'*40
        (bundle/'manifest.json').write_bytes(audit.canonical_json(manifest))
        self.assertEqual(audit.verify(bundle,sha,self.ctx,self.root/'result.json'),1)

    def test_missing_and_unlisted_files_rejected(self):
        bundle,sha=self.sealed()
        (bundle/'artifacts/patch-receipt.json').unlink()
        self.assertEqual(audit.verify(bundle,sha,self.ctx,self.root/'result.json'),1)
        bundle,sha=self.sealed_after_delete()
        write(bundle/'hidden-credentials.txt','must never appear')
        self.assertEqual(audit.verify(bundle,sha,self.ctx,self.root/'result2.json'),1)

    def sealed_after_delete(self):
        # Second, valid bundle path for mutation checks.
        bundle=self.root/'bundle2'
        return bundle,audit.seal(self.source,bundle,self.ctx)

    def test_unknown_project_or_version_rejected(self):
        self.data['report']['source']='private-customer/repository'
        self.make_files()
        with self.assertRaisesRegex(ValueError,'pinned PetClinic'):
            audit.seal(self.source,self.root/'bundle',self.ctx)
        self.data=default_data()
        self.data['report']['inventory']['changedCoordinates'][0]['after']=['9.9.9']
        self.make_files()
        with self.assertRaisesRegex(ValueError,'unexpected dependency'):
            audit.seal(self.source,self.root/'bundle2',self.ctx)

    def test_forged_test_summary_and_sandbox_pass_rejected(self):
        self.data['report']['tests']['candidate']['tests']=3
        self.make_files()
        with self.assertRaisesRegex(ValueError,'counts disagree'):
            audit.seal(self.source,self.root/'bundle',self.ctx)
        self.data=default_data()
        self.data['sandbox']['network']='bridge'
        self.make_files()
        with self.assertRaisesRegex(ValueError,'containment flags'):
            audit.seal(self.source,self.root/'bundle2',self.ctx)

    def test_manual_requires_exact_acknowledgement(self):
        with self.assertRaisesRegex(ValueError,'acknowledgement'):
            audit.context('workflow_dispatch',HEAD,'42','1','I understand')
        ctx=audit.context('workflow_dispatch',HEAD,'42','1',audit.ACKNOWLEDGEMENT)
        self.assertTrue(ctx['manualAcknowledgement'])
        with self.assertRaises(ValueError):
            audit.context('pull_request',HEAD,'42','1')

    def test_symlinks_and_oversized_files_rejected(self):
        p=self.source/'petclinic-baseline/target/bom.json'
        external=self.root/'outer.json';external.write_text(p.read_text())
        p.unlink();p.symlink_to(external)
        with self.assertRaisesRegex(ValueError,'symlinked'):
            audit.seal(self.source,self.root/'bundle',self.ctx)
        p.unlink();write(p,'x'*(audit.MAX_FILE_SIZE+1))
        with self.assertRaises(ValueError):
            audit.seal(self.source,self.root/'bundle2',self.ctx)

    def test_patch_not_single_property_change_rejected(self):
        write(self.source/'artifacts/candidate-pom.patch',
              'diff --git a/pom.xml b/pom.xml\n--- a/pom.xml\n+++ b/pom.xml\n'
              '-    <webjars-bootstrap.version>5.3.8</webjars-bootstrap.version>\n'
              '+    <webjars-bootstrap.version>5.3.9</webjars-bootstrap.version>\n'
              '+    <unapproved.version>999</unapproved.version>\n')
        with self.assertRaisesRegex(ValueError,'single allowlisted'):
            audit.seal(self.source,self.root/'bundle',self.ctx)

    def test_status_is_not_risk_or_client_clearance(self):
        bundle,sha=self.sealed()
        audit.verify(bundle,sha,self.ctx,self.root/'receipt.json')
        record=json.loads((self.root/'receipt.json').read_text())
        self.assertNotIn('safeForProduction',record)
        self.assertFalse(record['clientCodeApproved'])

if __name__=='__main__':unittest.main()