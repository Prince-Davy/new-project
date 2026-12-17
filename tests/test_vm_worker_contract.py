import json
from pathlib import Path
import sys
import tempfile
import unittest
import hashlib

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import vm_worker_contract as c

class VMWorkerContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'contract.json'
        self.ctx=c.context('push',c.REPO,'a'*40,'123456','prince-davy')
    def seal(self):
        self.path.write_bytes(c.canonical(c.admitted(self.ctx)))
        return hashlib.sha256(self.path.read_bytes()).hexdigest()
    def test_exact_pinned_source_only(self):
        obj=c.admitted(self.ctx)
        self.assertEqual(obj['sourceCommit'],c.SOURCE_SHA)
        self.assertFalse(obj['arbitraryRepositoriesAllowed'])
        self.assertFalse(obj['independentHumanApprovalConfigured'])
    def test_digest_round_trip(self):
        result=c.verify(self.path,self.seal(),self.ctx)
        self.assertEqual(result['status'],'PUBLIC_VM_ADMISSION_VERIFIED')
    def test_reject_modified_receipt(self):
        sha=self.seal();self.path.write_bytes(self.path.read_bytes().replace(b'PUBLIC_DEMO',b'CLIENT_CODE'))
        with self.assertRaises(ValueError):c.verify(self.path,sha,self.ctx)
    def test_reject_forged_contract_even_when_self_hashed(self):
        self.seal();data=json.loads(self.path.read_text());data['arbitraryRepositoriesAllowed']=True
        self.path.write_bytes(c.canonical(data));sha=hashlib.sha256(self.path.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):c.verify(self.path,sha,self.ctx)
    def test_reject_other_actor_and_run(self):
        sha=self.seal()
        for field,value in [('workflowActor','someoneelse'),('workflowRunId','999')]:
            fake=dict(self.ctx);fake[field]=value
            with self.assertRaises(ValueError):c.verify(self.path,sha,fake)
    def test_reject_nonpublic_repo(self):
        with self.assertRaises(ValueError):c.context('push','unknown/private','a'*40,'12','tester')
    def test_reject_unsafe_manual_request(self):
        with self.assertRaises(ValueError):c.context('workflow_dispatch',c.REPO,'a'*40,'12','tester')
        self.assertEqual(c.context('workflow_dispatch',c.REPO,'a'*40,'12','tester',c.ACK)['event'],'workflow_dispatch')
    def test_reject_invalid_run_and_commit(self):
        for sha,run in [('short','123'),('a'*40,'invalid'),('a'*40,'-1')]:
            with self.assertRaises(ValueError):c.context('push',c.REPO,sha,run,'tester')
    def test_reject_symlink_receipt(self):
        self.seal();link=self.path.with_name('symlink.json');link.symlink_to(self.path)
        with self.assertRaises(ValueError):c.verify(link,hashlib.sha256(self.path.read_bytes()).hexdigest(),self.ctx)

if __name__=='__main__':unittest.main()