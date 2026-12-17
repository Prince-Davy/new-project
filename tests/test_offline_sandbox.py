"""Stdlib-only safety gates and Docker argument tests for the V0.8 demo."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import offline_sandbox as sb


class OfflineSandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_command_is_offline_without_privileges_or_host_credentials(self):
        image = 'sha256:' + 'a' * 64
        cmd = sb.build_command(image, self.root / 'petclinic-candidate', self.root / 'm2', 1001, 1001)
        self.assertIn('--network=none', cmd)
        self.assertIn('--read-only', cmd)
        self.assertIn('--cap-drop=ALL', cmd)
        self.assertIn('--security-opt=no-new-privileges', cmd)
        self.assertIn('--pids-limit=256', cmd)
        self.assertIn('--memory=2g', cmd)
        self.assertIn('--cpus=2', cmd)
        self.assertIn('-o', cmd)
        self.assertNotIn('--privileged', cmd)
        self.assertNotIn('/var/run/docker.sock', ' '.join(cmd))
        self.assertNotIn('GITHUB_TOKEN', ' '.join(cmd))
        self.assertEqual(cmd[-1], 'test')

    def test_refuse_mutable_tag_and_root(self):
        with self.assertRaises(ValueError):
            sb.build_command(sb.IMAGE_TAG, self.root, self.root, 1001, 1001)
        with self.assertRaises(ValueError):
            sb.build_command('sha256:' + 'a' * 64, self.root, self.root, 0, 1001)

    def test_gate_requires_exact_security_metadata(self):
        evidence = self.root / 'sandbox.json'
        pass_report = {'verdict':'OFFLINE_CONSTRAINED_REPLAY_PASS',
                       'trustedPublicCommitOnly':True, 'network':'none',
                       'imageId':'sha256:'+'1'*64}
        evidence.write_text(json.dumps(pass_report))
        self.assertTrue(sb.verify_report(evidence))
        for field, value in [('verdict','INCONCLUSIVE'), ('network','bridge'),
                             ('trustedPublicCommitOnly',False), ('imageId','mutable:tag')]:
            wrong = dict(pass_report); wrong[field] = value
            evidence.write_text(json.dumps(wrong))
            self.assertFalse(sb.verify_report(evidence))
        evidence.write_text('{}')
        self.assertFalse(sb.verify_report(evidence))

    def test_reject_workspace_without_pinned_source(self):
        workspace=self.root/'workspace'; workspace.mkdir()
        cache=self.root/'.m2'/'repository'; cache.mkdir(parents=True)
        with self.assertRaises(ValueError):
            sb.check_workspace(workspace,self.root)
        fake=workspace/'petclinic-candidate';fake.mkdir()
        (fake/'pom.xml').write_text('<webjars-bootstrap.version>5.3.9</webjars-bootstrap.version>')
        with patch.object(sb.subprocess,'run',return_value=type('P',(),{'stdout':'other-sha\n'})()):
            with self.assertRaisesRegex(ValueError,'pinned'):
                sb.check_workspace(workspace,self.root)

    def test_reject_symlinked_source_or_cache(self):
        workspace=self.root/'w';workspace.mkdir()
        external=self.root/'other';external.mkdir()
        (workspace/'petclinic-candidate').symlink_to(external, target_is_directory=True)
        cache=self.root/'.m2'/'repository';cache.mkdir(parents=True)
        with self.assertRaises(ValueError):
            sb.check_workspace(workspace,self.root)
        (workspace/'petclinic-candidate').unlink()
        (workspace/'petclinic-candidate').mkdir()
        (workspace/'petclinic-candidate'/'pom.xml').write_text('pom')
        cache.rmdir();cache.symlink_to(external,target_is_directory=True)
        with self.assertRaises(ValueError):
            sb.check_workspace(workspace,self.root)

    def test_refuse_non_github_execution_and_emit_inconclusive_receipt(self):
        evidence=self.root/'artifacts'/'result.json'
        with patch.dict(os.environ,{},clear=True):
            code=sb.run(evidence,self.root/'artifacts'/'build.log')
        self.assertEqual(code,1)
        self.assertEqual(json.loads(evidence.read_text())['verdict'],'INCONCLUSIVE')


if __name__ == '__main__':
    unittest.main()