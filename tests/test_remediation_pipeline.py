"""Deterministic tests for the V0.7 no-execution orchestration helper."""
import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import remediation_pipeline as engine

POM = '''<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion><groupId>org.springframework.samples</groupId>
  <artifactId>spring-petclinic</artifactId><version>4.0.0</version>
  <properties><webjars-bootstrap.version>5.3.8</webjars-bootstrap.version></properties>
  <dependencies><dependency><groupId>org.webjars.npm</groupId>
  <artifactId>bootstrap</artifactId><version>${webjars-bootstrap.version}</version>
  </dependency></dependencies>
</project>
'''


def sbom(version):
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.6',
            'components': [{'group': 'org.webjars.npm', 'name': 'bootstrap', 'version': version},
                           {'group': 'example', 'name': 'something-else', 'version': '2.1'}]}


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project = self.root / 'petclinic'
        self.project.mkdir()
        (self.project / 'pom.xml').write_text(POM, encoding='utf-8')

    def report_args(self, baseline='success', candidate='success'):
        for name, version in (('before', '5.3.8'), ('after', '5.3.9')):
            (self.root / (name + '.json')).write_text(json.dumps(sbom(version)))
            out = self.root / name
            out.mkdir(exist_ok=True)
            (out / 'TEST-UnitTests.xml').write_text('<testsuite tests="3" failures="0" errors="0" skipped="0"/>')
        return argparse.Namespace(before_sbom=self.root/'before.json', after_sbom=self.root/'after.json',
                                  before_tests=self.root/'before',after_tests=self.root/'after',
                                  baseline_outcome=baseline,candidate_outcome=candidate,
                                  osv='offline',output=self.root/'report.json')

    def test_patch_allowlisted_property_only(self):
        output = engine.patch_known_petclinic(self.project, self.root/'receipt.json')
        changed = (self.project/'pom.xml').read_text()
        self.assertIn('<webjars-bootstrap.version>5.3.9</webjars-bootstrap.version>',changed)
        self.assertEqual(changed.replace('5.3.9', '5.3.8'),POM)
        self.assertFalse(output['automaticallyAppliedToCustomerRepository'])
        self.assertEqual(json.loads((self.root/'receipt.json').read_text())['from'],'5.3.8')
        with self.assertRaises(ValueError):
            engine.patch_known_petclinic(self.project,self.root/'receipt2.json')

    def test_unapproved_or_ambiguous_pom_rejected(self):
        pom = self.project/'pom.xml'
        pom.write_text(POM.replace('spring-petclinic','another-project'))
        with self.assertRaises(ValueError):
            engine.patch_known_petclinic(self.project,self.root/'receipt.json')
        pom.write_text(POM + '<!-- <webjars-bootstrap.version>5.3.8</webjars-bootstrap.version> -->')
        with self.assertRaises(ValueError):
            engine.patch_known_petclinic(self.project,self.root/'receipt.json')
        pom.write_text(POM.replace('<project ', '<!DOCTYPE foo><project ', 1))
        with self.assertRaises(ValueError):
            engine.patch_known_petclinic(self.project,self.root/'receipt.json')

    def test_symlink_pom_rejected(self):
        pom = self.project/'pom.xml'
        target = self.root/'actual.xml';target.write_text(POM)
        pom.unlink();pom.symlink_to(target)
        with self.assertRaises(ValueError):
            engine.patch_known_petclinic(self.project,self.root/'receipt.json')

    def test_inventory_and_tests_gate(self):
        args=self.report_args()
        result=engine.build_report(args)
        self.assertEqual(result['buildAndInventoryGate'],'PASS')
        self.assertEqual(result['inventory']['changedCount'],1)
        self.assertEqual(result['inventory']['changedCoordinates'][0]['coordinate'],engine.COORDINATE)
        self.assertEqual(result['tests']['candidate']['tests'],3)
        self.assertEqual(result['security']['status'],'NOT_CHECKED')
        self.assertEqual(json.loads(args.output.read_text())['buildAndInventoryGate'],'PASS')

    def test_other_modified_dependency_blocks_gate(self):
        args=self.report_args()
        report=json.loads(args.after_sbom.read_text())
        report['components'][1]['version']='999.0'
        args.after_sbom.write_text(json.dumps(report))
        result=engine.build_report(args)
        self.assertEqual(result['buildAndInventoryGate'], 'FAIL')
        self.assertTrue(any('Unapproved' in x for x in result['issues']))

    def test_test_failure_forces_gate_failure(self):
        args=self.report_args(candidate='failure')
        result=engine.build_report(args)
        self.assertEqual(result['buildAndInventoryGate'],'FAIL')
        self.assertTrue(any('Candidate Maven tests' in s for s in result['issues']))

    def test_mismatch_and_absent_sbom_force_failure(self):
        args=self.report_args()
        args.after_sbom.write_text(json.dumps(sbom('5.3.8')))
        self.assertEqual(engine.build_report(args)['buildAndInventoryGate'],'FAIL')
        args.after_sbom.unlink()
        self.assertEqual(engine.build_report(args)['buildAndInventoryGate'],'FAIL')

    def test_unexecuted_tests_never_marked_pass(self):
        args=self.report_args()
        for path in (args.before_tests).glob('TEST-*.xml'):path.unlink()
        self.assertEqual(engine.build_report(args)['buildAndInventoryGate'],'FAIL')

    def test_online_osv_inconclusive_is_not_security_clearance(self):
        args=self.report_args()
        args.osv='online'
        with patch.object(engine,'query_osv',return_value={'status':'INCONCLUSIVE','reason':'timeout'}):
            result=engine.build_report(args)
        self.assertEqual(result['security']['status'],'INCONCLUSIVE')
        self.assertEqual(result['buildAndInventoryGate'],'PASS')
        self.assertIn('does not prove runtime compatibility',result['notice'])

    def test_oversized_input_rejected(self):
        f=self.root/'oversized.json';f.write_bytes(b' '*(engine.LIMIT+1))
        with self.assertRaises(ValueError):engine.load_json(f)


if __name__ == '__main__':
    unittest.main()