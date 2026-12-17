#!/usr/bin/env python3
"""V0.9: independent, fail-closed, stdlib-only verification of the pinned public PetClinic CI evidence.

This never executes project code, Maven, Docker or arbitrary commands. It is not a
signature/attestation service and does not authorize running customer repositories.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import xml.etree.ElementTree as ET

SOURCE = 'spring-projects/spring-petclinic'
SOURCE_SHA = '9a5d50cf5343558e12b528f7299af8698fb753fc'
COORDINATE = 'org.webjars.npm:bootstrap'
BEFORE, AFTER = '5.3.8', '5.3.9'
ACKNOWLEDGEMENT = 'APPROVE_PINNED_PUBLIC_PETCLINIC'
MAX_FILE_SIZE = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_EVIDENCE_FILES = 32
REQUIRED = (
    'artifacts/remediation-validation.json',
    'artifacts/sandbox-validation.json',
    'artifacts/patch-receipt.json',
    'artifacts/candidate-pom.patch',
    'petclinic-baseline/target/bom.json',
    'petclinic-candidate/target/bom.json',
)
TEST_GLOBS = (
    'petclinic-baseline/target/surefire-reports/TEST-*.xml',
    'petclinic-candidate/target/surefire-reports/TEST-*.xml',
)
AUDIT_VERSION = '0.9'


def canonical_json(data: object) -> bytes:
    return (json.dumps(data, sort_keys=True, ensure_ascii=False,
                       separators=(',', ':')) + '\n').encode('utf-8')


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def regular_file(path: Path) -> bool:
    return path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_FILE_SIZE


def context(event: str, head_sha: str, run_id: str, attempt: str, acknowledgement: str = '') -> dict:
    if event not in ('push', 'workflow_dispatch'):
        raise ValueError('Only a trusted push or a manual dispatch is permitted for pinned PetClinic')
    if event == 'workflow_dispatch' and acknowledgement != ACKNOWLEDGEMENT:
        raise ValueError('Manual dispatch requires explicit PetClinic-only acknowledgement')
    if not re.fullmatch('[a-f0-9]{40}', head_sha):
        raise ValueError('Full GitHub source commit SHA required')
    if not run_id.isascii() or not run_id.isdecimal() or int(run_id) <= 0:
        raise ValueError('Invalid GitHub run id')
    if not attempt.isascii() or not attempt.isdecimal() or int(attempt) <= 0:
        raise ValueError('Invalid GitHub run attempt')
    return {'event': event, 'workflowHeadSha': head_sha, 'runId': run_id,
            'runAttempt': attempt, 'scope': 'PINNED_PUBLIC_PETCLINIC_ONLY',
            'manualAcknowledgement': event == 'workflow_dispatch',
            'sourceCommit': SOURCE_SHA}


def expected_files(base: Path) -> list[str]:
    paths = list(REQUIRED)
    for glob in TEST_GLOBS:
        matches = sorted(base.glob(glob))
        if not (1 <= len(matches) <= 12):
            raise ValueError('Missing or excessive Surefire evidence for ' + glob)
        paths.extend(p.relative_to(base).as_posix() for p in matches)
    if len(paths) > MAX_EVIDENCE_FILES:
        raise ValueError('Excessive evidence file count')
    return sorted(paths)


def selected_files(bundle: Path) -> list[str]:
    return sorted(p.relative_to(bundle).as_posix() for p in bundle.rglob('*') if p.is_file() or p.is_symlink())


def verify_payload(bundle: Path, manifest: dict, expected_manifest_sha: str, expected_context: dict) -> dict:
    manifest_path = bundle / 'manifest.json'
    if not regular_file(manifest_path):
        raise ValueError('Invalid or missing evidence manifest')
    contents = manifest_path.read_bytes()
    if digest(contents) != expected_manifest_sha:
        raise ValueError('Manifest SHA256 does not match trusted prior-job output')
    if canonical_json(manifest) != contents:
        raise ValueError('Manifest must use canonical JSON')
    if manifest.get('schemaVersion') != AUDIT_VERSION or manifest.get('context') != expected_context:
        raise ValueError('Audit context and pinned-source policy mismatch')
    records = manifest.get('files')
    if not isinstance(records, list) or not (len(REQUIRED) + 2 <= len(records) <= MAX_EVIDENCE_FILES):
        raise ValueError('Invalid evidence file list')
    paths = [record.get('path') for record in records if isinstance(record, dict)]
    if len(paths) != len(records) or len(set(paths)) != len(paths):
        raise ValueError('Duplicate or malformed evidence path list')
    if paths != sorted(paths):
        raise ValueError('Evidence paths must be sorted')
    if not set(REQUIRED).issubset(paths):
        raise ValueError('Required evidence file absent')
    if paths != expected_files(bundle):
        raise ValueError('Unexpected or missing Surefire artifact')
    if selected_files(bundle) != sorted(paths + ['manifest.json']):
        raise ValueError('Unexpected files or symlinks in evidence bundle')
    total = 0
    for record in records:
        rel = record['path']
        if not isinstance(rel, str) or rel.startswith('/') or '..' in Path(rel).parts or '\\' in rel:
            raise ValueError('Unsafe evidence path')
        file_path = bundle / rel
        if not regular_file(file_path):
            raise ValueError('Evidence is missing, oversized or a symlink: ' + rel)
        content = file_path.read_bytes()
        total += len(content)
        if record.get('size') != len(content) or record.get('sha256') != digest(content):
            raise ValueError('Evidence checksum mismatch: ' + rel)
    if total > MAX_TOTAL_BYTES:
        raise ValueError('Evidence exceeds total byte budget')

    report = load_json(bundle / REQUIRED[0]); sandbox = load_json(bundle / REQUIRED[1]); receipt = load_json(bundle / REQUIRED[2])
    if report.get('source') != SOURCE or report.get('sourceCommit') != SOURCE_SHA:
        raise ValueError('Report source is not pinned PetClinic')
    if report.get('buildAndInventoryGate') != 'PASS' or report.get('issues') != [] or report.get('automaticPatchOrPullRequest') is not False:
        raise ValueError('Build/inventory gate not valid')
    inv = report.get('inventory')
    allowed = [{'coordinate': COORDINATE, 'before': [BEFORE], 'after': [AFTER]}]
    if not isinstance(inv, dict) or inv.get('changedCoordinates') != allowed or inv.get('changedCount') != 1 or inv.get('truncated') is not False:
        raise ValueError('Inventory contains unexpected dependency mutations')
    patch = report.get('patch')
    if not isinstance(patch, dict) or any(patch.get(k) != v for k, v in
        [('coordinate', COORDINATE),('property', 'webjars-bootstrap.version'),('from', BEFORE),('to', AFTER),('customerRepositoryModified', False)]):
        raise ValueError('Invalid patch evidence')
    tests = report.get('tests')
    if not isinstance(tests, dict) or tests.get('baselineStep') != 'success' or tests.get('candidateStep') != 'success':
        raise ValueError('Maven test steps are not successful')
    for label in ('baseline', 'candidate'):
        info = tests.get(label)
        if not isinstance(info, dict) or info.get('tests', 0) < 1 or info.get('failures') != 0 or info.get('errors') != 0 or info.get('files', 0) < 1:
            raise ValueError('Maven test evidence incomplete: ' + label)
        test_files = sorted((bundle / ('petclinic-' + label) / 'target' / 'surefire-reports').glob('TEST-*.xml'))
        counts = {'tests': 0, 'failures': 0, 'errors': 0, 'skipped': 0, 'files': 0}
        for p in test_files:
            head = p.read_bytes()[:4096].upper()
            if b'<!DOCTYPE' in head or b'<!ENTITY' in head:
                raise ValueError('XML entity declarations are forbidden')
            root = ET.parse(p).getroot()
            suites = [root] if root.tag == 'testsuite' else list(root.findall('testsuite'))
            for node in suites:
                for field in ('tests', 'failures', 'errors', 'skipped'):
                    counts[field] += int(node.get(field, '0'))
            counts['files'] += 1
        if any(counts[field] != info.get(field) for field in counts):
            raise ValueError('Surefire XML and report counts disagree: ' + label)
    if sandbox.get('source') != SOURCE or sandbox.get('sourceCommit') != SOURCE_SHA:
        raise ValueError('Sandbox run provenance mismatch')
    if any(sandbox.get(field) != required for field, required in {
        'verdict':'OFFLINE_CONSTRAINED_REPLAY_PASS', 'exitCode':0,
        'network':'none', 'rootFilesystemReadOnly':True, 'capabilitiesDropped':'ALL',
        'noNewPrivileges':True, 'nonRoot':True,
        'trustedPublicCommitOnly':True, 'untrustedCustomerCodeAllowed':False}.items()):
        raise ValueError('Sandbox report lacks required containment flags')
    image_id = sandbox.get('imageId', '')
    if not isinstance(image_id, str) or not re.fullmatch('sha256:[a-f0-9]{64}', image_id):
        raise ValueError('Sandbox image ID is not immutable for this run')
    if receipt.get('source') != SOURCE or receipt.get('sourceCommit') != SOURCE_SHA or receipt.get('coordinate') != COORDINATE:
        raise ValueError('Patch receipt provenance mismatch')
    if receipt.get('from') != BEFORE or receipt.get('to') != AFTER or receipt.get('automaticallyAppliedToCustomerRepository') is not False:
        raise ValueError('Unauthorized patch receipt')
    patch_text=(bundle / REQUIRED[3]).read_text(encoding='utf-8')
    removed=[line for line in patch_text.splitlines() if line.startswith('-') and not line.startswith('---')]
    added=[line for line in patch_text.splitlines() if line.startswith('+') and not line.startswith('+++')]
    if (len(removed) != 1 or len(added) != 1 or
        removed[0].strip() != '-    <webjars-bootstrap.version>5.3.8</webjars-bootstrap.version>' or
        added[0].strip() != '+    <webjars-bootstrap.version>5.3.9</webjars-bootstrap.version>' or
        'diff --git a/pom.xml b/pom.xml' not in patch_text):
        raise ValueError('Patch is not a single allowlisted dependency edit')
    for label, required_version in (('baseline', BEFORE), ('candidate', AFTER)):
        bom = load_json(bundle / ('petclinic-' + label) / 'target' / 'bom.json')
        packages = [item.get('version') for item in bom.get('components', [])
                    if isinstance(item, dict) and (item.get('group'),item.get('name')) == ('org.webjars.npm', 'bootstrap')]
        if packages != [required_version]:
            raise ValueError('SBOM does not contain expected pinned Bootstrap version: ' + label)
    return {'verdict': 'INDEPENDENT_EVIDENCE_CHECK_PASS',
            'schemaVersion':AUDIT_VERSION,'workflowHeadSha': expected_context['workflowHeadSha'],
            'runId':expected_context['runId'], 'runAttempt':expected_context['runAttempt'],
            'sourceCommit':SOURCE_SHA,'manifestSha256':expected_manifest_sha,
            'fileCount':len(paths),'bytesChecked':total,
            'meaning':'Independent hash, report, XML and policy checks; not a security certification or signature',
            'clientCodeApproved':False, 'runtimeNetworkPhysicallyDisabled':False}


def load_json(path: Path) -> dict:
    if not regular_file(path):
        raise ValueError('JSON missing or oversized: ' + str(path))
    value = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(value, dict):
        raise ValueError('Expected JSON object')
    return value


def seal(source: Path, output: Path, ctx: dict, github_output: Path | None = None) -> str:
    if output.exists():
        raise ValueError('Refusing to overwrite an existing evidence bundle')
    names = expected_files(source)
    output.mkdir(parents=True, exist_ok=False)
    records = []
    total = 0
    for rel in names:
        src = source / rel
        if not regular_file(src):
            raise ValueError('Missing, oversized or symlinked source: ' + rel)
        data = src.read_bytes()
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise ValueError('Evidence exceeds total size budget')
        dst = output / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        records.append({'path':rel, 'size':len(data), 'sha256':digest(data)})
    manifest = {'schemaVersion':AUDIT_VERSION, 'context':ctx,'files':records}
    manifest_bytes=canonical_json(manifest)
    (output / 'manifest.json').write_bytes(manifest_bytes)
    sha=digest(manifest_bytes)
    verify_payload(output,manifest,sha,ctx)
    if github_output:
        with github_output.open('a', encoding='utf-8') as stream:
            stream.write('manifest_sha256='+sha+'\n')
    return sha


def verify(bundle: Path, expected_digest: str, ctx: dict, receipt: Path) -> int:
    result={'verdict':'INDEPENDENT_EVIDENCE_CHECK_FAIL','schemaVersion':AUDIT_VERSION,
            'sourceCommit':SOURCE_SHA,'workflowHeadSha':ctx['workflowHeadSha'],
            'clientCodeApproved':False,'runtimeNetworkPhysicallyDisabled':False}
    try:
        if not re.fullmatch('[a-f0-9]{64}', expected_digest):
            raise ValueError('Missing manifest digest from prior CI job')
        manifest = load_json(bundle / 'manifest.json')
        result=verify_payload(bundle, manifest, expected_digest, ctx)
    except (OSError, ValueError, TypeError, KeyError, ET.ParseError, json.JSONDecodeError) as exc:
        result['errorType']=type(exc).__name__
        result['reason']=str(exc)[:200]
    receipt.parent.mkdir(parents=True, exist_ok=True)
    receipt.write_bytes(canonical_json(result))
    print('V0.9 independent verifier:',result['verdict'])
    return 0 if result['verdict']=='INDEPENDENT_EVIDENCE_CHECK_PASS' else 1


def main(argv: list[str] | None = None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    for name in ('seal','verify'):
        item=sub.add_parser(name)
        item.add_argument('--event',required=True)
        item.add_argument('--head-sha',required=True)
        item.add_argument('--run-id',required=True)
        item.add_argument('--attempt',required=True)
        item.add_argument('--acknowledgement',default='')
        if name=='seal':
            item.add_argument('--source',type=Path,required=True)
            item.add_argument('--output',type=Path,required=True)
            item.add_argument('--github-output',type=Path)
        else:
            item.add_argument('--bundle',type=Path,required=True)
            item.add_argument('--expected-sha256',required=True)
            item.add_argument('--receipt',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        ctx=context(args.event,args.head_sha,args.run_id,args.attempt,args.acknowledgement)
        if args.command=='seal':
            print('V0.9 evidence manifest SHA256:',seal(args.source,args.output,ctx,args.github_output));return 0
        return verify(args.bundle,args.expected_sha256,ctx,args.receipt)
    except (OSError,ValueError,TypeError,KeyError,ET.ParseError,json.JSONDecodeError) as exc:
        print('V0.9 evidence policy rejected:',type(exc).__name__,str(exc)[:200],file=sys.stderr)
        return 2

if __name__=='__main__':
    sys.exit(main())