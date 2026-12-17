#!/usr/bin/env python3
"""LegacyGuard V0.7: pinned PetClinic proof of concept; never executes a build.

The GitHub workflow (not this script) executes Maven only on a trusted pinned public
source inside an ephemeral GitHub-hosted runner with read-only repository access.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

SOURCE_SHA = '9a5d50cf5343558e12b528f7299af8698fb753fc'
COORDINATE = 'org.webjars.npm:bootstrap'
PROPERTY = 'webjars-bootstrap.version'
BEFORE_VERSION = '5.3.8'
AFTER_VERSION = '5.3.9'
LIMIT = 2 * 1024 * 1024
OSV_ENDPOINT = 'https://api.osv.dev/v1/querybatch'


def load_json(path: Path) -> dict:
    if path.stat().st_size > LIMIT:
        raise ValueError('JSON input exceeds 2 MiB')
    obj = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(obj, dict):
        raise ValueError('JSON root must be an object')
    return obj


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def patch_known_petclinic(project: Path, receipt: Path) -> dict:
    """Change exactly one property, rejecting unknown projects, files or values."""
    project = project.resolve(strict=True)
    pom = project / 'pom.xml'
    if pom.is_symlink() or not pom.is_file() or pom.stat().st_size > LIMIT:
        raise ValueError('Expected a regular, bounded pom.xml (no symlinks)')
    original = pom.read_text(encoding='utf-8')
    if '<!DOCTYPE' in original.upper() or '<!ENTITY' in original.upper():
        raise ValueError('XML entities/DTD are not supported')
    root = ET.fromstring(original)
    ns = {'m': 'http://maven.apache.org/POM/4.0.0'}
    if root.findtext('m:groupId', namespaces=ns) != 'org.springframework.samples' or root.findtext('m:artifactId', namespaces=ns) != 'spring-petclinic':
        raise ValueError('Only the pinned Spring PetClinic project is allowed')
    if root.findtext('m:properties/m:webjars-bootstrap.version', namespaces=ns) != BEFORE_VERSION:
        raise ValueError('Unexpected original bootstrap property')
    if not any(d.findtext('m:groupId', namespaces=ns) == 'org.webjars.npm' and d.findtext('m:artifactId', namespaces=ns) == 'bootstrap'
               for d in root.findall('m:dependencies/m:dependency', namespaces=ns)):
        raise ValueError('Bootstrap dependency not declared')
    regex = re.compile(r'(<webjars-bootstrap\.version>)([^<]*)(</webjars-bootstrap\.version>)')
    matches = list(regex.finditer(original))
    if len(matches) != 1 or matches[0].group(2) != BEFORE_VERSION:
        raise ValueError('Cannot safely locate a single expected property')
    updated = regex.sub(lambda m: m.group(1) + AFTER_VERSION + m.group(3), original, count=1)
    if updated == original:
        raise ValueError('No patch produced')
    pom.write_text(updated, encoding='utf-8')
    result = {'source': 'spring-projects/spring-petclinic', 'sourceCommit': SOURCE_SHA,
              'coordinate': COORDINATE, 'property': PROPERTY, 'from': BEFORE_VERSION,
              'to': AFTER_VERSION, 'scope': 'temporary GitHub runner workspace',
              'automaticallyAppliedToCustomerRepository': False,
              'claim': 'Controlled dependency upgrade test, not a confirmed CVE fix'}
    write_json(receipt, result)
    return result


def inventory(path: Path) -> dict[str, set[str]]:
    doc = load_json(path)
    if doc.get('bomFormat') != 'CycloneDX' or not str(doc.get('specVersion', '')).startswith('1.'):
        raise ValueError('Expected CycloneDX 1.x JSON')
    result: dict[str, set[str]] = {}
    entries = doc.get('components', [])
    if not isinstance(entries, list) or len(entries) > 10_000:
        raise ValueError('Component inventory missing or too large')
    for component in entries:
        if not isinstance(component, dict):
            continue
        group, name, version = (component.get(field) for field in ('group', 'name', 'version'))
        if isinstance(group, str) and isinstance(name, str) and isinstance(version, str) and group and name and version:
            result.setdefault(group + ':' + name, set()).add(version)
    return result


def test_counts(test_dir: Path) -> dict:
    tests = failures = errors = skipped = files = 0
    if test_dir.is_dir():
        for path in test_dir.glob('TEST-*.xml'):
            if path.stat().st_size > LIMIT:
                raise ValueError('Oversized test result XML')
            head = path.read_bytes()[:4096].upper()
            if b'<!DOCTYPE' in head or b'<!ENTITY' in head:
                raise ValueError('Test result XML cannot contain DTD or entities')
            root = ET.parse(path).getroot()
            # Maven Surefire emits testsuite as the root, sometimes a testsuites wrapper.
            suites = [root] if root.tag == 'testsuite' else root.findall('testsuite')
            for suite in suites:
                tests += int(suite.get('tests', 0))
                failures += int(suite.get('failures', 0))
                errors += int(suite.get('errors', 0))
                skipped += int(suite.get('skipped', 0))
            files += 1
    return {'tests': tests, 'failures': failures, 'errors': errors, 'skipped': skipped, 'files': files}


def query_osv() -> dict:
    """Only share the chosen public Maven coordinate and two versions, never files."""
    payload = {'queries': [{'package': {'ecosystem': 'Maven', 'name': COORDINATE}, 'version': version}
                           for version in (BEFORE_VERSION, AFTER_VERSION)]}
    body = json.dumps(payload).encode('utf-8')
    request = urllib.request.Request(OSV_ENDPOINT, data=body, method='POST',
                                     headers={'Content-Type': 'application/json', 'Accept': 'application/json',
                                              'User-Agent': 'LegacyGuard-Validation/0.7'})
    try:
        with urllib.request.urlopen(request, timeout=12) as response:
            raw = response.read(500_001)
            if response.status != 200 or len(raw) > 500_000:
                raise ValueError('OSV HTTP error or oversized response')
            data = json.loads(raw)
        results = data.get('results', [])
        if not isinstance(results, list) or len(results) != 2 or any('next_page_token' in r for r in results):
            raise ValueError('OSV response incomplete or paginated')
        before = sorted({v['id'] for v in results[0].get('vulns', []) if isinstance(v, dict) and isinstance(v.get('id'), str)})
        after = sorted({v['id'] for v in results[1].get('vulns', []) if isinstance(v, dict) and isinstance(v.get('id'), str)})
        return {'status': 'CHECKED_COORDINATE_ONLY', 'beforeAdvisories': before, 'afterAdvisories': after,
                'noLongerMatched': sorted(set(before) - set(after)), 'newMatches': sorted(set(after) - set(before)),
                'notice': 'OSV only checked this Maven package and these two versions. Zero matches is not proof of security.'}
    except (OSError, ValueError, json.JSONDecodeError, KeyError, TypeError) as exc:
        return {'status': 'INCONCLUSIVE', 'reason': type(exc).__name__,
                'notice': 'OSV unavailable or incomplete. No security conclusion possible.'}


def build_report(args: argparse.Namespace) -> dict:
    issues: list[str] = []
    before: dict[str, set[str]] = {}
    after: dict[str, set[str]] = {}
    for label, path in (('before', args.before_sbom), ('after', args.after_sbom)):
        try:
            value = inventory(path)
            if label == 'before': before = value
            else: after = value
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            issues.append(label + ' SBOM unavailable or invalid (' + type(exc).__name__ + ')')
    original = sorted(before.get(COORDINATE, set()))
    candidate = sorted(after.get(COORDINATE, set()))
    if original != [BEFORE_VERSION]:
        issues.append('Baseline inventory does not contain only expected bootstrap ' + BEFORE_VERSION)
    if candidate != [AFTER_VERSION]:
        issues.append('Candidate inventory does not contain only expected bootstrap ' + AFTER_VERSION)
    test_before = test_counts(args.before_tests)
    test_after = test_counts(args.after_tests)
    if args.baseline_outcome != 'success' or test_before['tests'] <= 0 or test_before['errors'] or test_before['failures']:
        issues.append('Baseline Maven tests missing, failed or not run successfully')
    if args.candidate_outcome != 'success' or test_after['tests'] <= 0 or test_after['errors'] or test_after['failures']:
        issues.append('Candidate Maven tests missing, failed or not run successfully')
    # Compare coordinates by exact versions, not a vulnerability or binary-compatibility assessment.
    changed = []
    for name in sorted(set(before) | set(after)):
        if before.get(name, set()) != after.get(name, set()):
            changed.append({'coordinate': name, 'before': sorted(before.get(name, set())),
                            'after': sorted(after.get(name, set()))})
    # A passing build alone is insufficient if unrelated package versions drift.
    expected_change = [{'coordinate': COORDINATE, 'before': [BEFORE_VERSION],
                        'after': [AFTER_VERSION]}]
    if changed != expected_change:
        issues.append('Unapproved additional or missing component changes in SBOM comparison')
    report = {
        'schemaVersion': '0.8', 'source': 'spring-projects/spring-petclinic', 'sourceCommit': SOURCE_SHA,
        'scope': 'pinned public PetClinic checkout, GitHub-hosted ephemeral runner',
        'patch': {'coordinate': COORDINATE, 'property': PROPERTY, 'from': BEFORE_VERSION, 'to': AFTER_VERSION,
                  'customerRepositoryModified': False},
        'tests': {'baseline': test_before, 'candidate': test_after,
                  'baselineStep': args.baseline_outcome, 'candidateStep': args.candidate_outcome},
        'inventory': {'baselineComponents': len(before), 'candidateComponents': len(after),
                      'changedCoordinates': changed[:100], 'changedCount': len(changed),
                      'truncated': len(changed) > 100},
        'security': query_osv() if args.osv == 'online' else {'status': 'NOT_CHECKED', 'notice': 'Online OSV check explicitly disabled'},
        'buildAndInventoryGate': 'PASS' if not issues else 'FAIL',
        'issues': issues,
        'notice': 'Build and test success does not prove runtime compatibility, risk reduction, or remediation of CVEs.',
        'automaticPatchOrPullRequest': False,
    }
    write_json(args.output, report)
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    patch = sub.add_parser('patch-demo', help='Patch only pinned PetClinic bootstrap 5.3.8 -> 5.3.9')
    patch.add_argument('--project', type=Path, required=True)
    patch.add_argument('--receipt', type=Path, required=True)
    report = sub.add_parser('report', help='Compare two locally generated CycloneDX inventories and test results')
    report.add_argument('--before-sbom', type=Path, required=True)
    report.add_argument('--after-sbom', type=Path, required=True)
    report.add_argument('--before-tests', type=Path, required=True)
    report.add_argument('--after-tests', type=Path, required=True)
    report.add_argument('--baseline-outcome', choices=('success', 'failure', 'skipped'), required=True)
    report.add_argument('--candidate-outcome', choices=('success', 'failure', 'skipped'), required=True)
    report.add_argument('--osv', choices=('online', 'offline'), default='offline')
    report.add_argument('--output', type=Path, required=True)
    gate = sub.add_parser('gate', help='Fail if builds/tests or inventory are not validated')
    gate.add_argument('--report', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'patch-demo':
            result = patch_known_petclinic(args.project, args.receipt)
            print('Prepared isolated candidate:', result['coordinate'], result['from'], '->', result['to'])
            return 0
        if args.command == 'report':
            result = build_report(args)
            print('Build+inventory gate:', result['buildAndInventoryGate'])
            print('OSV:', result['security']['status'])
            return 0  # Always save audit artifact; gate command decides job status afterwards.
        if args.command == 'gate':
            value = load_json(args.report)
            ok = value.get('buildAndInventoryGate') == 'PASS'
            print('PASS' if ok else 'FAIL', '-', value.get('issues', []))
            return 0 if ok else 1
    except (OSError, ValueError, ET.ParseError) as exc:
        print('ERROR:', type(exc).__name__, str(exc), file=sys.stderr)
        return 2
    return 2


if __name__ == '__main__':
    sys.exit(main())