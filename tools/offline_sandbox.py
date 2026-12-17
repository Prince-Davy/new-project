#!/usr/bin/env python3
"""LegacyGuard V0.8: limited offline Docker replay for pinned public PetClinic only.

This is defense in depth on a trusted public commit, NOT a secure multi-tenant
VM boundary and NOT suitable for untrusted/customer code.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

SOURCE_SHA = '9a5d50cf5343558e12b528f7299af8698fb753fc'
IMAGE_TAG = 'maven:3.10.2-eclipse-temurin-21-noble'
PROJECT_NAME = 'petclinic-candidate'
TEST_NAMES = 'ValidatorTests,PetTypeFormatterTests,VetTests'
MAX_SECONDS = 180


def within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


def check_workspace(workspace: Path, home: Path) -> tuple[Path, Path]:
    """Never accept arbitrary host mounts, secrets, or writable source paths."""
    workspace = workspace.resolve(strict=True)
    project = workspace / PROJECT_NAME
    cache = home / '.m2' / 'repository'
    if project.is_symlink() or not project.is_dir() or not within(project, workspace):
        raise ValueError('Only checked-out pinned petclinic-candidate is allowed')
    if not (project / 'pom.xml').is_file() or (project / 'pom.xml').is_symlink():
        raise ValueError('Missing regular candidate pom.xml')
    if cache.is_symlink() or not cache.is_dir() or not within(cache, home):
        raise ValueError('Only standard Maven repository cache can be mounted')
    result = subprocess.run(['git', '-C', str(project), 'rev-parse', 'HEAD'],
                            capture_output=True, text=True, timeout=10, check=True)
    if result.stdout.strip() != SOURCE_SHA:
        raise ValueError('Source commit is not the approved pinned PetClinic SHA')
    changes = subprocess.run(['git', '-C', str(project), 'diff', '--name-only'],
                             capture_output=True, text=True, timeout=10, check=True)
    if set(changes.stdout.splitlines()) - {'pom.xml', 'mvnw'}:
        raise ValueError('Candidate has unexpected changes outside pom.xml/mvnw')
    # Fail closed if allowlisted change not present; never patch from this runner.
    content = (project / 'pom.xml').read_text(encoding='utf-8')
    if '<webjars-bootstrap.version>5.3.9</webjars-bootstrap.version>' not in content:
        raise ValueError('Expected exact candidate bootstrap version 5.3.9')
    return project.resolve(), cache.resolve()


def build_command(image_id: str, project: Path, cache: Path, user_id: int, group_id: int) -> list[str]:
    if not image_id.startswith('sha256:') or len(image_id) != 71:
        raise ValueError('Docker runtime image must be addressed by immutable image ID')
    if user_id <= 0 or group_id <= 0:
        raise ValueError('Sandbox cannot run as root')
    return [
        'docker', 'run', '--rm', '--init', '--network=none', '--read-only',
        '--cap-drop=ALL', '--security-opt=no-new-privileges',
        '--pids-limit=256', '--memory=2g', '--cpus=2', '--ulimit=nofile=1024:1024',
        '--user', f'{user_id}:{group_id}', '--workdir', '/workspace',
        '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m',
        '--mount', f'type=bind,src={project},dst=/workspace',
        '--mount', f'type=bind,src={cache},dst=/cache',
        '--env', 'HOME=/tmp', '--env', 'MAVEN_CONFIG=/tmp/.m2',
        '--env', 'MAVEN_OPTS=-Xmx768m',
        image_id, 'mvn', '-o', '-B', '-ntp', '-Dmaven.repo.local=/cache',
        '-Dspring.docker.compose.skip=true', f'-Dtest={TEST_NAMES}', 'test',
    ]


def record(output: Path, result: dict) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def verify_report(path: Path) -> bool:
    value = json.loads(path.read_text(encoding='utf-8'))
    return (value.get('verdict') == 'OFFLINE_CONSTRAINED_REPLAY_PASS'
            and value.get('trustedPublicCommitOnly') is True
            and value.get('network') == 'none'
            and value.get('imageId', '').startswith('sha256:'))


def run(output: Path, log: Path) -> int:
    result = {'schemaVersion': '0.8', 'source': 'spring-projects/spring-petclinic',
              'sourceCommit': SOURCE_SHA, 'trustedPublicCommitOnly': True,
              'untrustedCustomerCodeAllowed': False,
              'imageTag': IMAGE_TAG, 'imageId': '', 'network': 'none',
              'rootFilesystemReadOnly': True, 'capabilitiesDropped': 'ALL',
              'noNewPrivileges': True, 'nonRoot': True,
              'memoryLimit': '2g', 'cpuLimit': '2', 'pidsLimit': 256,
              'verdict': 'INCONCLUSIVE', 'exitCode': None,
              'notice': 'Docker shares the host kernel. This is NOT a hardened VM or a safe worker for untrusted customer projects.'}
    try:
        workspace_var = os.getenv('GITHUB_WORKSPACE')
        if not workspace_var:
            raise ValueError('Only a trusted GitHub Actions workspace may run the Docker replay')
        workspace = Path(workspace_var).resolve(strict=True)
        project, cache = check_workspace(workspace, Path.home().resolve())
        if not within(output, workspace / 'artifacts') or not within(log, workspace / 'artifacts'):
            raise ValueError('Evidence paths must be inside workspace/artifacts')
        subprocess.run(['docker', 'pull', IMAGE_TAG], check=True, stdout=subprocess.DEVNULL,
                       timeout=120)
        image_id = subprocess.run(['docker', 'image', 'inspect', IMAGE_TAG, '--format', '{{.Id}}'],
                                  capture_output=True, text=True, check=True, timeout=10).stdout.strip()
        result['imageId'] = image_id
        cmd = build_command(image_id, project, cache, os.getuid(), os.getgid())
        log.parent.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        with log.open('wb') as stream:
            try:
                proc = subprocess.run(cmd, stdout=stream, stderr=subprocess.STDOUT,
                                      timeout=MAX_SECONDS, check=False)
                result['exitCode'] = proc.returncode
                result['verdict'] = ('OFFLINE_CONSTRAINED_REPLAY_PASS' if proc.returncode == 0
                                     else 'OFFLINE_CONSTRAINED_REPLAY_FAIL')
            except subprocess.TimeoutExpired:
                result['verdict'] = 'TIMEOUT'
        result['elapsedSeconds'] = round(time.monotonic() - started, 2)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        result['verdict'] = 'INCONCLUSIVE'
        result['errorType'] = type(exc).__name__
    record(output, result)
    print('V0.8 offline sandbox replay:', result['verdict'])
    return 0 if verify_report(output) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    run_p = sub.add_parser('run', help='Run an OFFLINE constrained Docker build on pinned public PetClinic')
    run_p.add_argument('--output', type=Path, required=True)
    run_p.add_argument('--log', type=Path, required=True)
    check_p = sub.add_parser('gate', help='Require a successful offline sandbox receipt')
    check_p.add_argument('--report', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == 'run':
        return run(args.output, args.log)
    try:
        ok = verify_report(args.report)
    except (ValueError, OSError, json.JSONDecodeError):
        ok = False
    print('PASS' if ok else 'FAIL', '- V0.8 offline sandbox gate')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())