#!/usr/bin/env python3
"""V1.1: admission contract for a fixed PUBLIC PetClinic-only GitHub-hosted VM job.

No arbitrary repository, shell command, credentials, private code or client source is accepted.
The contract is NOT a cryptographic signature, independent human approval or a
VM isolation attestation. Maven executes only in the worker job, never in admission.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

REPO = 'Prince-Davy/new-project'
SOURCE_REPO = 'spring-projects/spring-petclinic'
SOURCE_SHA = '9a5d50cf5343558e12b528f7299af8698fb753fc'
ACK = 'APPROVE_PUBLIC_PINNED_VM_DEMO'
VERSION = '1.1'


def canonical(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False) + '\n').encode('utf-8')


def context(event: str, repository: str, commit: str, run_id: str, actor: str,
            acknowledgement: str = '') -> dict:
    if event not in ('push', 'workflow_dispatch') or repository != REPO:
        raise ValueError('Only this exact public GitHub repository and trusted events are permitted')
    if event == 'workflow_dispatch' and acknowledgement != ACK:
        raise ValueError('Explicit public-only acknowledgement missing')
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('Current workflow commit must be immutable SHA')
    if not run_id.isascii() or not run_id.isdecimal() or not 1 <= int(run_id) < 10**20:
        raise ValueError('Invalid workflow run ID')
    if not re.fullmatch(r'[A-Za-z0-9-]{1,39}', actor):
        raise ValueError('Invalid actor')
    return {'event': event, 'repository': repository, 'workflowCommit': commit,
            'workflowRunId': run_id, 'workflowActor': actor}


def admitted(ctx: dict) -> dict:
    return {'schemaVersion': VERSION, 'state': 'ADMITTED_PUBLIC_DEMO_ONLY',
            'scope': 'NO_CLIENT_CODE', 'source': SOURCE_REPO, 'sourceCommit': SOURCE_SHA,
            'worker': 'DEDICATED_GITHUB_HOSTED_VM_JOB', 'sourceCredentialsAllowed': False,
            'externalUserCommandsAllowed': False, 'arbitraryRepositoriesAllowed': False,
            'networkEgressRestrictedByFirewall': False, 'independentHumanApprovalConfigured': False,
            'context': ctx, 'notice': 'This is a fixed public test. No customer build or enterprise authorization.'}


def read(path: Path) -> dict:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
        raise ValueError('Missing or oversized admission receipt')
    value = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(value, dict):
        raise ValueError('Receipt must be a JSON object')
    return value


def verify(path: Path, expected_digest: str, ctx: dict) -> dict:
    if not re.fullmatch(r'[a-f0-9]{64}', expected_digest):
        raise ValueError('Independent receipt SHA256 required')
    content=path.read_bytes()
    if hashlib.sha256(content).hexdigest() != expected_digest:
        raise ValueError('Admission digest mismatch')
    data=read(path)
    if canonical(data) != content or data != admitted(ctx):
        raise ValueError('Admission data/context does not match fixed allowlist')
    return {'schemaVersion': VERSION, 'status': 'PUBLIC_VM_ADMISSION_VERIFIED',
            'sourceCommit': SOURCE_SHA, 'workflowRunId': ctx['workflowRunId'],
            'authorizedCustomerCode': False, 'networkIsolatedFromInternet': False}


def main(argv=None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    for name in ('admit','verify'):
        p=sub.add_parser(name)
        for field in ('event','repository','commit','run-id','actor'):
            p.add_argument('--'+field,required=True)
        p.add_argument('--acknowledgement',default='')
        p.add_argument('--receipt',type=Path,required=True)
        if name=='admit': p.add_argument('--github-output',type=Path)
        else:
            p.add_argument('--expected-sha256',required=True)
            p.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(argv)
    try:
        ctx=context(args.event,args.repository,args.commit,args.run_id,args.actor,args.acknowledgement)
        if args.command=='admit':
            if args.receipt.exists(): raise ValueError('Refusing to overwrite an existing admission record')
            payload=canonical(admitted(ctx));args.receipt.parent.mkdir(parents=True,exist_ok=True)
            args.receipt.write_bytes(payload)
            digest=hashlib.sha256(payload).hexdigest()
            if args.github_output:
                with args.github_output.open('a',encoding='utf-8') as f:f.write('admission_sha256='+digest+'\n')
            print('PUBLIC_VM_ADMISSION_CREATED',digest)
        else:
            result=verify(args.receipt,args.expected_sha256,ctx)
            args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_bytes(canonical(result))
            print(result['status'])
        return 0
    except (OSError,ValueError,TypeError,KeyError,json.JSONDecodeError) as ex:
        print('DENIED',type(ex).__name__,str(ex)[:180],file=sys.stderr)
        return 2


if __name__=='__main__': sys.exit(main())