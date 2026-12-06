"""Hosted-only registration recovery: mandatory current-user DPAPI, inert fixture."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

import v8_journal_guard as guard


class Adapter:
    def __init__(self, root, name, pipe, owner, client, crash):
        self.root = root
        self.args = [str(root), name, pipe, owner, client]
        self.crash = crash
        self.bridge = Path(__file__).with_name('v8_registration_bridge.ps1')
        self.identity = hashlib.sha256(guard.journal.canonical(
            ['registration-only-v1', *self.args, self.digest(root / 'server' / 'QryptPath-MSP-Server.exe')]
        )).hexdigest()

    @staticmethod
    def digest(p):
        guard.check(p.lstat())
        with p.open('rb') as f:
            data = f.read(65537)
        if len(data) > 65536: raise ValueError('oversized inert fixture')
        return hashlib.sha256(data).hexdigest()

    def private_digest(self):
        p = self.root / 'private'
        guard.check(p.lstat(), directory=True)
        names = ('SYNTHETIC-ONLY','workspace.db','registry.db','audit.db',
                 'workspace.key','registry.key','audit.key')
        if {x.name for x in p.iterdir()} != set(names):
            raise ValueError('private fixture layout refused')
        return hashlib.sha256(guard.journal.canonical(
            {n:self.digest(p / n) for n in names})).hexdigest()

    def native(self, action):
        result = subprocess.run(['pwsh','-NoProfile','-NonInteractive','-File',
            str(self.bridge),action,*self.args], capture_output=True, text=True,
            encoding='utf-8', errors='replace', timeout=45)
        if result.returncode:
            raise OSError('native bridge refused: '+str(result.returncode))
        states = [x.strip() for x in result.stdout.splitlines() if x.startswith('STATE=')]
        if len(states) != 1 or states[0] not in ('STATE=Stopped','STATE=NotRegistered'):
            raise ValueError('native state readback refused')
        return states[0][6:]

    def state(self, step):
        if step != 'register': raise ValueError('invalid scope')
        try:
            return {'Stopped':'owned','NotRegistered':'absent'}[self.native('status')]
        except Exception:
            return 'other'

    def apply(self, step):
        if step != 'register': raise ValueError('invalid scope')
        if self.crash == 'before': os._exit(71)
        if self.native('register') != 'Stopped': raise ValueError('registration refused')
        if self.crash == 'after': os._exit(71)

    def undo(self, step):
        if step != 'register': raise ValueError('invalid scope')
        if self.native('remove') != 'NotRegistered': raise ValueError('removal refused')
        if self.crash == 'undo': os._exit(71)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('action', choices=('install','recover'))
    p.add_argument('root', type=Path)
    p.add_argument('slot', choices=('before','after','undo','commit'))
    p.add_argument('name')
    p.add_argument('pipe')
    p.add_argument('owner')
    p.add_argument('client')
    p.add_argument('crash', choices=('none','before','after','undo'))
    a = p.parse_args()
    if sys.platform != 'win32' or os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise ValueError('hosted Windows only')
    if not re.fullmatch(r'[A-Z]:\\qp[0-9a-f]{10}', str(a.root)):
        raise ValueError('isolated root required')
    guard.check(a.root.lstat(), directory=True)
    adapter = Adapter(a.root,a.name,a.pipe,a.owner,a.client,a.crash)
    result = guard.session(a.root / ('journal-'+a.slot),adapter.identity,adapter,
                           a.action,authorized=True,steps=('register',),key_format='dpapi-user-v1')
    print('RECOVERY='+result, flush=True)
    return 0 if result in ('committed','committed-no-rollback','rolled-back') else 2


if __name__ == '__main__':
    sys.exit(main())
