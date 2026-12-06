"""Authenticated write-ahead journal for synthetic first-install rollback.
Caller must enforce exclusive access to a protected directory and retain the key.
Process interruption only; no power-loss or production guarantee.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import tempfile

STEPS = ('stage', 'grant', 'register', 'start')
HEX = re.compile(r'[0-9a-f]{64}\Z')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


class Journal:
    def __init__(self, path, key, identity, steps=STEPS):
        if steps not in (STEPS, ('register',)):
            raise ValueError('unsupported transaction scope')
        self.steps = steps
        if type(key) is not bytes or len(key) != 32 or type(identity) is not str or not HEX.fullmatch(identity):
            raise ValueError('invalid journal trust context')
        self.path, self.key, self.identity = Path(path), key, identity

    def write(self, record):
        raw = canonical(record)
        data = canonical(dict(record=record, mac=hmac.new(self.key, raw, hashlib.sha256).hexdigest()))
        fd, name = tempfile.mkstemp(prefix='.intent-', dir=self.path.parent)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data); f.flush(); os.fsync(f.fileno())
            os.replace(name, self.path)
        finally:
            if os.path.exists(name): os.unlink(name)

    def read(self):
        with self.path.open('rb') as f:
            raw = f.read(8193)
        if len(raw) > 8192: raise ValueError('oversized journal')
        d = json.loads(raw)
        if set(d) != {'record', 'mac'} or canonical(d) != raw:
            raise ValueError('invalid journal envelope')
        r = d['record']
        if not hmac.compare_digest(hmac.new(self.key, canonical(r), hashlib.sha256).hexdigest(), d['mac']):
            raise ValueError('journal authentication refused')
        if (set(r) != {'schema', 'identity', 'baseline', 'attempted', 'status'} or r['schema'] != 1
                or r['identity'] != self.identity or not HEX.fullmatch(r['baseline'])
                or type(r['attempted']) is not int or not 0 <= r['attempted'] <= len(self.steps)
                or r['status'] not in ('pending', 'committed', 'rolled-back')
                or (r['status'] == 'committed' and r['attempted'] != len(self.steps))):
            raise ValueError('journal context refused')
        return r


def recover(adapter, journal, *, authorized=False):
    if authorized is not True: raise PermissionError('synthetic authorization required')
    r = journal.read()
    if r['status'] == 'committed': return 'committed-no-rollback'
    if adapter.private_digest() != r['baseline']: return 'blocked-private-changed'
    try:
        states = [adapter.state(s) for s in journal.steps]
        if any(s not in ('absent', 'owned') for s in states) or any(s != 'absent' for s in states[r['attempted']:]):
            return 'blocked-rollback'
        if r['status'] == 'rolled-back':
            return 'rolled-back' if all(s == 'absent' for s in states) else 'blocked-rollback'
        for step in reversed(journal.steps[:r['attempted']]):
            if adapter.private_digest() != r['baseline']: return 'blocked-private-changed'
            state = adapter.state(step)
            if state == 'owned': adapter.undo(step)
            elif state != 'absent': return 'blocked-rollback'
            if adapter.state(step) != 'absent': return 'blocked-rollback'
        if adapter.private_digest() != r['baseline']: return 'blocked-private-changed'
        if any(adapter.state(s) != 'absent' for s in journal.steps): return 'blocked-rollback'
        journal.write(dict(r, status='rolled-back'))
        return 'rolled-back'
    except Exception:
        return 'blocked-rollback'


def install(adapter, journal, *, authorized=False):
    if authorized is not True: raise PermissionError('synthetic authorization required')
    if journal.path.exists() or journal.path.is_symlink(): raise ValueError('existing journal refused')
    baseline = adapter.private_digest()
    if not HEX.fullmatch(baseline) or any(adapter.state(s) != 'absent' for s in journal.steps):
        raise ValueError('initial state refused')
    r = dict(schema=1, identity=journal.identity, baseline=baseline, attempted=0, status='pending')
    journal.write(r)
    try:
        for i, step in enumerate(journal.steps, 1):
            r = dict(r, attempted=i)
            journal.write(r)  # durable file write precedes side effect
            adapter.apply(step)
            if adapter.state(step) != 'owned': raise ValueError('readback refused')
        if any(adapter.state(s) != 'owned' for s in journal.steps): raise ValueError('final readback refused')
        journal.write(dict(r, status='committed'))
        return 'committed'
    except Exception:
        return recover(adapter, journal, authorized=True)
