"""Synthetic interrupted quarantine recovery; never accepts an installed product."""
import json
from pathlib import Path
import os
import secrets
import subprocess
import sys
import tempfile

from v8_stage_lab import _snapshot, _stage
from v8_uninstall_lab import DATA_NAMES, _inventory, _move

ROLES = ('client', 'server')


def _sync_directory(path):
    # Process-crash laboratory only; directory fsync is POSIX-specific.
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _prepare(root, client, server):
    data = root / 'private'
    data.mkdir()
    for name in DATA_NAMES:
        (data / name).write_bytes(secrets.token_bytes(64))
    for role, path in zip(ROLES, (client, server)):
        _stage(_snapshot(path, role), role, root / role)
    (root / 'quarantine').mkdir()
    plan = {'schema': 'synthetic-recovery-1', 'data': _inventory(data),
            'packages': {r: _inventory(root / r) for r in ROLES}}
    with (root / 'intent.json').open('x', encoding='utf-8') as f:
        json.dump(plan, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    _sync_directory(root)
    return plan


def _interrupt(root, count):
    for role in ROLES[:count]:
        _move(root / role, root / 'quarantine' / role)
        _sync_directory(root / 'quarantine')
        _sync_directory(root)
    os._exit(73)


def _recover(root, expected):
    plan = json.loads((root / 'intent.json').read_text(encoding='utf-8'))
    if plan != expected or _inventory(root / 'private') != expected['data']:
        raise ValueError('intent or synthetic data mismatch')
    pending = []
    q = root / 'quarantine'
    # Validate both roles completely before moving either one.
    for role in ROLES:
        live, held = root / role, q / role
        locations = [p for p in (live, held) if p.exists() or p.is_symlink()]
        if len(locations) != 1 or locations[0].is_symlink() or not locations[0].is_dir():
            raise ValueError('ambiguous package state')
        if _inventory(locations[0]) != expected['packages'][role]:
            raise ValueError('package integrity mismatch')
        if locations[0] == held:
            pending.append(role)
    for role in reversed(pending):
        _move(q / role, root / role)
        _sync_directory(q)
        _sync_directory(root)
    if any(_inventory(root / r) != expected['packages'][r] for r in ROLES):
        raise OSError('restoration verification failed')
    if _inventory(root / 'private') != expected['data']:
        raise OSError('synthetic data changed')
    return len(pending)


def rehearse(client, server, moved_before_exit):
    if os.name != 'posix' or type(moved_before_exit) is not int or moved_before_exit not in (0, 1, 2):
        raise ValueError('POSIX synthetic laboratory and valid interruption point required')
    with tempfile.TemporaryDirectory(prefix='qryptpath-crash-lab-') as name:
        root = Path(name)
        plan = _prepare(root, client, server)
        child = subprocess.run([sys.executable, '-c',
            'from pathlib import Path; import sys; from v8_crash_recovery_lab import _interrupt; _interrupt(Path(sys.argv[1]), int(sys.argv[2]))',
            str(root), str(moved_before_exit)], cwd=Path(__file__).resolve().parent,
            capture_output=True, timeout=30)
        if child.returncode != 73:
            raise OSError('expected abrupt child exit not observed')
        restored = _recover(root, plan)
        if restored != moved_before_exit or _recover(root, plan) != 0:
            raise OSError('unexpected recovery or non-idempotent replay')
        count = sum(len(v) for v in plan['packages'].values())
    return dict(child_exit=73, restored_roles=restored, files_verified=count,
                synthetic_data_preserved=len(plan['data']), replay_idempotent=True,
                windows_qualified=False, power_loss_qualified=False, real_uninstall_authorized=False)
