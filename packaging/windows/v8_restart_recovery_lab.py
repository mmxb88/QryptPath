"""Cross-platform synthetic restart rehearsal; not a production recovery tool."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile

from v8_stage_lab import _snapshot, _stage
from v8_uninstall_lab import DATA_NAMES, _move

ROLES = ('client', 'server')


def ordinary(path, directory):
    s = path.lstat()
    check = stat.S_ISDIR if directory else stat.S_ISREG
    if not check(s.st_mode) or getattr(s, 'st_file_attributes', 0) & 0x400:
        raise ValueError('unexpected filesystem object')
    if not directory and s.st_nlink != 1:
        raise ValueError('hard link refused')


def _walk_error(error):
    raise error


def inventory(root):
    ordinary(root, True)
    result = {}
    for base, dirs, files in os.walk(root, followlinks=False, onerror=_walk_error):
        for name in dirs:
            ordinary(Path(base) / name, True)
        for name in files:
            p = Path(base) / name
            ordinary(p, False)
            result[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return result


def prepare(root, client, server):
    ordinary(root, True)
    if not root.name.startswith('qryptpath-restart-lab-') or any(root.iterdir()):
        raise ValueError('empty synthetic laboratory required')
    data = root / 'private'
    data.mkdir()
    for name in DATA_NAMES:
        (data / name).write_bytes(secrets.token_bytes(64))
    for role, path in zip(ROLES, (client, server)):
        _stage(_snapshot(path, role), role, root / role)
    (root / 'quarantine').mkdir()
    plan = {'schema': 'synthetic-restart-1', 'data': inventory(data),
            'packages': {r: inventory(root / r) for r in ROLES}}
    raw = json.dumps(plan, sort_keys=True, separators=(',', ':')).encode()
    with (root / 'intent.json').open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return hashlib.sha256(raw).hexdigest()


def load_plan(root, digest):
    ordinary(root, True)
    if not root.name.startswith('qryptpath-restart-lab-'):
        raise ValueError('synthetic laboratory required')
    path = root / 'intent.json'
    ordinary(path, False)
    with path.open('rb') as f:
        raw = f.read(256 * 1024 + 1)
    if len(raw) > 256 * 1024 or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('intent digest mismatch')
    plan = json.loads(raw)
    if plan.get('schema') != 'synthetic-restart-1' or set(plan['packages']) != set(ROLES):
        raise ValueError('invalid intent')
    if set(plan['data']) != set(DATA_NAMES) or [len(plan['packages'][r]) for r in ROLES] != [73, 92]:
        raise ValueError('invalid synthetic inventory')
    return plan


def inspect_state(root, digest):
    plan = load_plan(root, digest)
    q = root / 'quarantine'
    ordinary(q, True)
    if inventory(root / 'private') != plan['data']:
        raise ValueError('synthetic data changed')
    pending = []
    for role in ROLES:
        live, held = root / role, q / role
        locations = [p for p in (live, held) if p.exists() or p.is_symlink()]
        if len(locations) != 1 or inventory(locations[0]) != plan['packages'][role]:
            raise ValueError('ambiguous or modified package')
        if locations[0] == held:
            pending.append(role)
    if set(p.name for p in q.iterdir()) != set(pending):
        raise ValueError('unexpected quarantine entry')
    return plan, pending


def recover(root, digest):
    plan, pending = inspect_state(root, digest)
    q = root / 'quarantine'
    for role in reversed(pending):
        _move(q / role, root / role)
    if any(inventory(root / r) != plan['packages'][r] for r in ROLES) or inventory(root / 'private') != plan['data']:
        raise OSError('restoration mismatch')
    return {'restored_roles': len(pending), 'files_verified': 165,
            'synthetic_data_verified': 8, 'installation_authorized': False}


def child(root, action, argument):
    if action == 'interrupt':
        digest, separator, count = argument.partition(':')
        if not separator or count not in ('0', '1', '2'):
            raise ValueError('invalid interruption point')
        _, pending = inspect_state(root, digest)
        if pending:
            raise ValueError('interruption requires original live layout')
        for role in ROLES[:int(count)]:
            _move(root / role, root / 'quarantine' / role)
        os._exit(73)
    if action == 'recover':
        print(json.dumps(recover(root, argument)))
    else:
        raise ValueError('unknown action')


def run_child(root, action, argument):
    return subprocess.run([sys.executable, '-I', '-c',
        'import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); from v8_restart_recovery_lab import child; child(Path(sys.argv[2]),sys.argv[3],sys.argv[4])',
        str(Path(__file__).resolve().parent), str(root), action, str(argument)],
        capture_output=True, text=True, timeout=30)


def rehearse(client, server, moved):
    if type(moved) is not int or moved not in (0, 1, 2):
        raise ValueError('invalid interruption point')
    with tempfile.TemporaryDirectory(prefix='qryptpath-restart-lab-') as name:
        root = Path(name)
        digest = prepare(root, client, server)
        stopped = run_child(root, 'interrupt', f'{digest}:{moved}')
        if stopped.returncode != 73:
            raise OSError('expected process interruption missing')
        reports = []
        for expected in (moved, 0):
            proc = run_child(root, 'recover', digest)
            if proc.returncode != 0:
                raise OSError('fresh recovery process failed: ' + proc.stderr[-1000:])
            result = json.loads(proc.stdout)
            if result != {'restored_roles': expected, 'files_verified': 165,
                          'synthetic_data_verified': 8, 'installation_authorized': False}:
                raise ValueError('unexpected recovery report')
            reports.append(result)
    if root.exists():
        raise OSError('lab cleanup not confirmed')
    return {'child_exit': 73, 'fresh_process_reports': reports, 'cleanup_confirmed': True,
            'native_windows_qualified': False, 'power_loss_qualified': False}
