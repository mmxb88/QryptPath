"""Hosted synthetic pair admission. No production installation authorization."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat

ROLES = {'Client': ('fbbec5dc73883f11d403f8cad9cd5f7dddacbd56', 73, 'frozen'),
         'Server': ('ceb4df085d28572859039fb3003364a175bd8a97', 92, 'server')}


def ordinary(path, directory):
    s = path.lstat()
    if not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)) or getattr(s, 'st_file_attributes', 0) & 0x400:
        raise ValueError('unexpected filesystem object')
    if not directory and s.st_nlink != 1:
        raise ValueError('hard link refused')


def inventory(root):
    ordinary(root, True)
    out = []
    def refused(error):
        raise error
    for base, dirs, files in os.walk(root, followlinks=False, onerror=refused):
        for name in dirs:
            ordinary(Path(base) / name, True)
        for name in files:
            p = Path(base) / name
            ordinary(p, False)
            raw = p.read_bytes()
            out.append(dict(path=p.relative_to(root).as_posix(), size=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
    return sorted(out, key=lambda f: f['path'])


def manifest(dist):
    packages = {}
    for role, (source, count, _) in ROLES.items():
        files = inventory(dist / ('QryptPath-MSP-' + role))
        if len(files) != count or 'QryptPath-MSP-' + role + '.exe' not in {f['path'] for f in files}:
            raise ValueError('unexpected package layout')
        packages[role] = dict(source=source, files=files)
    return dict(schema='qryptpath-rebuilt-pair-1', packages=packages, installation_authorized=False)


def load(path, digest):
    ordinary(path, False)
    raw = path.read_bytes()
    if len(raw) > 256 * 1024 or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('manifest digest mismatch')
    plan = json.loads(raw)
    if set(plan) != {'schema', 'packages', 'installation_authorized'} or plan['schema'] != 'qryptpath-rebuilt-pair-1' or plan['installation_authorized'] is not False or set(plan['packages']) != set(ROLES):
        raise ValueError('invalid pair manifest')
    for role, (source, count, _) in ROLES.items():
        entry = plan['packages'][role]
        if set(entry) != {'source', 'files'} or entry['source'] != source or len(entry['files']) != count:
            raise ValueError('unexpected source or file count')
    return plan


def verify_installed(root, plan):
    for role, (_, _, dest) in ROLES.items():
        if inventory(root / dest) != plan['packages'][role]['files']:
            raise ValueError('installed package mismatch')


def stage(dist, root, plan):
    ordinary(root, True)
    if manifest(dist) != plan:
        raise ValueError('source package mismatch')
    for _, _, dest in ROLES.values():
        p = root / dest
        if p.exists() or p.is_symlink():
            raise FileExistsError('destination occupied')
    created = []
    try:
        for role, (_, _, dest) in ROLES.items():
            target = root / dest
            target.mkdir()
            created.append(target)
            shutil.copytree(dist / ('QryptPath-MSP-' + role), target, dirs_exist_ok=True)
        verify_installed(root, plan)
    except Exception:
        for target in reversed(created):
            shutil.rmtree(target)
        raise


def hosted_root(root):
    if os.name != 'nt' or os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted' or not re.fullmatch(r'[A-Z]:\\qp[0-9a-f]{10}', str(root)):
        raise ValueError('disposable Windows hosted laboratory required')
    ordinary(root, True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('stage', 'verify'))
    parser.add_argument('dist', type=Path)
    parser.add_argument('root', type=Path)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('digest')
    a = parser.parse_args()
    hosted_root(a.root)
    plan = load(a.manifest, a.digest)
    if a.action == 'stage':
        stage(a.dist, a.root, plan)
    else:
        verify_installed(a.root, plan)
    print('PAIR_' + a.action.upper() + '_OK files=165 installation_authorized=false', flush=True)


if __name__ == '__main__':
    main()
