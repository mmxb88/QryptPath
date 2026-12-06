"""Native filesystem smoke test with synthetic files, not retained executable archives."""
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import sys
import tempfile
import unittest

import v8_restart_recovery_lab as lab
from v8_uninstall_lab import DATA_NAMES


def fixture(root):
    for role, count in [('client', 73), ('server', 92), ('private', 8)]:
        folder = root / role
        folder.mkdir()
        names = DATA_NAMES if role == 'private' else [f'file-{i:03}.bin' for i in range(count)]
        for name in names:
            (folder / name).write_bytes((role + ':' + name).encode())
    (root / 'quarantine').mkdir()
    plan = {'schema': 'synthetic-restart-1', 'data': lab.inventory(root / 'private'),
            'packages': {r: lab.inventory(root / r) for r in lab.ROLES}}
    raw = json.dumps(plan, sort_keys=True, separators=(',', ':')).encode()
    with (root / 'intent.json').open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return hashlib.sha256(raw).hexdigest(), plan


class Tests(unittest.TestCase):
    def fresh(self):
        t = tempfile.TemporaryDirectory(prefix='qryptpath-restart-lab-')
        self.addCleanup(t.cleanup)
        root = Path(t.name)
        digest, plan = fixture(root)
        return root, digest, plan

    def test_interrupt_and_restore(self):
        for n in range(3):
            with self.subTest(moved=n):
                root, digest, plan = self.fresh()
                p = lab.run_child(root, 'interrupt', f'{digest}:{n}')
                self.assertEqual(p.returncode, 73, p.stderr)
                for expected in (n, 0):
                    p = lab.run_child(root, 'recover', digest)
                    self.assertEqual(p.returncode, 0, p.stderr)
                    self.assertEqual(json.loads(p.stdout), {'restored_roles': expected, 'files_verified': 165, 'synthetic_data_verified': 8, 'installation_authorized': False})
                self.assertEqual(lab.inventory(root / 'private'), plan['data'])
                for role in lab.ROLES:
                    self.assertEqual(lab.inventory(root / role), plan['packages'][role])

    def test_wrong_digest(self):
        root, digest, plan = self.fresh()
        p = lab.run_child(root, 'interrupt', '0' * 64 + ':1')
        self.assertNotIn(p.returncode, (0, 73))
        self.assertEqual(lab.inventory(root / 'client'), plan['packages']['client'])
        self.assertEqual(list((root / 'quarantine').iterdir()), [])

    def test_hardlink(self):
        root, digest, _ = self.fresh()
        os.link(root / 'private' / 'audit.db', root / 'private' / 'extra')
        self.assertNotEqual(lab.run_child(root, 'recover', digest).returncode, 0)

    def test_unexpected_quarantine(self):
        root, digest, _ = self.fresh()
        self.assertEqual(lab.run_child(root, 'interrupt', f'{digest}:1').returncode, 73)
        (root / 'quarantine' / 'unexpected').mkdir()
        self.assertNotEqual(lab.run_child(root, 'recover', digest).returncode, 0)
        self.assertFalse((root / 'client').exists())


if __name__ == '__main__':
    print(json.dumps({'system': platform.system(), 'python': sys.version, 'bits': struct.calcsize('P') * 8, 'scope': 'synthetic files only'}), flush=True)
    unittest.main(verbosity=2)
