import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import v8_install_journal as j

KEY = b'k' * 32  # synthetic fixture only
IDENTITY = 'a' * 64


class Adapter:
    def __init__(self, root, crash=None):
        self.root, self.crash = root, crash
    def private_digest(self):
        return hashlib.sha256((self.root / 'private').read_bytes()).hexdigest()
    def state(self, step):
        p = self.root / step
        return 'absent' if not p.exists() else 'owned' if p.read_bytes() == b'fixture' else 'other'
    def apply(self, step):
        if self.crash == 'before-' + step: os._exit(71)
        (self.root / step).write_bytes(b'fixture')
        if self.crash == 'after-' + step: os._exit(71)
    def undo(self, step):
        (self.root / step).unlink()
        if self.crash == 'undo-' + step: os._exit(71)


def journal(root, key=KEY, identity=IDENTITY):
    return j.Journal(root / 'intent.json', key, identity)


class Tests(unittest.TestCase):
    def setup_root(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup)
        p = Path(t.name); (p / 'private').write_bytes(b'private-fixture'); return p
    def child(self, root, mode, crash):
        p = subprocess.run([sys.executable, __file__, 'child', str(root), mode, crash], timeout=10)
        self.assertEqual(p.returncode, 71)
    def assert_clean(self, root):
        self.assertEqual((root / 'private').read_bytes(), b'private-fixture')
        self.assertTrue(all(Adapter(root).state(s) == 'absent' for s in j.STEPS))
    def test_eight_process_interruptions(self):
        for step in j.STEPS:
            for when in ('before-', 'after-'):
                with self.subTest(step=step, when=when):
                    root = self.setup_root(); self.child(root, 'install', when+step)
                    self.assertEqual(j.recover(Adapter(root), journal(root), authorized=True), 'rolled-back')
                    self.assert_clean(root)
                    self.assertEqual(j.recover(Adapter(root), journal(root), authorized=True), 'rolled-back')
    def test_interrupted_rollback(self):
        root = self.setup_root(); self.child(root, 'install', 'after-start')
        self.child(root, 'recover', 'undo-register')
        self.assertEqual(j.recover(Adapter(root), journal(root), authorized=True), 'rolled-back'); self.assert_clean(root)
    def test_committed_not_removed(self):
        root = self.setup_root(); a = Adapter(root)
        self.assertEqual(j.install(a, journal(root), authorized=True), 'committed')
        self.assertEqual(j.recover(a, journal(root), authorized=True), 'committed-no-rollback')
        self.assertTrue(all(a.state(s) == 'owned' for s in j.STEPS))
    def test_wrong_key_identity_and_tamper(self):
        root = self.setup_root(); self.child(root, 'install', 'after-stage')
        for bad in (journal(root, b'z'*32), journal(root, identity='b'*64)):
            with self.assertRaises(ValueError): j.recover(Adapter(root), bad, authorized=True)
        p = journal(root).path; p.write_bytes(p.read_bytes().replace(b'pending', b'committed'))
        with self.assertRaises(ValueError): j.recover(Adapter(root), journal(root), authorized=True)
        self.assertEqual(Adapter(root).state('stage'), 'owned')
    def test_private_change(self):
        root = self.setup_root(); self.child(root, 'install', 'after-stage')
        (root / 'private').write_bytes(b'changed')
        self.assertEqual(j.recover(Adapter(root), journal(root), authorized=True), 'blocked-private-changed')
        self.assertEqual(Adapter(root).state('stage'), 'owned')
    def test_unattempted_resource(self):
        root = self.setup_root(); self.child(root, 'install', 'after-stage')
        (root / 'start').write_bytes(b'fixture')
        self.assertEqual(j.recover(Adapter(root), journal(root), authorized=True), 'blocked-rollback')
        self.assertEqual(Adapter(root).state('stage'), 'owned')
    def test_ambiguous_resource(self):
        root = self.setup_root(); self.child(root, 'install', 'after-stage')
        (root / 'stage').write_bytes(b'unknown')
        self.assertEqual(j.recover(Adapter(root), journal(root), authorized=True), 'blocked-rollback')
        self.assertEqual((root / 'stage').read_bytes(), b'unknown')
    def test_no_authorization_or_existing_journal(self):
        root = self.setup_root(); a = Adapter(root); log = journal(root)
        with self.assertRaises(PermissionError): j.install(a, log)
        self.child(root, 'install', 'before-stage')
        with self.assertRaises(ValueError): j.install(a, log, authorized=True)
        with self.assertRaises(PermissionError): j.recover(a, log)


if __name__ == '__main__':
    if len(sys.argv) == 5 and sys.argv[1] == 'child':
        root = Path(sys.argv[2]); a = Adapter(root, sys.argv[4])
        (j.install if sys.argv[3] == 'install' else j.recover)(a, journal(root), authorized=True)
        sys.exit(99)
    unittest.main(verbosity=2)
