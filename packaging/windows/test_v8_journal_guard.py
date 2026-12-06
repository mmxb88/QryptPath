import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import v8_journal_guard as g
from test_v8_install_journal import Adapter, IDENTITY


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'private').write_bytes(b'private-fixture')
    def call(self, action, identity=IDENTITY):
        return g.session(self.root, identity, Adapter(self.root), action, authorized=True)
    def child(self, action):
        return subprocess.run([sys.executable, __file__, 'child', str(self.root), action], timeout=15).returncode
    def test_lock_contention(self):
        with g.exclusive(self.root): self.assertEqual(self.child('lock'), 72)
        self.assertEqual(self.child('lock'), 0)
    def test_crash_releases_lock_and_retains_key(self):
        self.assertEqual(self.child('crash'), 71)
        key = (self.root / 'journal.key').read_bytes()
        self.assertEqual(len(key), 32)
        self.assertEqual(self.call('recover'), 'rolled-back')
        self.assertEqual((self.root / 'journal.key').read_bytes(), key)
        self.assertEqual((self.root / 'private').read_bytes(), b'private-fixture')
        self.assertTrue(all(Adapter(self.root).state(s)=='absent' for s in g.journal.STEPS))
    def test_key_and_context(self):
        self.assertEqual(self.child('crash'), 71)
        with self.assertRaises(ValueError): self.call('recover', 'b'*64)
        (self.root / 'journal.key').write_bytes(b'x'*32)
        with self.assertRaises(ValueError): self.call('recover')
        self.assertEqual(Adapter(self.root).state('stage'), 'owned')
    def test_existing_key_not_overwritten(self):
        p = self.root / 'journal.key'; p.write_bytes(b'x'*32)
        if os.name != 'nt': p.chmod(0o600)
        with self.assertRaises(FileExistsError): self.call('install')
        self.assertEqual(p.read_bytes(), b'x'*32)
    def test_hardlink_lock_refused(self):
        p = self.root / 'transaction.lock'; p.touch(mode=0o600)
        os.link(p, self.root / 'alias')
        with self.assertRaises(ValueError): self.call('install')
        self.assertFalse((self.root / 'journal.key').exists())
    def test_committed_and_repeat(self):
        self.assertEqual(self.call('install'), 'committed')
        self.assertEqual(self.call('recover'), 'committed-no-rollback')
        with self.assertRaises(ValueError): self.call('install')
    def test_no_authorization(self):
        with self.assertRaises(PermissionError): g.session(self.root, IDENTITY, Adapter(self.root), 'install')
        self.assertFalse((self.root / 'transaction.lock').exists())


if __name__ == '__main__':
    if len(sys.argv)==4 and sys.argv[1]=='child':
        root=Path(sys.argv[2])
        if sys.argv[3]=='crash':
            g.session(root, IDENTITY, Adapter(root, 'after-stage'), 'install', authorized=True)
        else:
            try:
                with g.exclusive(root): pass
            except OSError: sys.exit(72)
        sys.exit(0)
    unittest.main(verbosity=2)
