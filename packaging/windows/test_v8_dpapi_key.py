"""Native current-user DPAPI and journal integration tests."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import v8_dpapi_key as d
import v8_journal_guard as g
from test_v8_install_journal import Adapter, IDENTITY


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'private').write_bytes(b'private-fixture')

    def session(self, action, key_format='dpapi-user-v1'):
        return g.session(self.root, IDENTITY, Adapter(self.root), action,
                         authorized=True, key_format=key_format)

    def test_native_roundtrip(self):
        key = os.urandom(32)
        blob = d.seal(key, b'a'*32)
        self.assertNotIn(key, blob)
        self.assertEqual(d.unseal(blob, b'a'*32), key)

    def test_wrong_context(self):
        blob = d.seal(os.urandom(32), b'a'*32)
        with self.assertRaises(OSError): d.unseal(blob, b'b'*32)

    def test_corrupt_and_raw_refused(self):
        blob = d.seal(os.urandom(32), b'a'*32)
        with self.assertRaises((ValueError, OSError)): d.unseal(blob[:-1], b'a'*32)
        with self.assertRaises(ValueError): d.unseal(b'x'*32, b'a'*32)

    def test_committed_no_downgrade(self):
        self.assertEqual(self.session('install'), 'committed')
        self.assertTrue((self.root / 'journal.key').read_bytes().startswith(d.PREFIX))
        with self.assertRaises(ValueError): self.session('recover', 'raw-lab')
        self.assertEqual(self.session('recover'), 'committed-no-rollback')

    def test_crash_recovery(self):
        result = subprocess.run([sys.executable, __file__, 'child', str(self.root)], timeout=20)
        self.assertEqual(result.returncode, 71)
        sealed = (self.root / 'journal.key').read_bytes()
        self.assertTrue(sealed.startswith(d.PREFIX))
        self.assertEqual(self.session('recover'), 'rolled-back')
        self.assertEqual(self.session('recover'), 'rolled-back')
        self.assertEqual((self.root / 'journal.key').read_bytes(), sealed)
        self.assertEqual((self.root / 'private').read_bytes(), b'private-fixture')
        self.assertTrue(all(Adapter(self.root).state(s)=='absent' for s in g.journal.STEPS))

    def test_invalid_context(self):
        with self.assertRaises(ValueError): d.seal(b'x'*32, b'bad')
        with self.assertRaises(ValueError): d.seal(b'x', b'a'*32)


if __name__ == '__main__':
    if len(sys.argv)==3 and sys.argv[1]=='child':
        root=Path(sys.argv[2])
        g.session(root, IDENTITY, Adapter(root, 'after-stage'), 'install',
                  authorized=True, key_format='dpapi-user-v1')
        sys.exit(99)
    unittest.main(verbosity=2)
