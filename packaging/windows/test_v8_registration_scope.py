from pathlib import Path
import tempfile
import unittest
import v8_journal_guard as g
from test_v8_install_journal import Adapter, IDENTITY


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'private').write_bytes(b'private-fixture')
        self.a = Adapter(self.root)

    def run_scope(self, action, steps=('register',)):
        return g.session(self.root, IDENTITY, self.a, action, authorized=True, steps=steps)

    def test_registration_only(self):
        self.assertEqual(self.run_scope('install'), 'committed')
        self.assertEqual(self.a.state('register'), 'owned')
        self.assertTrue(all(self.a.state(s)=='absent' for s in ('stage','grant','start')))
        self.assertEqual(self.run_scope('recover'), 'committed-no-rollback')

    def test_scope_mismatch(self):
        self.run_scope('install')
        with self.assertRaises(ValueError): self.run_scope('recover', g.journal.STEPS)
        self.assertEqual(self.a.state('register'), 'owned')

    def test_failure_after_mutation(self):
        def apply(step):
            Adapter.apply(self.a, step)
            raise OSError('synthetic after mutation')
        self.a.apply = apply
        self.assertEqual(self.run_scope('install'), 'rolled-back')
        self.assertEqual(self.a.state('register'), 'absent')
        self.assertEqual(self.run_scope('recover'), 'rolled-back')

    def test_invalid_scope(self):
        with self.assertRaises(ValueError): self.run_scope('install', ('start',))
        self.assertFalse((self.root / 'journal.key').exists())


if __name__ == '__main__': unittest.main(verbosity=2)
