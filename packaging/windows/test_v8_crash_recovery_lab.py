import os
from pathlib import Path
import tempfile
import unittest
import v8_crash_recovery_lab as r


class Tests(unittest.TestCase):
    def setUp(self):
        self.client = os.environ['QRYPTPATH_V8_CLIENT_ZIP']
        self.server = os.environ['QRYPTPATH_V7_SERVER_ZIP']

    def test_abrupt_exit_points(self):
        for n in (0, 1, 2):
            with self.subTest(moved=n):
                result = r.rehearse(self.client, self.server, n)
                self.assertEqual(result['child_exit'], 73)
                self.assertEqual(result['restored_roles'], n)
                self.assertEqual(result['files_verified'], 165)
                self.assertEqual(result['synthetic_data_preserved'], 8)
                self.assertTrue(result['replay_idempotent'])
                self.assertFalse(result['windows_qualified'])
                self.assertFalse(result['power_loss_qualified'])
                self.assertFalse(result['real_uninstall_authorized'])

    def prepared(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        return root, r._prepare(root, self.client, self.server)

    def test_ambiguous_state(self):
        root, plan = self.prepared()
        r._move(root/'client', root/'quarantine'/'client')
        (root/'quarantine'/'server').mkdir()
        with self.assertRaises(ValueError):
            r._recover(root, plan)
        self.assertTrue((root/'quarantine'/'client').is_dir())
        self.assertFalse((root/'client').exists())

    def test_data_tampering(self):
        root, plan = self.prepared()
        r._move(root/'client', root/'quarantine'/'client')
        (root/'private'/'audit.db').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            r._recover(root, plan)
        self.assertTrue((root/'quarantine'/'client').is_dir())

    def test_package_tampering(self):
        root, plan = self.prepared()
        r._move(root/'client', root/'quarantine'/'client')
        (root/'server'/'unexpected').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            r._recover(root, plan)
        self.assertTrue((root/'quarantine'/'client').is_dir())

    def test_intent_tampering(self):
        root, plan = self.prepared()
        (root/'intent.json').write_text('{}')
        with self.assertRaises(ValueError):
            r._recover(root, plan)
        self.assertTrue((root/'client').is_dir())


if __name__ == '__main__':
    unittest.main()
