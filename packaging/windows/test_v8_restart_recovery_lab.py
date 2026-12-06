import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import v8_restart_recovery_lab as r


class Tests(unittest.TestCase):
    def setUp(self):
        self.client = os.environ['QRYPTPATH_V8_CLIENT_ZIP']
        self.server = os.environ['QRYPTPATH_V7_SERVER_ZIP']

    def test_fresh_process_recovery(self):
        for n in (0, 1, 2):
            with self.subTest(moved=n):
                result = r.rehearse(self.client, self.server, n)
                self.assertEqual([x['restored_roles'] for x in result['fresh_process_reports']], [n, 0])
                self.assertTrue(result['cleanup_confirmed'])
                self.assertFalse(result['native_windows_qualified'])

    def prepared(self):
        tmp = tempfile.TemporaryDirectory(prefix='qryptpath-restart-lab-')
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        return root, r.prepare(root, self.client, self.server)

    def test_wrong_digest(self):
        root, digest = self.prepared()
        self.assertNotEqual(r.run_child(root, 'recover', '0'*64).returncode, 0)

    def test_modified_intent(self):
        root, digest = self.prepared()
        (root/'intent.json').write_bytes(b'{}')
        self.assertNotEqual(r.run_child(root, 'recover', digest).returncode, 0)

    def test_unexpected_quarantine(self):
        root, digest = self.prepared()
        r._move(root/'client', root/'quarantine'/'client')
        (root/'quarantine'/'extra').mkdir()
        self.assertNotEqual(r.run_child(root, 'recover', digest).returncode, 0)
        self.assertFalse((root/'client').exists())

    def test_link_refused(self):
        root, digest = self.prepared()
        p = root/'private'/'extra'
        p.symlink_to(root/'private'/'audit.db')
        self.assertNotEqual(r.run_child(root, 'recover', digest).returncode, 0)

    def test_hard_link_refused(self):
        root, digest = self.prepared()
        os.link(root/'private'/'audit.db', root/'private'/'extra')
        self.assertNotEqual(r.run_child(root, 'recover', digest).returncode, 0)


    def test_interrupt_wrong_digest(self):
        root, digest = self.prepared()
        result = r.run_child(root, 'interrupt', '0'*64 + ':1')
        self.assertNotEqual(result.returncode, 73)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((root/'client').is_dir())
        self.assertEqual(list((root/'quarantine').iterdir()), [])

    def test_interrupt_nonempty_quarantine(self):
        root, digest = self.prepared()
        r._move(root/'client', root/'quarantine'/'client')
        result = r.run_child(root, 'interrupt', digest + ':2')
        self.assertNotEqual(result.returncode, 73)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((root/'server').is_dir())
        self.assertTrue((root/'quarantine'/'client').is_dir())

    def test_walk_error_not_suppressed(self):
        root, digest = self.prepared()
        def denied(path, *, followlinks, onerror):
            onerror(PermissionError('synthetic traversal failure'))
            return iter(())
        with patch.object(r.os, 'walk', side_effect=denied):
            with self.assertRaises(PermissionError):
                r.recover(root, digest)
        self.assertTrue((root/'client').is_dir())
        self.assertTrue((root/'server').is_dir())


if __name__ == '__main__':
    unittest.main()
