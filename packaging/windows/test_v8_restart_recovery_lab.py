import os
from pathlib import Path
import tempfile
import unittest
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


if __name__ == '__main__':
    unittest.main()
