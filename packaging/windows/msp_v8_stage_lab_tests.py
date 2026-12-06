"""Offline staging and cleanup tests using the original retained archives."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import v8_stage_lab as stage


class StageTests(unittest.TestCase):
    def setUp(self):
        self.client = Path(os.environ['QRYPTPATH_V8_CLIENT_ZIP'])
        self.server = Path(os.environ['QRYPTPATH_V7_SERVER_ZIP'])

    def test_real(self):
        r = stage.rehearse(self.client, self.server)
        self.assertEqual(r['files'], {'client': 73, 'server': 92})
        self.assertTrue(r['cleanup_confirmed'])
        self.assertFalse(r['installation_authorized'])
        self.assertFalse(r['executed'])

    def test_swapped(self):
        with self.assertRaises(ValueError):
            stage.rehearse(self.server, self.client)

    def test_failure_cleans_partial_tree(self):
        original = stage._write_member
        seen = []
        def fail(path, data):
            seen.append(path)
            original(path, data)
            if len(seen) == 74:
                raise OSError('synthetic write failure')
        with patch.object(stage, '_write_member', side_effect=fail):
            with self.assertRaises(OSError):
                stage.rehearse(self.client, self.server)
        self.assertEqual(len(seen), 74)
        self.assertTrue(all(not p.exists() for p in seen))
        roots = [p for p in seen[0].parents if p.name.startswith('qryptpath-stage-')]
        self.assertEqual(len(roots), 1)
        self.assertFalse(roots[0].exists())

    def test_originals_preserved(self):
        before = [hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.client, self.server)]
        stage.rehearse(self.client, self.server)
        self.assertEqual(before, [hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.client, self.server)])

    def test_modified_rejected_before_staging(self):
        with tempfile.TemporaryDirectory() as t:
            changed = Path(t) / 'modified.zip'
            b = bytearray(self.client.read_bytes()); b[100] ^= 1; changed.write_bytes(b)
            with patch.object(stage, '_stage') as work:
                with self.assertRaises(ValueError):
                    stage.rehearse(changed, self.server)
                work.assert_not_called()

    def test_exclusive_write(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / 'existing'
            path.write_bytes(b'keep')
            with self.assertRaises(FileExistsError):
                stage._write_member(path, b'overwrite')
            self.assertEqual(path.read_bytes(), b'keep')


if __name__ == '__main__':
    unittest.main()
