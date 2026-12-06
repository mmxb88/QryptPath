import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import v8_scratch_permissions as p


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_real(self):
        result = p.check_scratch(self.root)
        self.assertTrue(result['temporary_create_read_delete_verified'])
        self.assertTrue(result['cleanup_confirmed'])
        for key in ('installation_permissions_verified', 'windows_acl_verified', 'service_registration_authorized', 'installation_authorized'):
            self.assertIs(result[key], False)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_files_preserved(self):
        existing = self.root / 'probe.bin'
        existing.write_bytes(b'keep')
        p.check_scratch(self.root)
        self.assertEqual(list(self.root.iterdir()), [existing])
        self.assertEqual(existing.read_bytes(), b'keep')

    def test_missing(self):
        with self.assertRaises(FileNotFoundError):
            p.check_scratch(self.root / 'missing')
        self.assertEqual(list(self.root.iterdir()), [])

    def test_low_space(self):
        with patch.object(p, 'probe', return_value={'scratch_space_sufficient': False}), patch.object(p.tempfile, 'TemporaryDirectory') as create:
            with self.assertRaises(OSError):
                p.check_scratch(self.root)
            create.assert_not_called()

    def test_link_refused(self):
        target = self.root / 'target'; target.mkdir()
        link = self.root / 'link'; link.symlink_to(target, target_is_directory=True)
        with self.assertRaises(ValueError):
            p.check_scratch(link)
        self.assertEqual(list(target.iterdir()), [])

    def test_creation_denied(self):
        with patch.object(p.tempfile, 'TemporaryDirectory', side_effect=PermissionError('synthetic')):
            with self.assertRaises(PermissionError):
                p.check_scratch(self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_partial_write_cleanup(self):
        def fail(root):
            (root / 'probe.bin').write_bytes(b'partial')
            raise OSError('synthetic')
        with patch.object(p, '_exercise', side_effect=fail):
            with self.assertRaises(OSError):
                p.check_scratch(self.root)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_exclusive_create(self):
        existing = self.root / 'probe.bin'; existing.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):
            p._exercise(self.root)
        self.assertEqual(existing.read_bytes(), b'keep')

    def test_fsync_failure_cleanup(self):
        with patch.object(p.os, 'fsync', side_effect=OSError('synthetic')):
            with self.assertRaises(OSError):
                p.check_scratch(self.root)
        self.assertEqual(list(self.root.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
