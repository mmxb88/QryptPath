import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import v8_uninstall_lab as u


class Tests(unittest.TestCase):
    def test_original_packages(self):
        r = u.rehearse(os.environ['QRYPTPATH_V8_CLIENT_ZIP'], os.environ['QRYPTPATH_V7_SERVER_ZIP'])
        self.assertEqual(r['removed_package_files'], {'client': 73, 'server': 92})
        self.assertEqual(r['synthetic_data_preserved'], 8)
        self.assertTrue(r['lab_cleanup_confirmed'])
        for key in ('real_uninstall_authorized','windows_service_touched','actual_customer_data_accessed','executed_binaries'):
            self.assertFalse(r[key])

    def test_swap_refused(self):
        with self.assertRaises(ValueError):
            u.rehearse(os.environ['QRYPTPATH_V7_SERVER_ZIP'], os.environ['QRYPTPATH_V8_CLIENT_ZIP'])

    def test_second_rename_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            for role in ('client','server','private'):
                (root / role).mkdir()
                (root / role / 'marker').write_bytes(role.encode())
            before = u._inventory(root)
            move = u._move
            def fail(source, target):
                if source == root / 'server':
                    raise OSError('synthetic second rename failure')
                move(source, target)
            with patch.object(u, '_move', side_effect=fail):
                with self.assertRaises(OSError):
                    u._quarantine(root)
            self.assertEqual(u._inventory(root), before)
            self.assertFalse((root / 'quarantine').exists())

    def test_occupied_destination_preserved(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            a, b = root / 'a', root / 'b'
            a.mkdir(); b.mkdir()
            (b/'marker').write_bytes(b'keep')
            with self.assertRaises(FileExistsError):
                u._move(a,b)
            self.assertTrue(a.is_dir())
            self.assertEqual((b/'marker').read_bytes(), b'keep')

    def test_existing_quarantine_refused(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t); (root/'quarantine').mkdir()
            with self.assertRaises(FileExistsError):
                u._quarantine(root)
            self.assertTrue((root/'quarantine').is_dir())


if __name__ == '__main__':
    unittest.main()
