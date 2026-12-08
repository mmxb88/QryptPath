"""Regression checks for key-file admission; no SQLCipher dependency."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qryptpath.msp_encrypted_workspace import generate_key, load_key


class AuditA07KeyFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'key.bin'
        generate_key(self.path)

    def test_generated_key_roundtrip_and_no_overwrite(self):
        expected = self.path.read_bytes()
        self.assertEqual(len(expected), 32)
        self.assertEqual(load_key(self.path), expected)
        with self.assertRaises(FileExistsError):
            generate_key(self.path)
        self.assertEqual(load_key(self.path), expected)

    def test_invalid_lengths(self):
        for size in (0, 31, 33, 4096):
            with self.subTest(size=size):
                self.path.write_bytes(b'x' * size)
                with self.assertRaises(ValueError):
                    load_key(self.path)

    def test_missing_and_directory(self):
        for path in (self.path.with_name('missing'), self.path.parent):
            with self.assertRaises(ValueError):
                load_key(path)

    def test_hardlink_refused(self):
        alias = self.path.with_name('alias')
        os.link(self.path, alias)
        for path in (self.path, alias):
            with self.assertRaises(ValueError):
                load_key(path)

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink/permission semantics')
    def test_symlink_and_public_permissions_refused(self):
        alias = self.path.with_name('alias')
        alias.symlink_to(self.path)
        with self.assertRaises(ValueError):
            load_key(alias)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            load_key(self.path)

    def test_replacement_between_stat_and_open_refused(self):
        original_open = os.open
        alternate = self.path.with_name('alternate')
        generate_key(alternate)

        def replace_then_open(path, flags):
            os.replace(alternate, path)
            return original_open(path, flags)

        with patch('qryptpath.msp_encrypted_workspace.os.open', side_effect=replace_then_open):
            with self.assertRaises(ValueError):
                load_key(self.path)


if __name__ == '__main__':
    unittest.main()
