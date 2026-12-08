"""Portable boundary regressions; no SQLCipher or DPAPI emulation."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qryptpath.msp_access import password_bytes
from qryptpath.msp_empty_state import (
    START, START_CONTENT, DONE, FILES, exclusive_write, verify_initial,
)


class AuditA03Tests(unittest.TestCase):
    def test_marker_oversize_rejected_before_store_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).absolute()
            for name in (*FILES, DONE):
                (root / name).write_bytes(b'fixture')
            with (root / START).open('wb') as stream:
                stream.write(START_CONTENT)
                stream.truncate(16 * 1024 * 1024)
            # Assert that the formerly unbounded Path.read_bytes is not used.
            with patch.object(Path, 'read_bytes', side_effect=AssertionError('unbounded read')):
                with patch('qryptpath.msp_empty_state.inspect_empty', side_effect=AssertionError('store access')):
                    with self.assertRaisesRegex(ValueError, 'initialization marker refused'):
                        verify_initial(root, b'a'*32, b'b'*32, b'c'*32, 'owner')
            self.assertEqual((root / START).stat().st_size, 16 * 1024 * 1024)

    def test_exclusive_write_preserves_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'private'
            exclusive_write(p, b'fixture')
            with self.assertRaises(FileExistsError):
                exclusive_write(p, b'other')
            self.assertEqual(p.read_bytes(), b'fixture')

    @unittest.skipUnless(os.name == 'posix', 'POSIX mode semantics only')
    def test_exclusive_write_restricts_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'private'
            previous = os.umask(0)
            try:
                exclusive_write(p, b'fixture')
            finally:
                os.umask(previous)
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)

    def test_password_utf8_byte_limit(self):
        self.assertEqual(len(password_bytes('é'*512)), 1024)
        self.assertEqual(len(password_bytes('é'*6)), 12)
        for value in ('x'*1025, 'é'*513, 'é'*5, 'x'*100000):
            with self.subTest(length=len(value)):
                with self.assertRaisesRegex(ValueError, 'password length'):
                    password_bytes(value)


if __name__ == '__main__':
    unittest.main()
