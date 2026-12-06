"""Offline acceptance against exact retained archives supplied by the operator."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

script=Path(__file__).resolve().parents[1]/'packaging/windows/v8_install_preflight.py'
spec=importlib.util.spec_from_file_location('preflight',script)
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)

class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.c=Path(os.environ['QRYPTPATH_V8_CLIENT_ZIP'])
        self.s=Path(os.environ['QRYPTPATH_V7_SERVER_ZIP'])
    def test_real(self):
        r=p.preflight(self.c,self.s)
        self.assertEqual([x['files'] for x in r['packages']],[73,92])
        self.assertFalse(r['installation_authorized']);self.assertFalse(r['executed'])
    def test_swapped(self):
        with self.assertRaises(ValueError):p.preflight(self.s,self.c)
    def test_modified(self):
        with tempfile.TemporaryDirectory() as t:
            x=Path(t)/'changed.zip';b=bytearray(self.c.read_bytes());b[100]^=1;x.write_bytes(b)
            with self.assertRaises(ValueError):p.inspect_archive(x,'client')
    def test_missing(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(FileNotFoundError):p.inspect_archive(Path(t)/'missing.zip','client')
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as t:
            x=Path(t)/'link.zip';x.symlink_to(self.c.resolve())
            with self.assertRaises(ValueError):p.inspect_archive(x,'client')
    def test_directory(self):
        with self.assertRaises(ValueError):p.inspect_archive(self.c.parent,'client')
    def test_oversized(self):
        with tempfile.TemporaryDirectory() as t:
            x=Path(t)/'large.zip'
            with x.open('wb') as f:f.truncate(p.MAX_ARCHIVE+1)
            with self.assertRaises(ValueError):p.inspect_archive(x,'client')

if __name__=='__main__':unittest.main()
