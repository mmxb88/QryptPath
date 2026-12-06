"""Native Windows DPAPI acceptance with actual SQLCipher workspace."""
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_windows_dpapi import protect_key,load_protected_key,main
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace,load_key

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/'examples/synthetic.json').read_bytes()

class DPAPITests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base=Path(t.name)
        self.key=secrets.token_bytes(32)
        self.path=self.base/'key.dpapi'

    def test_roundtrip(self):
        protect_key(self.key,self.path)
        self.assertEqual(load_protected_key(self.path),self.key)
        self.assertNotIn(self.key,self.path.read_bytes())

    def test_no_overwrite(self):
        protect_key(self.key,self.path)
        before=self.path.read_bytes()
        with self.assertRaises(FileExistsError):protect_key(secrets.token_bytes(32),self.path)
        self.assertEqual(self.path.read_bytes(),before)

    def test_tamper_refused(self):
        protect_key(self.key,self.path)
        data=bytearray(self.path.read_bytes())
        data[-1]^=1
        self.path.write_bytes(data)
        with self.assertRaises(ValueError):load_protected_key(self.path)

    def test_raw_key_refused(self):
        self.path.write_bytes(self.key)
        with self.assertRaises(ValueError):load_protected_key(self.path)

    def test_workspace(self):
        protect_key(self.key,self.path)
        db=self.base/'workspace.db'
        w=EncryptedWorkspace.create(db,load_protected_key(self.path))
        w.save('demo-only',RAW,'json',[60,180],0)
        reopened=EncryptedWorkspace(db,load_protected_key(self.path))
        self.assertEqual(reopened.read('demo-only',1)['report']['inventory_size'],5)
        self.assertTrue(reopened.integrity())

    def test_cli_wrap_preserves_source(self):
        raw=self.base/'raw.key'
        raw.write_bytes(self.key)
        self.assertEqual(main(['wrap',str(self.path),'--source-key',str(raw)]),0)
        self.assertEqual(main(['verify',str(self.path)]),0)
        self.assertEqual(raw.read_bytes(),self.key)
        self.assertEqual(load_protected_key(self.path),self.key)

    def test_cli_generate(self):
        self.assertEqual(main(['generate',str(self.path)]),0)
        self.assertEqual(len(load_protected_key(self.path)),32)

if __name__=='__main__':unittest.main()
