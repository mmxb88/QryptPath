import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace, generate_key, load_key
from qryptpath.msp_workspace import Workspace
from qryptpath.msp_workspace_cli import main

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/'examples/synthetic.json').read_bytes()

class EncryptedWorkspaceTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base=Path(t.name)
        self.path=self.base/'encrypted.db'
        self.key=secrets.token_bytes(32)
        self.w=EncryptedWorkspace.create(self.path,self.key)

    def save(self):
        return self.w.save('demo-only',RAW,'json',[60,180],0)

    def test_reopen(self):
        self.save()
        w=EncryptedWorkspace(self.path,self.key)
        self.assertEqual(w.read('demo-only',1)['report']['inventory_size'],5)
        self.assertTrue(w.integrity())

    def test_no_plaintext(self):
        self.save()
        raw=self.path.read_bytes()
        self.assertNotEqual(raw[:16],b'SQLite format 3\x00')
        self.assertNotIn(b'synthetic-ca',raw)
        import sqlite3
        with self.assertRaises(sqlite3.DatabaseError): Workspace(self.path)

    def test_wrong_key(self):
        self.save()
        before=self.path.read_bytes()
        with self.assertRaises(ValueError): EncryptedWorkspace(self.path,secrets.token_bytes(32))
        self.assertEqual(self.path.read_bytes(),before)

    def test_plaintext_refused(self):
        plain=self.base/'plain.db'
        Workspace.create(plain).save('demo-only',RAW,'json',[60,180],0)
        before=plain.read_bytes()
        with self.assertRaises(ValueError): EncryptedWorkspace(plain,self.key)
        self.assertEqual(plain.read_bytes(),before)

    def test_conflict(self):
        self.save()
        with self.assertRaises(ValueError): self.save()
        self.assertEqual(len(self.w.history('demo-only')),1)

    def test_compare(self):
        self.save()
        d=json.loads(RAW)
        d['assets'][0]['algorithm']='ML-DSA-65'
        self.w.save('demo-only',json.dumps(d).encode(),'json',[60,180],1)
        self.assertEqual(self.w.compare('demo-only',1,2)['count_delta']['quantum-vulnerable'],-1)

    def test_key_file(self):
        p=self.base/'key'
        generate_key(p)
        self.assertEqual(len(load_key(p)),32)
        with self.assertRaises(FileExistsError): generate_key(p)
        if os.name=='posix':
            p.chmod(0o644)
            with self.assertRaises(ValueError): load_key(p)

    def test_missing_driver_refuses_creation(self):
        p=self.base/'other.db'
        with patch('qryptpath.msp_encrypted_workspace.driver',side_effect=ValueError):
            with self.assertRaises(ValueError): EncryptedWorkspace.create(p,self.key)
        self.assertFalse(p.exists())

    def test_existing_file_not_overwritten(self):
        old=self.path.read_bytes()
        with self.assertRaises(FileExistsError): EncryptedWorkspace.create(self.path,self.key)
        self.assertEqual(self.path.read_bytes(),old)

    def test_cli_roundtrip(self):
        key=self.base/'cli.key'
        db=self.base/'cli.db'
        args=[str(db),'--key-file',str(key)]
        self.assertEqual(main(args+['generate-key']),0)
        self.assertEqual(main(args+['create']),0)
        self.assertEqual(main(args+['save','demo-only',str(ROOT/'examples/synthetic.json'),'--input-format','json','--horizon','60','180','--expected-revision','0']),0)
        self.assertEqual(main(args+['integrity']),0)
        self.assertEqual(main([str(db),'clients']),2)

if __name__=='__main__': unittest.main()
