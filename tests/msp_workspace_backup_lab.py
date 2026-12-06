import json
import secrets
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace,generate_key,load_key
from qryptpath.msp_workspace import Workspace
from qryptpath.msp_workspace_backup import copy_workspace
from qryptpath.msp_workspace_cli import main

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/'examples/synthetic.json').read_bytes()

class BackupTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base=Path(t.name)
        self.key=secrets.token_bytes(32)
        self.source=EncryptedWorkspace.create(self.base/'source.db',self.key)
        self.source.save('demo-only',RAW,'json',[60,180],0)
        self.source.save('demo-only',RAW,'json',[60,180],1)
        self.backup=self.base/'backup.db'
        self.backup_key=secrets.token_bytes(32)

    def test_roundtrip_separate_keys(self):
        r=copy_workspace(self.source,self.backup,self.backup_key)
        self.assertEqual(r['snapshots'],2)
        self.assertFalse(r['freshness_verified'])
        self.assertFalse(r['rollback_protection'])
        with self.assertRaises(ValueError):EncryptedWorkspace(self.backup,self.key)
        b=EncryptedWorkspace(self.backup,self.backup_key)
        self.assertEqual(b.history('demo-only'),self.source.history('demo-only'))
        self.assertEqual(b.read('demo-only',2),self.source.read('demo-only',2))
        target=self.base/'restore.db'
        r2=copy_workspace(b,target,self.key)
        self.assertEqual(r2['logical_sha256'],r['logical_sha256'])
        self.assertTrue(EncryptedWorkspace(target,self.key).integrity())

    def test_source_unchanged(self):
        before=self.source.path.read_bytes()
        copy_workspace(self.source,self.backup,self.backup_key)
        self.assertEqual(self.source.path.read_bytes(),before)

    def test_no_overwrite(self):
        self.backup.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):copy_workspace(self.source,self.backup,self.backup_key)
        self.assertEqual(self.backup.read_bytes(),b'keep')
        with self.assertRaises(FileExistsError):copy_workspace(self.source,self.source.path,self.key)

    def test_plain_source_refused(self):
        p=Workspace.create(self.base/'plain.db')
        with self.assertRaises(ValueError):copy_workspace(p,self.backup,self.backup_key)
        self.assertFalse(self.backup.exists())

    def test_corrupt_logical_data_refused_before_output(self):
        with self.source.connection() as db:
            db.execute('UPDATE snapshots SET raw=? WHERE revision=1',(b'{}',))
        with self.assertRaises(ValueError):copy_workspace(self.source,self.backup,self.backup_key)
        self.assertFalse(self.backup.exists())

    def test_gap_refused(self):
        with self.source.connection() as db:db.execute('DELETE FROM snapshots WHERE revision=1')
        with self.assertRaises(ValueError):copy_workspace(self.source,self.backup,self.backup_key)
        self.assertFalse(self.backup.exists())

    def test_multiple_clients(self):
        d=json.loads(RAW)
        d['tenant']='another'
        self.source.save('another',json.dumps(d).encode(),'json',[60,180],0)
        r=copy_workspace(self.source,self.backup,self.backup_key)
        self.assertEqual(r['snapshots'],3)
        b=EncryptedWorkspace(self.backup,self.backup_key)
        self.assertEqual(b.clients(),self.source.clients())
        self.assertNotIn(b'another',self.backup.read_bytes())

    def test_cli_backup_restore(self):
        sourcekey=self.base/'source.key'
        with sourcekey.open('xb') as f:f.write(self.key)
        sourcekey.chmod(0o600)
        destkey=self.base/'backup.key'
        generate_key(destkey)
        self.assertEqual(main([str(self.source.path),'--key-file',str(sourcekey),'backup',str(self.backup),'--destination-key-file',str(destkey)]),0)
        self.assertEqual(main([str(self.backup),'--key-file',str(destkey),'restore',str(self.base/'restore.db'),'--destination-key-file',str(sourcekey)]),0)
        self.assertEqual(main([str(self.backup),'--key-file',str(destkey),'restore',str(self.source.path),'--destination-key-file',str(sourcekey)]),2)

if __name__=='__main__':unittest.main()
