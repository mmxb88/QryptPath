"""Explicit SQLCipher integration suite, outside ordinary test discovery."""
import secrets
import sqlite3
import shutil
import unittest
from unittest.mock import patch
from sqlcipher3 import dbapi2 as cipher
from qryptpath.msp_backup_encrypted import EncryptedRegistry, recover_encrypted_transition
from qryptpath.msp_backup_integrated import IntegratedExternal
from qryptpath.msp_backup_keys import initialize, reference, key_id
import test_msp_backup_registry


class EncryptedRegistryLab(unittest.TestCase):
    def setUp(self):
        self.f = test_msp_backup_registry.BackupRegistryTests('test_persistence')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        f = self.f
        self.ext = IntegratedExternal.initialize(f.path.with_name('encrypted-external.db'),
            f.identity,f.client,f.service,reference(initialize(f.old)))
        self.dir = f.path.parent/'encrypted'
        self.dir.mkdir(mode=0o700)
        self.path = self.dir/'policy.db'
        self.key = secrets.token_bytes(32)
        self.store = EncryptedRegistry.initialize(self.path,self.ext,f.old,self.key)

    def stage(self):
        f=self.f.f
        return self.store.stage(f.data,f.receipts,f.name,f.raw,f.state,self.f.old,f.key,f.context,f.cp)

    def finish(self):
        f=self.f.f
        return self.store.finish(f.data,f.receipts,f.name,f.state,self.f.old,f.key,f.context,f.cp)

    def test_encrypted_roundtrip(self):
        self.stage()
        self.store.change(self.ext.read(),new_key=self.f.new)
        self.store=EncryptedRegistry(self.path,self.ext,self.key)
        self.assertTrue(self.finish()['created'])
        self.store.change(self.ext.read(),revoke=key_id(self.f.old))
        with self.assertRaises(PermissionError): self.finish()
        self.assertEqual(self.ext.read()[0],4)
        raw=self.path.read_bytes()
        self.assertNotEqual(raw[:16],b'SQLite format 3\x00')
        self.assertNotIn(key_id(self.f.new).encode(),raw)
        db=sqlite3.connect(self.path)
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute('SELECT body FROM policy').fetchone()
        finally: db.close()

    def test_wrong_key(self):
        before=self.ext.read()
        with self.assertRaises(cipher.DatabaseError):
            EncryptedRegistry(self.path,self.ext,secrets.token_bytes(32))
        self.assertEqual(self.ext.read(),before)

    def test_plaintext_and_missing_refused(self):
        plain=self.dir/'plain.db'
        shutil.copyfile(self.f.path,plain); plain.chmod(0o600)
        before=plain.read_bytes()
        with self.assertRaises(PermissionError): EncryptedRegistry(plain,self.ext,self.key)
        self.assertEqual(plain.read_bytes(),before)
        missing=self.dir/'missing.db'
        with self.assertRaises(FileNotFoundError): EncryptedRegistry(missing,self.ext,self.key)
        self.assertFalse(missing.exists())

    def test_no_backend_fallback(self):
        before=self.path.read_bytes()
        with patch('qryptpath.msp_backup_encrypted._driver',side_effect=ImportError('no backend')):
            with self.assertRaises(ImportError): EncryptedRegistry(self.path,self.ext,self.key)
            p=self.dir/'new.db'
            with self.assertRaises(ImportError): EncryptedRegistry.initialize(p,self.ext,self.f.old,self.key)
            self.assertFalse(p.exists())
        self.assertEqual(self.path.read_bytes(),before)

    def test_rollback_refused(self):
        old=self.path.read_bytes()
        self.store.change(self.ext.read(),new_key=self.f.new)
        self.path.write_bytes(old)
        with self.assertRaises(PermissionError): EncryptedRegistry(self.path,self.ext,self.key)

    def test_exact_transition_recovery(self):
        with patch.object(self.ext,'complete',side_effect=OSError('interrupted')):
            with self.assertRaises(OSError): self.store.change(self.ext.read(),new_key=self.f.new)
        pending=self.ext.read()
        self.assertTrue(pending[2])
        with self.assertRaises(PermissionError): EncryptedRegistry(self.path,self.ext,self.key)
        result=recover_encrypted_transition(self.path,self.ext,self.key,pending)
        self.assertFalse(result['runtime_authorized'])
        self.assertEqual(EncryptedRegistry(self.path,self.ext,self.key).read()['generation'],1)

    def test_pending_backup_not_transition(self):
        with patch.object(self.ext,'end_backup',side_effect=OSError('interrupted')):
            with self.assertRaises(OSError): self.stage()
        pending=self.ext.read()
        with self.assertRaises(PermissionError):
            recover_encrypted_transition(self.path,self.ext,self.key,pending)
        self.assertEqual(self.ext.read(),pending)

    def test_permissions_and_key_separation(self):
        with self.assertRaises(ValueError): self.store.change(self.ext.read(),new_key=self.key)
        with self.assertRaises(ValueError):
            EncryptedRegistry.initialize(self.dir/'same.db',self.ext,self.f.old,self.f.old)
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError): EncryptedRegistry(self.path,self.ext,self.key)
        self.path.chmod(0o600)
        alias=self.dir/'alias.db'; alias.symlink_to(self.path)
        with self.assertRaises(PermissionError): EncryptedRegistry(alias,self.ext,self.key)
