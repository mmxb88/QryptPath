"""Opt-in offline policy migration tests using synthetic fixtures."""
import os
import secrets
import sqlite3
import unittest
from unittest.mock import patch
from qryptpath.msp_backup_migrate import migrate_copy
from qryptpath.msp_backup_encrypted import EncryptedRegistry
from qryptpath.msp_backup_integrated import IntegratedExternal, IntegratedRegistry
from qryptpath.msp_backup_keys import initialize, reference, key_id
import test_msp_backup_registry


class MigrationLab(unittest.TestCase):
    def setUp(self):
        self.f=test_msp_backup_registry.BackupRegistryTests('test_persistence')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        f=self.f
        self.ext=IntegratedExternal.initialize(f.path.with_name('migration-external.db'),
            f.identity,f.client,f.service,reference(initialize(f.old)))
        self.src=f.path.with_name('migration-source.db')
        self.store=IntegratedRegistry.initialize(self.src,self.ext,f.old)
        self.store.change(self.ext.read(),new_key=f.new)
        self.dest=self.src.with_name('migration-encrypted.db')
        self.key=secrets.token_bytes(32)
        self.expected=self.ext.read()

    def migrate(self, **kwargs):
        return migrate_copy(self.src,self.dest,self.ext,kwargs.get('key',self.key),
                            kwargs.get('expected',self.expected))

    def test_history_preserved_without_activation(self):
        before=self.src.read_bytes()
        result=self.migrate()
        self.assertFalse(result['activation_authorized'])
        self.assertFalse(result['runtime_authorized'])
        self.assertTrue(result['source_retained'])
        self.assertEqual(self.src.read_bytes(),before)
        self.assertEqual(self.ext.read(),self.expected)
        raw=self.dest.read_bytes()
        self.assertNotEqual(raw[:16],b'SQLite format 3\x00')
        self.assertNotIn(key_id(self.f.new).encode(),raw)
        self.assertEqual(EncryptedRegistry(self.dest,self.ext,self.key).read(),self.store.read())

    def test_existing_destination_unchanged(self):
        self.dest.write_bytes(b'existing')
        with self.assertRaises(FileExistsError): self.migrate()
        self.assertEqual(self.dest.read_bytes(),b'existing')

    def test_stale_expected(self):
        with self.assertRaises(PermissionError):
            self.migrate(expected=(0,self.expected[1],False))
        self.assertFalse(self.dest.exists())

    def test_pending_refused(self):
        self.ext.begin_backup(self.expected,'stage','sample.qpbk')
        with self.assertRaises(PermissionError): self.migrate()
        self.assertFalse(self.dest.exists())

    def test_reused_storage_key(self):
        with self.assertRaises(PermissionError): self.migrate(key=self.f.old)
        self.assertFalse(self.dest.exists())

    def test_schema_tamper(self):
        db=sqlite3.connect(self.src)
        try: db.execute('CREATE TABLE extra(x)'); db.commit()
        finally: db.close()
        with self.assertRaises(ValueError): self.migrate()
        self.assertFalse(self.dest.exists())

    def test_sidecar_refused(self):
        sidecar=self.src.with_name(self.src.name+'-wal')
        sidecar.write_bytes(b'placeholder')
        with self.assertRaises(PermissionError): self.migrate()
        self.assertFalse(self.dest.exists())

    def test_external_change_leaves_unqualified_copy(self):
        before=self.src.read_bytes()
        changed=(self.expected[0]+1,self.expected[1],False)
        with patch.object(self.ext,'read',side_effect=[self.expected,changed]):
            with self.assertRaisesRegex(PermissionError,'changed'): self.migrate()
        self.assertTrue(self.dest.exists())
        self.assertEqual(self.src.read_bytes(),before)
        self.assertEqual(self.ext.read(),self.expected)
