import secrets
import shutil
import sqlite3
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch
from qryptpath.msp_backup_registry import BackupRegistry
from qryptpath.msp_backup_keys import initialize, reference, key_id
from qryptpath.msp_external_store import PersistentExternal
import test_msp_backup_intent


@unittest.skipUnless(sys.platform == 'linux', 'Linux backup registry lab')
class BackupRegistryTests(unittest.TestCase):
    def setUp(self):
        self.f = test_msp_backup_intent.BackupIntentTests('test_stage_and_retry')
        self.addCleanup(self.f.doCleanups); self.f.setUp()
        p = self.f.path.parent
        self.old = self.f.backup; self.new = secrets.token_bytes(32)
        self.identity = secrets.token_hex(32)
        self.client,self.service = [secrets.token_bytes(32) for _ in range(2)]
        self.ext = PersistentExternal.initialize(p/'external.db',self.identity,self.client,self.service,reference(initialize(self.old)))
        self.path = p/'policy.db'
        self.store = BackupRegistry.initialize(self.path,self.ext,self.old)

    def expected(self): return self.ext.read()

    def stage(self):
        f=self.f
        return self.store.stage(f.data,f.receipts,f.name,f.raw,f.state,self.old,f.key,f.context,f.cp)

    def finish(self):
        f=self.f
        return self.store.finish(f.data,f.receipts,f.name,f.state,self.old,f.key,f.context,f.cp)

    def test_persistence(self):
        self.store.change(self.expected(),new_key=self.new)
        ext=PersistentExternal(self.ext.path,self.identity,self.client,self.service)
        s=BackupRegistry(self.path,ext).read()
        self.assertEqual(s['policy']['keys'][key_id(self.new)],'active')
        self.assertEqual(s['generation'],1)
        self.assertNotIn(self.new,self.path.read_bytes())

    def test_stale_and_concurrent(self):
        expected=self.expected()
        def attempt(_):
            try: self.store.change(expected,new_key=secrets.token_bytes(32)); return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1)
        self.assertEqual(self.store.read()['policy']['epoch'],2)

    def test_whole_file_rollback(self):
        copy=self.path.with_suffix('.old'); shutil.copyfile(self.path,copy)
        self.store.change(self.expected(),new_key=self.new)
        shutil.copyfile(copy,self.path)
        with self.assertRaises(PermissionError): BackupRegistry(self.path,self.ext)

    def test_schema_tamper(self):
        with sqlite3.connect(self.path) as db: db.execute('CREATE TABLE extra(a)')
        db.close()
        with self.assertRaises(ValueError): self.store.read()

    def test_pending_after_commit(self):
        with patch.object(self.ext,'finish',side_effect=RuntimeError('unavailable')):
            with self.assertRaises(RuntimeError): self.store.change(self.expected(),new_key=self.new)
        self.assertTrue(self.ext.read()[2])
        with self.assertRaises(PermissionError): BackupRegistry(self.path,self.ext)

    def test_retired_and_revoked(self):
        self.stage(); self.store.change(self.expected(),new_key=self.new)
        with self.assertRaises(PermissionError): self.stage()
        self.assertTrue(self.finish()['created'])
        self.store.change(self.expected(),revoke=key_id(self.old))
        with self.assertRaises(PermissionError): self.finish()
        self.assertFalse(self.ext.read()[2])

    def test_operation_serializes_revocation(self):
        entered=Event(); release=Event()
        from qryptpath.msp_backup_intent import stage as real_stage
        def paused(*args):
            entered.set()
            if not release.wait(5): raise TimeoutError('test barrier')
            return real_stage(*args)
        previous=self.expected()
        with patch('qryptpath.msp_backup_registry.stage',side_effect=paused):
            with ThreadPoolExecutor(max_workers=2) as pool:
                a=pool.submit(self.stage)
                try:
                    self.assertTrue(entered.wait(5)); self.assertTrue(self.ext.read()[2])
                    b=pool.submit(self.store.change,previous,revoke=key_id(self.old))
                finally: release.set()
                a.result(timeout=10)
                with self.assertRaises(PermissionError): b.result(timeout=10)
        self.store.change(self.expected(),revoke=key_id(self.old))
        with self.assertRaises(PermissionError): self.finish()

    def test_operation_error_blocks(self):
        with patch('qryptpath.msp_backup_registry.stage',side_effect=OSError('interrupted')):
            with self.assertRaises(OSError): self.stage()
        self.assertTrue(self.ext.read()[2])
        with self.assertRaises(PermissionError): self.store.read()
