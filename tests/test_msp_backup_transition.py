import secrets
import sqlite3
import sys
import unittest
from unittest.mock import patch
from qryptpath.msp_backup_transition import TransitionExternal, TransitionRegistry, recover_transition
from qryptpath.msp_backup_keys import initialize, reference, change, key_id
from qryptpath.msp_sqlite import encode
import test_msp_backup_registry


@unittest.skipUnless(sys.platform == 'linux', 'Linux policy transition lab')
class BackupTransitionTests(unittest.TestCase):
    def setUp(self):
        self.f = test_msp_backup_registry.BackupRegistryTests('test_persistence')
        self.addCleanup(self.f.doCleanups); self.f.setUp()
        f = self.f
        self.ext = TransitionExternal.initialize(f.path.with_name('transition.db'), f.identity, f.client, f.service, reference(initialize(f.old)))
        self.path = f.path.with_name('transition-policy.db')
        self.store = TransitionRegistry.initialize(self.path, self.ext, f.old)

    def interrupt(self):
        with patch.object(self.ext, 'complete', side_effect=OSError('interrupted')):
            with self.assertRaises(OSError): self.store.change(self.ext.read(), new_key=self.f.new)
        return self.ext.read()

    def test_normal(self):
        self.store.change(self.ext.read(), new_key=self.f.new)
        self.assertEqual(self.store.read()['policy']['keys'][key_id(self.f.new)], 'active')

    def test_exact_recovery(self):
        pending = self.interrupt()
        ext = TransitionExternal(self.ext.path, self.f.identity, self.f.client, self.f.service)
        result = recover_transition(self.path, ext, pending)
        self.assertFalse(result['runtime_authorized'])
        self.assertEqual(self.store.read()['generation'], 1)
        with self.assertRaises(PermissionError): recover_transition(self.path, ext, pending)

    def test_uncommitted_denied(self):
        current = self.ext.read()
        self.ext.reserve(current, reference(change(initialize(self.f.old),current[1],new_key=self.f.new)))
        with self.assertRaises(PermissionError): recover_transition(self.path,self.ext,self.ext.read())
        self.assertTrue(self.ext.read()[2])

    def test_divergent_successor(self):
        pending = self.interrupt()
        divergent = change(initialize(self.f.old),pending[1],new_key=secrets.token_bytes(32))
        with sqlite3.connect(self.path) as db: db.execute('UPDATE policy SET body=?',(encode(divergent),))
        db.close()
        with self.assertRaises(PermissionError): recover_transition(self.path,self.ext,pending)
        self.assertEqual(self.ext.read(),pending)

    def test_stale_generation(self):
        pending = self.interrupt()
        with self.assertRaises(PermissionError): recover_transition(self.path,self.ext,(pending[0]+1,pending[1],True))
        self.assertEqual(self.ext.read(),pending)

    def test_generic_interfaces_denied(self):
        with self.assertRaises(PermissionError): self.ext.claim(self.ext.read())
        with self.assertRaises(PermissionError): self.ext.finish('0'*64,'1'*64)
        f=self.f.f
        with self.assertRaises(PermissionError): self.store.stage(f.data,f.receipts,f.name,f.raw,f.state,f.backup,f.key,f.context,f.cp)
        self.assertFalse(self.ext.read()[2])

    def test_wrong_reference(self):
        pending = self.interrupt()
        with self.assertRaises(PermissionError): self.ext.complete(pending,'f'*64)
        self.assertEqual(self.ext.read(),pending)

    def test_schema_tamper(self):
        pending = self.interrupt()
        with sqlite3.connect(self.path) as db: db.execute('CREATE TABLE extra(x)')
        db.close()
        with self.assertRaises(ValueError): recover_transition(self.path,self.ext,pending)
        self.assertEqual(self.ext.read(),pending)
