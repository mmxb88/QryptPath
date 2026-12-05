import secrets
import sys
import unittest
from unittest.mock import patch
from qryptpath.msp_backup_integrated import IntegratedExternal, IntegratedRegistry
from qryptpath.msp_backup_transition import recover_transition
from qryptpath.msp_backup_keys import initialize, reference, change, key_id
import test_msp_backup_registry


@unittest.skipUnless(sys.platform == 'linux', 'Linux integrated backup lab')
class IntegratedBackupTests(unittest.TestCase):
    def setUp(self):
        self.f = test_msp_backup_registry.BackupRegistryTests('test_persistence')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        f = self.f
        self.ext = IntegratedExternal.initialize(f.path.with_name('integrated.db'),
            f.identity, f.client, f.service, reference(initialize(f.old)))
        self.path = f.path.with_name('integrated-policy.db')
        self.store = IntegratedRegistry.initialize(self.path, self.ext, f.old)

    def stage(self):
        f = self.f.f
        return self.store.stage(f.data,f.receipts,f.name,f.raw,f.state,
                                self.f.old,f.key,f.context,f.cp)

    def finish(self):
        f = self.f.f
        return self.store.finish(f.data,f.receipts,f.name,f.state,
                                 self.f.old,f.key,f.context,f.cp)

    def test_integrated_roundtrip(self):
        self.stage()
        self.store.change(self.ext.read(), new_key=self.f.new)
        self.assertTrue(self.finish()['created'])
        self.store.change(self.ext.read(), revoke=key_id(self.f.old))
        with self.assertRaises(PermissionError): self.finish()
        self.assertEqual(self.ext.read()[0],4)
        self.assertFalse(self.ext.read()[2])

    def test_failed_backup_blocks(self):
        with patch('qryptpath.msp_backup_integrated.stage',side_effect=OSError('interrupted')):
            with self.assertRaises(OSError): self.stage()
        pending = self.ext.read()
        self.assertTrue(pending[2])
        with self.assertRaises(PermissionError): self.store.change(pending,new_key=self.f.new)
        with self.assertRaises(PermissionError): recover_transition(self.path,self.ext,pending)
        self.assertEqual(self.ext.read(),pending)

    def test_backup_cannot_complete_transition(self):
        current = self.ext.read()
        successor = reference(change(initialize(self.f.old),current[1],new_key=self.f.new))
        self.ext.reserve(current,successor)
        pending = self.ext.read()
        with self.assertRaises(PermissionError):
            self.ext.end_backup(pending,'stage','snapshot.qpbk',secrets.token_hex(32))
        self.assertEqual(self.ext.read(),pending)

    def test_transition_cannot_complete_backup(self):
        current = self.ext.read()
        self.ext.begin_backup(current,'stage','snapshot.qpbk')
        pending = self.ext.read()
        successor = reference(change(initialize(self.f.old),current[1],new_key=self.f.new))
        with self.assertRaises(PermissionError): self.ext.complete(pending,successor)
        self.assertEqual(self.ext.read(),pending)

    def test_wrong_scope_and_replay(self):
        current = self.ext.read()
        ticket = self.ext.begin_backup(current,'stage','snapshot.qpbk')
        pending = self.ext.read()
        for kind,name,claim in [('finish','snapshot.qpbk',ticket),
                                ('stage','other.qpbk',ticket),
                                ('stage','snapshot.qpbk','0'*64)]:
            with self.assertRaises(PermissionError): self.ext.end_backup(pending,kind,name,claim)
        self.ext.end_backup(pending,'stage','snapshot.qpbk',ticket)
        with self.assertRaises(PermissionError):
            self.ext.end_backup(pending,'stage','snapshot.qpbk',ticket)
        self.assertEqual(self.ext.read(),(current[0]+1,current[1],False))

    def test_lost_acknowledgment_blocks(self):
        with patch.object(self.ext,'end_backup',side_effect=OSError('ack lost')):
            with self.assertRaises(OSError): self.stage()
        self.assertTrue(self.f.f.receipt.exists())
        pending = self.ext.read()
        ext = IntegratedExternal(self.ext.path,self.f.identity,self.f.client,self.f.service)
        self.assertEqual(ext.read(),pending)
        with self.assertRaises(PermissionError): IntegratedRegistry(self.path,ext)
        with self.assertRaises(PermissionError): recover_transition(self.path,ext,pending)
