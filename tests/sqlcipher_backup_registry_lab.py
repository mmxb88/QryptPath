"""Opt-in integrated encrypted backup admission and publication tests."""
import secrets
import unittest
from unittest.mock import patch
from qryptpath.msp_cipher_backup_registry import CipherBackupRegistry, CipherBackupExternal
from qryptpath.msp_backup_encrypted import recover_encrypted_transition
from qryptpath.msp_backup_keys import initialize, reference, key_id
import sqlcipher_backup_lab


class CipherRegistryLab(unittest.TestCase):
    def setUp(self):
        self.f=sqlcipher_backup_lab.CipherBackupLab('test_roundtrip_preserves_ciphertext')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.p=self.f.f.path.parent
        self.r,self.receipt,self.new=[secrets.token_bytes(32) for _ in range(3)]
        self.identity=secrets.token_hex(32)
        self.client,self.service=[secrets.token_bytes(32) for _ in range(2)]
        self.ext=CipherBackupExternal.initialize(self.p/'root.db',self.identity,
            self.client,self.service,reference(initialize(self.f.b)))
        self.policy=self.p/'policy.db'
        self.store=CipherBackupRegistry.initialize(self.policy,self.ext,self.f.b,self.r)
        self.data=self.p/'data'; self.data.mkdir(mode=0o700)
        self.receipts=self.p/'receipts'; self.receipts.mkdir(mode=0o700)
        self.name='snapshot.qpbk'

    def stage(self, **kw):
        f=self.f
        return self.store.stage_cipher(self.data,self.receipts,self.name,
            f.f.path,f.f.a,kw.get('storage',f.f.s),kw.get('backup',f.b),
            self.receipt,f.context,kw.get('expected',f.cp))

    def finish(self, **kw):
        f=self.f
        return self.store.finish_cipher(self.data,self.receipts,self.name,
            f.f.a,kw.get('storage',f.f.s),kw.get('backup',f.b),
            self.receipt,f.context,kw.get('expected',f.cp))

    def test_roundtrip_and_retry(self):
        before=self.f.f.path.read_bytes()
        env=self.stage()
        final=self.data/self.name
        self.assertFalse(final.exists())
        self.assertTrue(self.finish()['created'])
        self.assertFalse(self.finish()['created'])
        self.assertEqual(final.read_bytes(),(self.data/env['payload']['temporary']).read_bytes())
        self.assertEqual(self.f.f.path.read_bytes(),before)
        self.assertEqual(self.ext.read()[0],3)

    def test_retirement_and_revocation(self):
        self.stage()
        self.store.change(self.ext.read(),new_key=self.new)
        with self.assertRaises(PermissionError): self.stage()
        self.assertTrue(self.finish()['created'])
        self.store.change(self.ext.read(),revoke=key_id(self.f.b))
        with self.assertRaises(PermissionError): self.finish()
        self.assertFalse(self.ext.read()[2])

    def test_legacy_denied(self):
        f=self.f
        before=self.ext.read()
        with self.assertRaises(PermissionError):
            self.store.stage(self.data,self.receipts,self.name,b'legacy',f.f.a,f.b,self.receipt,f.context,f.cp)
        with self.assertRaises(ValueError):
            self.ext.begin_backup(before,'stage',self.name)
        self.assertEqual(self.ext.read(),before)

    def test_key_reuse_preclaim(self):
        before=self.ext.read()
        with self.assertRaises(ValueError): self.stage(storage=self.r)
        self.assertEqual(self.ext.read(),before)
        self.assertFalse(any(self.data.iterdir()))

    def test_receipt_tamper_blocks(self):
        self.stage()
        receipt=self.receipts/(self.name+'.intent')
        raw=bytearray(receipt.read_bytes())
        # Replace one hexadecimal digit of the canonical MAC, retaining JSON.
        i=raw.index(b'"mac":"')+7
        raw[i]=ord('1') if raw[i]==ord('0') else ord('0')
        receipt.write_bytes(raw)
        with self.assertRaises(PermissionError): self.finish()
        self.assertTrue(self.ext.read()[2])
        self.assertFalse((self.data/self.name).exists())

    def test_storage_scope_mismatch(self):
        self.stage()
        with self.assertRaises(PermissionError): self.finish(storage=secrets.token_bytes(32))
        self.assertTrue(self.ext.read()[2])
        self.assertFalse((self.data/self.name).exists())

    def test_lost_acknowledgment_blocks(self):
        with patch.object(self.ext,'end_backup',side_effect=OSError('interrupted')):
            with self.assertRaises(OSError): self.stage()
        pending=self.ext.read()
        self.assertTrue(pending[2])
        self.assertTrue((self.receipts/(self.name+'.intent')).exists())
        with self.assertRaises(PermissionError):
            recover_encrypted_transition(self.policy,self.ext,self.r,pending)
        ext=CipherBackupExternal(self.ext.path,self.identity,self.client,self.service)
        with self.assertRaises(PermissionError):
            CipherBackupRegistry(self.policy,ext,self.r)

    def test_corrupt_stage_refused(self):
        env=self.stage()
        path=self.data/env['payload']['temporary']
        raw=bytearray(path.read_bytes()); raw[-1]^=1; path.write_bytes(raw)
        with self.assertRaises(PermissionError): self.finish()
        self.assertFalse((self.data/self.name).exists())
        self.assertTrue(self.ext.read()[2])
