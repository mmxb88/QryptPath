"""Explicit offline storage-key rotation preparation laboratory."""
import secrets
import unittest
from unittest.mock import patch
from sqlcipher3 import dbapi2 as cipher
from qryptpath.msp_backup_encrypted import EncryptedRegistry
from qryptpath.msp_backup_rekey import rotate_copy
from qryptpath.msp_backup_keys import key_id
import sqlcipher_registry_lab


class RekeyLab(unittest.TestCase):
    def setUp(self):
        self.f = sqlcipher_registry_lab.EncryptedRegistryLab('test_encrypted_roundtrip')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.f.store.change(self.f.ext.read(),new_key=self.f.f.new)
        self.src = self.f.path
        self.dst = self.src.with_name('rotated.db')
        self.old = self.f.key
        self.new = secrets.token_bytes(32)
        self.expected = self.f.ext.read()

    def rotate(self, old=None, new=None, expected=None):
        return rotate_copy(self.src,self.dst,self.f.ext,
                           self.old if old is None else old,
                           self.new if new is None else new,
                           self.expected if expected is None else expected)

    def test_exact_copy_and_key_separation(self):
        before=self.src.read_bytes()
        result=self.rotate()
        self.assertFalse(result['activation_authorized'])
        self.assertFalse(result['runtime_authorized'])
        self.assertFalse(result['old_key_revoked'])
        self.assertTrue(result['source_retained'])
        self.assertEqual(self.src.read_bytes(),before)
        self.assertEqual(self.f.ext.read(),self.expected)
        self.assertNotEqual(self.dst.read_bytes(),before)
        self.assertNotIn(key_id(self.f.f.new).encode(),self.dst.read_bytes())
        self.assertEqual(EncryptedRegistry(self.dst,self.f.ext,self.new).read(),self.f.store.read())
        with self.assertRaises(cipher.DatabaseError):
            EncryptedRegistry(self.dst,self.f.ext,self.old)
        with self.assertRaises(cipher.DatabaseError):
            EncryptedRegistry(self.src,self.f.ext,self.new)

    def test_wrong_source_key(self):
        before=self.src.read_bytes()
        with self.assertRaises(cipher.DatabaseError): self.rotate(old=secrets.token_bytes(32))
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(),before)

    def test_key_reuse(self):
        with self.assertRaises(ValueError): self.rotate(new=self.old)
        for key in (self.f.f.old,self.f.f.new):
            with self.assertRaises(PermissionError): self.rotate(new=key)
        self.assertFalse(self.dst.exists())

    def test_no_overwrite_or_inplace(self):
        self.dst.write_bytes(b'existing')
        with self.assertRaises(FileExistsError): self.rotate()
        self.assertEqual(self.dst.read_bytes(),b'existing')
        before=self.src.read_bytes()
        with self.assertRaises(ValueError):
            rotate_copy(self.src,self.src,self.f.ext,self.old,self.new,self.expected)
        self.assertEqual(self.src.read_bytes(),before)

    def test_stale_reference(self):
        with self.assertRaises(PermissionError):
            self.rotate(expected=(0,self.expected[1],False))
        self.assertFalse(self.dst.exists())

    def test_pending_reference(self):
        self.f.ext.begin_backup(self.expected,'stage','sample.qpbk')
        with self.assertRaises(PermissionError): self.rotate()
        self.assertFalse(self.dst.exists())

    def test_sidecars_refused(self):
        for p in (self.src,self.dst):
            side=p.with_name(p.name+'-journal')
            side.write_bytes(b'placeholder')
            try:
                with self.assertRaises(PermissionError): self.rotate()
                self.assertFalse(self.dst.exists())
            finally: side.unlink()

    def test_external_change_before_publication_leaves_no_destination(self):
        before=self.src.read_bytes()
        changed=(self.expected[0]+1,self.expected[1],False)
        with patch.object(self.f.ext,'read',side_effect=[self.expected,changed]):
            with self.assertRaisesRegex(PermissionError,'changed'): self.rotate()
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(),before)
        self.assertEqual(self.f.ext.read(),self.expected)

    def test_failure_during_build_leaves_no_destination(self):
        before=self.src.read_bytes()
        with patch('qryptpath.msp_backup_rekey._connect',side_effect=RuntimeError('injected failure')):
            with self.assertRaisesRegex(RuntimeError,'injected'):
                self.rotate()
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(),before)
        self.assertEqual(list(self.dst.parent.glob('.qryptpath-rekey-*')),[])
        self.assertTrue(self.rotate()['source_retained'])

    def test_concurrent_destination_preserved(self):
        import os
        original=os.link
        def competing(staged,dst,**kwargs):
            self.dst.write_bytes(b'other writer')
            return original(staged,dst,**kwargs)
        with patch('qryptpath.msp_backup_rekey.os.link',side_effect=competing):
            with self.assertRaises(FileExistsError):
                self.rotate()
        self.assertEqual(self.dst.read_bytes(),b'other writer')
        self.assertEqual(list(self.dst.parent.glob('.qryptpath-rekey-*')),[])

    def test_external_change_after_publication_is_not_authorized(self):
        before=self.src.read_bytes()
        changed=(self.expected[0]+1,self.expected[1],False)
        with patch.object(self.f.ext,'read',side_effect=[self.expected,self.expected,changed]):
            with self.assertRaisesRegex(PermissionError,'after publication'):
                self.rotate()
        self.assertTrue(self.dst.exists())
        self.assertEqual(self.src.read_bytes(),before)
        self.assertEqual(self.f.ext.read(),self.expected)
