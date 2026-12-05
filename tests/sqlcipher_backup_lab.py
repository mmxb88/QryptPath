"""Explicit SQLCipher backup envelope laboratory."""
import secrets
import unittest
from pathlib import Path
from unittest.mock import patch
from sqlcipher3 import dbapi2 as cipher
from qryptpath.msp_encrypted_snapshot_backup import create, prepare
from qryptpath.msp_backup_crypto import encrypt
from qryptpath.msp_sealed import SealedPortfolio
from test_msp_portfolio import document
import sqlcipher_portfolio_lab


class CipherBackupLab(unittest.TestCase):
    def setUp(self):
        self.f=sqlcipher_portfolio_lab.EncryptedPortfolioLab('test_reopen_and_assessment')
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.b=secrets.token_bytes(32)
        self.context=b'synthetic/portfolio'
        self.cp=self.f.checkpoint()

    def create(self, **kw):
        f=self.f
        return create(kw.get('path',f.path),kw.get('state',f.a),kw.get('storage',f.s),
                      kw.get('backup',self.b),kw.get('context',self.context),kw.get('expected',self.cp))

    def prepare(self, blob, **kw):
        f=self.f
        return prepare(blob,kw.get('state',f.a),kw.get('storage',f.s),
                       kw.get('backup',self.b),kw.get('context',self.context),kw.get('expected',self.cp))

    def test_roundtrip_preserves_ciphertext(self):
        before=self.f.path.read_bytes()
        blob=self.create()
        result=self.prepare(blob)
        self.assertEqual(result['snapshot'],before)
        self.assertEqual(result['checkpoint'],self.cp)
        self.assertFalse(result['restore_executed'])
        self.assertFalse(result['runtime_authorized'])
        self.assertEqual(self.f.path.read_bytes(),before)
        self.assertNotIn(b'"algorithm":"RSA"',result['snapshot'])

    def test_wrong_keys(self):
        blob=self.create()
        with self.assertRaises(PermissionError):
            self.prepare(blob,backup=secrets.token_bytes(32))
        with self.assertRaises(cipher.DatabaseError):
            self.prepare(blob,storage=secrets.token_bytes(32))
        with self.assertRaises(ValueError):
            self.prepare(blob,state=secrets.token_bytes(32))

    def test_context_and_stale_checkpoint(self):
        blob=self.create()
        self.f.p.put(self.f.token,'a',document('a'),1)
        current=self.f.checkpoint()
        with self.assertRaises(PermissionError): self.prepare(blob,context=b'wrong')
        with self.assertRaises(PermissionError): self.prepare(blob,expected=current)
        with self.assertRaises(PermissionError): self.create()

    def test_outer_tamper(self):
        blob=self.create()
        with self.assertRaises(PermissionError):
            self.prepare(blob[:-1]+bytes([blob[-1]^1]))

    def test_domain_separation(self):
        legacy=encrypt(self.f.path.read_bytes(),self.b,self.context)
        with self.assertRaises(PermissionError): self.prepare(legacy)

    def test_plaintext_and_sidecars_refused(self):
        p=self.f.path.with_name('plain.db')
        SealedPortfolio.initialize(p,[('alice','a','editor')],self.f.a,self.f.clock)
        with self.assertRaises(ValueError): self.create(path=p)
        for suffix in ('-journal','-wal','-shm'):
            side=Path(str(self.f.path)+suffix)
            side.write_bytes(b'placeholder')
            try:
                with self.assertRaises(PermissionError): self.create()
            finally: side.unlink()

    def test_key_reuse_and_permissions(self):
        with self.assertRaises(ValueError): self.create(backup=self.f.s)
        self.f.path.chmod(0o644)
        with self.assertRaises(PermissionError): self.create()
        self.f.path.chmod(0o600)
        alias=self.f.path.with_name('alias.db')
        alias.symlink_to(self.f.path)
        with self.assertRaises(OSError): self.create(path=alias)

    def test_inner_page_corruption(self):
        raw=bytearray(self.f.path.read_bytes())
        raw[4096+100]^=1
        self.f.path.write_bytes(raw)
        with self.assertRaises((ValueError,cipher.DatabaseError,PermissionError)):
            self.create()
