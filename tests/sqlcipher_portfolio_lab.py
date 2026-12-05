"""Opt-in encrypted sealed portfolio laboratory."""
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from sqlcipher3 import dbapi2 as cipher
from qryptpath.msp_portfolio_encrypted import EncryptedPortfolio, qualify_encrypted_snapshot
from qryptpath.msp_backup_encrypted import _connect
from qryptpath.msp_restore import _inspect_connection
from qryptpath.msp_sealed import SealedPortfolio
from test_msp_portfolio import document


class EncryptedPortfolioLab(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'portfolio.db'
        self.a,self.s=[secrets.token_bytes(32) for _ in range(2)]
        self.clock=lambda:10**12
        self.p,self.keys,self.admin=EncryptedPortfolio.initialize(self.path,
            [('alice','a','editor'),('bob','b','viewer')],self.a,self.s,self.clock)
        self.token=self.p.login(self.keys['alice'])
        self.p.put(self.token,'a',document('a'),0)

    def checkpoint(self):
        db=_connect(self.path,self.s)
        try:
            db.execute('BEGIN')
            return _inspect_connection(db,self.a)
        finally: db.close()

    def test_reopen_and_assessment(self):
        p=EncryptedPortfolio(self.path,self.a,self.s,self.clock)
        self.assertEqual(p.read(self.token,'a')['revision'],1)
        self.assertFalse(p.assess(self.token,'a',[60,120])['migration_ready'])
        self.assertNotEqual(self.path.read_bytes()[:16],b'SQLite format 3\x00')
        self.assertNotIn(b'"algorithm":"RSA"',self.path.read_bytes())
        db=sqlite3.connect(self.path)
        try:
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute('SELECT payload FROM revisions').fetchall()
        finally: db.close()

    def test_wrong_storage_and_state_keys(self):
        with self.assertRaises(cipher.DatabaseError):
            EncryptedPortfolio(self.path,self.a,secrets.token_bytes(32),self.clock)
        with self.assertRaises(ValueError):
            EncryptedPortfolio(self.path,secrets.token_bytes(32),self.s,self.clock)

    def test_tenant_denial_and_revoke(self):
        with self.assertRaises(PermissionError): self.p.read(self.token,'b')
        viewer=self.p.login(self.keys['bob'])
        with self.assertRaises(PermissionError): self.p.put(viewer,'b',document('b'),0)
        self.p.revoke(self.admin,'alice')
        with self.assertRaises(PermissionError): self.p.read(self.token,'a')
        EncryptedPortfolio(self.path,self.a,self.s,self.clock)

    def test_storage_key_cannot_reseal(self):
        db=_connect(self.path,self.s)
        try:
            db.execute("UPDATE grants SET role='editor' WHERE principal='bob'")
        finally: db.close()
        with self.assertRaisesRegex(ValueError,'snapshot integrity'):
            EncryptedPortfolio(self.path,self.a,self.s,self.clock)

    def test_checkpoint_and_rollback(self):
        previous=self.path.read_bytes()
        cp=self.checkpoint()
        self.assertTrue(qualify_encrypted_snapshot(self.path,self.a,self.s,cp)['snapshot_integrity_verified'])
        self.p.put(self.token,'a',document('a','ML-DSA-65'),1)
        current=self.checkpoint()
        self.path.write_bytes(previous)
        with self.assertRaisesRegex(ValueError,'checkpoint mismatch'):
            qualify_encrypted_snapshot(self.path,self.a,self.s,current)
        self.assertTrue(qualify_encrypted_snapshot(self.path,self.a,self.s,cp)['snapshot_integrity_verified'])

    def test_no_plaintext_fallback(self):
        plain=self.path.with_name('plain.db')
        SealedPortfolio.initialize(plain,[('alice','a','editor')],self.a,self.clock)
        before=plain.read_bytes()
        with self.assertRaises(PermissionError):
            EncryptedPortfolio(plain,self.a,self.s,self.clock)
        self.assertEqual(plain.read_bytes(),before)
        with patch('qryptpath.msp_portfolio_encrypted._driver',side_effect=ImportError('absent')):
            new=self.path.with_name('new.db')
            with self.assertRaises(ImportError):
                EncryptedPortfolio.initialize(new,[],self.a,self.s,self.clock)
            self.assertFalse(new.exists())

    def test_exclusive_creation_and_key_separation(self):
        before=self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            EncryptedPortfolio.initialize(self.path,[],self.a,self.s,self.clock)
        self.assertEqual(self.path.read_bytes(),before)
        new=self.path.with_name('same.db')
        with self.assertRaises(ValueError):
            EncryptedPortfolio.initialize(new,[],self.a,self.a,self.clock)
        self.assertFalse(new.exists())

    def test_capacity_rollback(self):
        cp=self.checkpoint()
        with patch('qryptpath.msp_sealed.MAX_ROWS',0):
            with self.assertRaisesRegex(ValueError,'capacity'):
                self.p.put(self.token,'a',document('a'),1)
        self.assertEqual(self.checkpoint(),cp)
