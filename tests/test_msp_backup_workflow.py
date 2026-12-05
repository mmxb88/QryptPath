import secrets
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_backup_crypto import encrypt
from qryptpath.msp_backup_workflow import create, prepare
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from test_msp_portfolio import document


class BackupWorkflowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'live.db'
        self.state, self.backup = [secrets.token_bytes(32) for _ in range(2)]
        self.context = b'synthetic-tenant/portfolio/v1'
        self.p, keys, _ = SealedPortfolio.initialize(self.path, [('a','a','editor')], self.state, lambda:10**12)
        self.token = self.p.login(keys['a'])
        self.old = inspect_snapshot(self.path,self.state); self.raw = self.path.read_bytes()
        self.envelope = self.create(self.raw,self.old)

    def create(self, raw, expected):
        return create(raw,self.state,self.backup,self.context,expected)

    def prepare(self, envelope, expected):
        return prepare(envelope,self.state,self.backup,self.context,expected)

    def test_roundtrip_no_disk_changes(self):
        result = self.prepare(self.envelope,self.old)
        self.assertEqual(result['snapshot'],self.raw)
        self.assertEqual(result['checkpoint'],self.old)
        self.assertFalse(result['restore_executed']); self.assertFalse(result['runtime_authorized'])
        self.assertEqual(self.path.read_bytes(),self.raw)

    def test_authentic_old_backup(self):
        self.p.put(self.token,'a',document('a'),0)
        current = inspect_snapshot(self.path,self.state)
        with self.assertRaisesRegex(PermissionError,'checkpoint mismatch'): self.prepare(self.envelope,current)
        with self.assertRaisesRegex(PermissionError,'checkpoint mismatch'): self.create(self.raw,current)
        new = self.path.read_bytes()
        self.assertEqual(self.prepare(self.create(new,current),current)['snapshot'],new)

    def test_wrong_context_or_key(self):
        for key,context in ((secrets.token_bytes(32),self.context),(self.backup,b'other')):
            with self.assertRaises(PermissionError): prepare(self.envelope,self.state,key,context,self.old)
        with self.assertRaises(ValueError): prepare(self.envelope,self.backup,self.backup,self.context,self.old)

    def test_ciphertext_tamper(self):
        bad = self.envelope[:-1]+bytes([self.envelope[-1]^1])
        with self.assertRaises(PermissionError): self.prepare(bad,self.old)

    def test_valid_ciphertext_invalid_sqlite(self):
        blob = encrypt(b'not a database',self.backup,self.context)
        with self.assertRaises(ValueError): self.prepare(blob,self.old)

    def test_valid_ciphertext_invalid_seal(self):
        import sqlite3
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE state_seal SET mac=?",('0'*64,))
        db.close()
        blob = encrypt(self.path.read_bytes(),self.backup,self.context)
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): self.prepare(blob,self.old)

    def test_nonstandalone_or_trailing_bytes(self):
        wal = bytearray(self.raw); wal[18:20] = b'\x02\x02'
        for raw in (bytes(wal),self.raw+b'x',self.raw[:-1]):
            with self.assertRaises(ValueError): self.create(raw,self.old)

    def test_invalid_or_divergent_reference(self):
        for cp in ({},dict(self.old,sequence=True)):
            with self.assertRaises(ValueError): self.prepare(self.envelope,cp)
        with self.assertRaises(PermissionError): self.prepare(self.envelope,dict(self.old,state_mac='0'*64))
