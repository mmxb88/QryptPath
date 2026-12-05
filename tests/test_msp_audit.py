import secrets
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_audit import AuditedPortfolio
from qryptpath.msp_sqlite import SQLitePortfolio
from qryptpath.msp_sessions import SessionPortfolio
from qryptpath.msp_security import SecurePortfolio
from test_msp_portfolio import document


class AuditTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'audit.db'; self.key=secrets.token_bytes(32); self.now=10**12
        self.clock=lambda:self.now
        self.p,self.keys,self.admin=AuditedPortfolio.initialize(self.path,[('a','a','editor'),('b','b','viewer')],self.key,self.clock)
        self.a=self.p.login(self.keys['a']); self.b=self.p.login(self.keys['b'])
        self.p.put(self.a,'a',document('a'),0)

    def test_legacy_rejected(self):
        for cls in (SQLitePortfolio,SessionPortfolio,SecurePortfolio):
            with self.assertRaisesRegex(ValueError,'unsupported schema'): cls(self.path)
        with self.assertRaises(ValueError): AuditedPortfolio(self.path,secrets.token_bytes(32),self.clock)
        self.assertEqual(AuditedPortfolio(self.path,self.key,self.clock).read(self.a,'a')['revision'],1)

    def test_attribution(self):
        with self.assertRaises(PermissionError): self.p.read(self.a,'b')
        with self.assertRaises(PermissionError): self.p.read('bad','a')
        self.assertFalse(self.p.assess(self.a,'a',[60,120])['migration_ready'])
        with closing(sqlite3.connect(self.path)) as db:
            rows=db.execute('SELECT event,outcome,actor,scope FROM audit ORDER BY seq').fetchall()
        self.assertEqual(rows[-3:],[('read','denied','a','b'),('read','denied',None,None),('assess','ok','a','a')])
        self.assertNotIn(self.a,str(rows))

    def test_tampering(self):
        with closing(sqlite3.connect(self.path)) as db:
            with db: db.execute("UPDATE audit SET outcome='denied' WHERE seq=1")
        with self.assertRaisesRegex(ValueError,'audit integrity'): self.p.read(self.a,'a')
        with self.assertRaises(ValueError): AuditedPortfolio(self.path,self.key,self.clock)

    def test_truncation_checkpoint(self):
        expected=self.p.checkpoint(self.admin)
        with closing(sqlite3.connect(self.path)) as db:
            with db: db.execute('DELETE FROM audit WHERE seq=3')
            with self.assertRaisesRegex(ValueError,'audit head'): self.p.checkpoint(self.admin)
            with db: db.execute('UPDATE state SET seq=2,head=(SELECT mac FROM audit WHERE seq=2)')
        with self.assertRaisesRegex(ValueError,'checkpoint mismatch'): self.p.checkpoint(self.admin,expected)
        with self.assertRaises(PermissionError): self.p.checkpoint(self.a)

    def test_capacity(self):
        with patch('qryptpath.msp_audit.CAPACITY',4):
            self.p.read(self.a,'a')
            with self.assertRaisesRegex(PermissionError,'capacity'): self.p.put(self.a,'a',document('a'),1)
            self.assertEqual(self.p.checkpoint(self.admin)[1],4)
        self.assertEqual(self.p.read(self.a,'a')['revision'],1)

    def test_rotation_revocation_clock(self):
        new=self.p.rotate(self.keys['a'])
        with self.assertRaises(PermissionError): self.p.read(self.a,'a')
        a=self.p.login(new,ttl=1); self.now+=10**9
        with self.assertRaises(PermissionError): self.p.read(a,'a')
        self.now-=1
        with self.assertRaisesRegex(PermissionError,'clock rollback'): self.p.login(new)
        self.now+=1; a=self.p.login(new); self.p.revoke(self.admin,'a')
        with self.assertRaises(PermissionError): self.p.read(a,'a')
        self.assertEqual(self.p.read(self.b,'b')['revision'],0)
