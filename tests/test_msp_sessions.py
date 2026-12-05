import sqlite3
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_sessions import SessionPortfolio
from test_msp_portfolio import document


class SessionTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'session.db'; self.now=10**12
        self.clock=lambda: self.now
        self.p,self.keys=SessionPortfolio.initialize(self.path,[('alice','a','editor'),('bob','b','editor'),('reader','a','viewer')],self.clock)
        self.a=self.p.login(self.keys['alice']); self.b=self.p.login(self.keys['bob']); self.r=self.p.login(self.keys['reader'])
        self.p.put(self.a,'a',document('a'),0)
        self.p.put(self.b,'b',document('b'),0)

    def test_identity(self):
        for token in ('alice',self.keys['alice'],'0'*64,None):
            with self.assertRaises(PermissionError): self.p.read(token,'a')
        with self.assertRaises(PermissionError): self.p.login(self.a)
        with self.assertRaises(PermissionError): self.p.login('0'*64)
        with self.assertRaises(PermissionError): self.p.read(self.a,'b')
        with self.assertRaises(PermissionError): self.p.put(self.r,'a',document('a'),1)
        self.assertEqual(self.p.read(self.r,'a')['revision'],1)
        self.assertFalse(self.p.assess(self.a,'a',[60,120])['migration_ready'])

    def test_expiration(self):
        token=self.p.login(self.keys['alice'],ttl=2)
        self.now+=2*10**9-1
        self.assertEqual(self.p.read(token,'a')['revision'],1)
        self.now+=1
        with self.assertRaises(PermissionError): self.p.read(token,'a')
        with self.assertRaises(PermissionError): self.p.put(token,'a',document('a'),1)
        for ttl in (0,3601,True):
            with self.assertRaises(ValueError): self.p.login(self.keys['alice'],ttl)

    def test_logout_and_reopen(self):
        p=SessionPortfolio(self.path,self.clock)
        self.assertEqual(p.read(self.a,'a')['revision'],1)
        p.logout(self.a)
        with self.assertRaises(PermissionError): self.p.read(self.a,'a')
        self.assertEqual(p.read(self.b,'b')['revision'],1)

    def test_rotation(self):
        second=self.p.login(self.keys['alice'])
        key=self.p.rotate_credential(self.keys['alice'])
        for token in (self.a,second):
            with self.assertRaises(PermissionError): self.p.read(token,'a')
        with self.assertRaises(PermissionError): self.p.login(self.keys['alice'])
        self.assertEqual(self.p.read(self.p.login(key),'a')['revision'],1)
        self.assertEqual(self.p.read(self.b,'b')['revision'],1)

    def test_hash_only_and_limits(self):
        with sqlite3.connect(self.path) as db:
            hashes=[r[0] for r in db.execute('SELECT digest FROM credentials UNION ALL SELECT digest FROM sessions')]
        self.assertEqual(len(hashes),6)
        self.assertTrue(set(hashes).isdisjoint([*self.keys.values(),self.a,self.b,self.r]))
        for _ in range(15): self.p.login(self.keys['alice'],ttl=1)
        with self.assertRaises(PermissionError): self.p.login(self.keys['alice'])
        self.now+=10**9
        self.p.login(self.keys['alice'])

    def test_scope_revision(self):
        for doc,rev in [(document('b'),1),(document('a'),0),(document('a'),True)]:
            with self.assertRaises(ValueError): self.p.put(self.a,'a',doc,rev)
        self.assertEqual(self.p.read(self.a,'a')['revision'],1)
        self.assertEqual(self.p.put(self.a,'a',document('a'),1),2)
        self.assertEqual(self.p.read(self.a,'a',1)['revision'],1)
