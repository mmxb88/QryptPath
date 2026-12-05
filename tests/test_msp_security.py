import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from qryptpath.msp_security import SecurePortfolio
from test_msp_portfolio import document


class SecurityTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'secure.db'; self.now=10**12
        self.clock=lambda:self.now
        self.p,self.keys,self.admin=SecurePortfolio.initialize(self.path,[('a','a','editor'),('b','b','editor')],self.clock)
        self.a=self.p.login(self.keys['a'],ttl=2); self.b=self.p.login(self.keys['b'])
        self.p.put(self.a,'a',document('a'),0)

    def test_expiry_and_rollback(self):
        self.now+=2*10**9
        with self.assertRaises(PermissionError): self.p.read(self.a,'a')
        self.now-=1
        p=SecurePortfolio(self.path,self.clock)
        with self.assertRaisesRegex(PermissionError,'clock rollback'): p.read(self.a,'a')
        self.now+=1
        with self.assertRaises(PermissionError): p.read(self.a,'a')
        self.assertEqual(p.read(self.b,'b')['revision'],0)

    def test_denied_operation_advances_time(self):
        self.now+=10**9
        with self.assertRaises(PermissionError): self.p.read(self.a,'b')
        self.now-=1
        with self.assertRaisesRegex(PermissionError,'clock rollback'): self.p.login(self.keys['a'])

    def test_revoke(self):
        with self.assertRaises(PermissionError): self.p.revoke(self.keys['b'],'a')
        self.assertEqual(self.p.read(self.a,'a')['revision'],1)
        self.p.revoke(self.admin,'a')
        with self.assertRaises(PermissionError): self.p.login(self.keys['a'])
        with self.assertRaises(PermissionError): self.p.read(self.a,'a')
        self.assertEqual(self.p.read(self.b,'b')['revision'],0)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM revisions WHERE tenant=?',('a',)).fetchone(),(1,))

    def test_audit_no_secrets(self):
        with self.assertRaises(PermissionError): self.p.read('bad','a')
        self.p.logout(self.a)
        with closing(sqlite3.connect(self.path)) as db:
            rows=db.execute('SELECT event,outcome FROM security_audit ORDER BY seq').fetchall()
        self.assertEqual(rows,[('login','ok'),('login','ok'),('put','ok'),('read','denied'),('logout','ok')])

    def test_rollback_write(self):
        with self.assertRaises(ValueError): self.p.put(self.a,'a',document('b'),1)
        self.assertEqual(self.p.read(self.a,'a')['revision'],1)
        self.assertEqual(self.p.put(self.a,'a',document('a'),1),2)

    def test_concurrent_revoke(self):
        def attempt(_):
            try: return self.p.put(self.a,'a',document('a'),1)
            except (ValueError,PermissionError): return 'denied'
        with ThreadPoolExecutor(max_workers=8) as pool:
            writes=[pool.submit(attempt,i) for i in range(32)]
            pool.submit(self.p.revoke,self.admin,'a').result()
            results=[f.result() for f in writes]
        self.assertLessEqual(results.count(2),1)
        with self.assertRaises(PermissionError): self.p.put(self.a,'a',document('a'),2)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM revisions WHERE tenant=?',('a',)).fetchone()[0],1+results.count(2))
