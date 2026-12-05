import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from qryptpath.msp_approval import issue
from qryptpath.msp_keyring import KeyringWitness
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from qryptpath.msp_witness import Witness
from test_msp_portfolio import document


class KeyringTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.wpath=self.path.with_name('keys.db')
        self.state,self.admin,self.auth,self.next=[secrets.token_bytes(32) for _ in range(4)]
        self.now=10**12; self.clock=lambda:self.now
        self.p,keys,_=SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,self.clock)
        self.token=self.p.login(keys['a'])
        self.w=KeyringWitness.initialize(self.wpath,self.path,self.state,self.admin,self.auth)
        self.old=self.w.status()['checkpoint']; self.p.put(self.token,'a',document('a'),0)
        self.new=inspect_snapshot(self.path,self.state)
        self.envelope=self.sign(self.auth)

    def sign(self,key):
        return issue(key,self.old,self.new,self.now,self.now+100)

    def apply(self,key,envelope):
        return self.w.apply(self.path,self.state,key,envelope,self.clock)

    def test_rotate_and_reopen(self):
        self.assertEqual(self.w.change(self.admin,1,self.next),2)
        self.w=KeyringWitness(self.wpath)
        with self.assertRaisesRegex(PermissionError,'inactive'): self.apply(self.auth,self.envelope)
        self.assertEqual(self.apply(self.next,self.sign(self.next))['epoch'],2)
        with self.assertRaisesRegex(PermissionError,'stale'): self.apply(self.next,self.sign(self.next))

    def test_revoke_and_reactivate(self):
        self.assertEqual(self.w.change(self.admin,1),2)
        self.assertFalse(KeyringWitness(self.wpath).status()['active'])
        with self.assertRaisesRegex(PermissionError,'inactive'): self.apply(self.auth,self.envelope)
        self.assertEqual(self.w.change(self.admin,2,self.next),3)
        self.assertTrue(self.apply(self.next,self.sign(self.next))['approval_consumed'])

    def test_admin_and_roles(self):
        for key in (self.auth,self.state):
            with self.assertRaisesRegex(PermissionError,'admin denied'): self.w.change(key,1,self.next)
        for key in (self.admin,self.state):
            with self.assertRaisesRegex(ValueError,'distinct'): self.w.change(self.admin,1,key)
        self.assertEqual(self.w.status()['epoch'],1)

    def test_no_reuse_or_stale_epoch(self):
        self.w.change(self.admin,1,self.next)
        with self.assertRaisesRegex(ValueError,'epoch conflict'): self.w.change(self.admin,1)
        with self.assertRaisesRegex(ValueError,'already used'): self.w.change(self.admin,2,self.auth)
        self.assertEqual(self.w.status()['epoch'],2)

    def test_legacy_refused_and_no_raw_keys(self):
        with self.assertRaisesRegex(ValueError,'unsupported witness schema'): Witness(self.wpath)
        with closing(sqlite3.connect(self.wpath)) as db:
            values=str(db.execute('SELECT * FROM keyring').fetchall())+str(db.execute('SELECT * FROM used_keys').fetchall())
        for key in (self.state,self.admin,self.auth): self.assertNotIn(key.hex(),values)
        with self.assertRaises(ValueError): KeyringWitness.initialize(self.wpath.with_name('bad.db'),self.path,self.state,self.state,self.auth)

    def test_wrong_mac_and_expiry(self):
        with self.assertRaisesRegex(PermissionError,'authentication'): self.apply(self.auth,self.sign(self.next))
        self.now+=100
        with self.assertRaisesRegex(PermissionError,'validity'): self.apply(self.auth,self.envelope)
        self.assertEqual(self.w.status()['checkpoint'],self.old)

    def test_concurrent_rotation(self):
        def attempt(_):
            try: self.w.change(self.admin,1,secrets.token_bytes(32)); return True
            except ValueError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1); self.assertEqual(self.w.status()['epoch'],2)

    def test_concurrent_revoke_and_apply(self):
        def attempt(_):
            try: self.apply(self.auth,self.envelope); return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures=[pool.submit(attempt,i) for i in range(16)]
            pool.submit(self.w.change,self.admin,1).result()
            results=[f.result() for f in futures]
        self.assertLessEqual(results.count(True),1)
        self.assertFalse(self.w.status()['active'])
        self.assertEqual(self.w.status()['checkpoint'],self.new if any(results) else self.old)
        with self.assertRaisesRegex(PermissionError,'inactive'): self.apply(self.auth,self.envelope)
