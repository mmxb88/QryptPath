import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_approval import issue
from qryptpath.msp_keyring import KeyringWitness, fingerprint
from qryptpath.msp_keyring_sealed import SealedKeyring, seal
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from qryptpath.msp_sqlite import encode
from qryptpath.msp_witness import Witness
from test_msp_portfolio import document


class SealedKeyringTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.wpath=self.path.with_name('keys.db')
        self.state,self.admin,self.auth,self.integrity,self.next=[secrets.token_bytes(32) for _ in range(5)]
        self.now=10**12; self.clock=lambda:self.now
        self.p,keys,_=SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,self.clock)
        self.token=self.p.login(keys['a'])
        self.w=SealedKeyring.initialize(self.wpath,self.path,self.state,self.admin,self.auth,self.integrity)
        self.old=self.w.status()['checkpoint']; self.p.put(self.token,'a',document('a'),0)
        self.new=inspect_snapshot(self.path,self.state)

    def alter(self, sql, args=()):
        with closing(sqlite3.connect(self.wpath)) as db:
            with db: db.execute(sql,args)

    def denied(self):
        with self.assertRaisesRegex(ValueError,'keyring integrity mismatch'): self.w.status()
        with self.assertRaisesRegex(ValueError,'keyring integrity mismatch'): self.w.change(self.admin,1,self.next)
        with self.assertRaisesRegex(ValueError,'keyring integrity mismatch'): self.apply(self.auth)

    def apply(self,key):
        return self.w.apply(self.path,self.state,key,issue(key,self.old,self.new,self.now,self.now+100),self.clock)

    def test_legitimate_lifecycle(self):
        self.assertEqual(self.w.change(self.admin,1,self.next),2)
        self.w=SealedKeyring(self.wpath,self.integrity)
        self.assertTrue(self.apply(self.next)['approval_consumed'])
        self.assertEqual(self.w.change(self.admin,2),3)
        self.assertEqual(SealedKeyring(self.wpath,self.integrity).status(),dict(epoch=3,active=False,checkpoint=self.new))

    def test_active_key_substitution(self):
        self.alter('UPDATE keyring SET active=?',(fingerprint(self.next),)); self.denied()

    def test_history_deletion(self):
        self.w.change(self.admin,1,self.next)
        self.alter('DELETE FROM used_keys WHERE digest=?',(fingerprint(self.auth),)); self.denied()

    def test_checkpoint_substitution(self):
        self.alter('UPDATE checkpoint SET payload=?',(encode(self.new),)); self.denied()

    def test_schema_change(self):
        self.alter('CREATE TABLE unexpected(id INTEGER)'); self.denied()

    def test_wrong_key_and_legacy(self):
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): SealedKeyring(self.wpath,self.next)
        for cls in (Witness,KeyringWitness):
            with self.assertRaises(ValueError): cls(self.wpath)
        with self.assertRaisesRegex(ValueError,'distinct'): self.w.change(self.admin,1,self.integrity)
        with self.assertRaisesRegex(ValueError,'distinct'): SealedKeyring.initialize(self.wpath.with_name('bad.db'),self.path,self.state,self.admin,self.auth,self.auth)

    def test_seal_failure_rolls_back(self):
        def broken(db,key):
            if db.execute('SELECT epoch FROM keyring').fetchone()[0]!=1: raise RuntimeError('injected failure')
            return seal(db,key)
        with patch('qryptpath.msp_keyring_sealed.seal',side_effect=broken):
            with self.assertRaisesRegex(RuntimeError,'injected failure'): self.w.change(self.admin,1,self.next)
        self.assertEqual(self.w.status()['epoch'],1)
        self.assertEqual(self.w.change(self.admin,1,self.next),2)

    def test_concurrent_rotation(self):
        def attempt(_):
            try: self.w.change(self.admin,1,secrets.token_bytes(32)); return True
            except ValueError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1)
        self.assertEqual(SealedKeyring(self.wpath,self.integrity).status()['epoch'],2)
