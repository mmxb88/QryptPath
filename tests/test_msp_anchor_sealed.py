import secrets
import shutil
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_anchor_cancel import CancellableIntentStore, cancellation
from qryptpath.msp_anchor_intent import issue_intent
from qryptpath.msp_anchor_sealed import SealedIntentStore, seal
from qryptpath.msp_keyring_anchor import inspect, guarded_change
from qryptpath.msp_keyring_sealed import SealedKeyring
from qryptpath.msp_sealed import SealedPortfolio
from qryptpath.msp_sqlite import encode


class SealedIntentTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.reg=self.path.with_name('keys.db')
        self.anchor=self.path.with_name('anchor.db'); self.preview=self.path.with_name('preview.db')
        self.state,self.admin,self.auth,self.seal,self.intent,self.integrity,self.next=[secrets.token_bytes(32) for _ in range(7)]
        SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,lambda:10**12)
        SealedKeyring.initialize(self.reg,self.path,self.state,self.admin,self.auth,self.seal)
        self.old=inspect(self.reg,self.seal)
        self.store=SealedIntentStore.initialize(self.anchor,self.reg,self.seal,self.intent,self.integrity,self.old)
        shutil.copyfile(self.reg,self.preview)
        self.new=guarded_change(self.preview,self.seal,self.old,self.admin,self.next)['next_reference']
        self.env=issue_intent(self.intent,self.old,self.new)

    def alter(self,sql,args=()):
        with closing(sqlite3.connect(self.anchor)) as db:
            with db: db.execute(sql,args)

    def cancel(self):
        return self.store.cancel(self.reg,self.seal,self.env,cancellation(self.intent,self.env))

    def denied(self):
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): self.store.status()
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): self.store.reserve(self.env)
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): self.cancel()
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): self.store.recover(self.reg,self.seal)

    def test_reference_substitution(self):
        self.alter('UPDATE intent_anchor SET ref=?',(encode(self.new),)); self.denied()

    def test_phase_downgrade(self):
        self.store.reserve(self.env); self.store._dispatch(self.env)
        self.alter("UPDATE lifecycle SET phase='reserved'"); self.denied()

    def test_pending_erasure(self):
        self.store.reserve(self.env)
        self.alter('UPDATE intent_anchor SET pending=NULL'); self.denied()

    def test_cancellation_history_deletion(self):
        self.store.reserve(self.env); self.cancel()
        self.alter('DELETE FROM cancelled'); self.denied()

    def test_schema_tamper(self):
        self.alter('CREATE TABLE unexpected(id INTEGER)'); self.denied()

    def test_keys_and_legacy(self):
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): SealedIntentStore(self.anchor,self.intent,self.next)
        with self.assertRaises(ValueError): CancellableIntentStore(self.anchor,self.intent)
        with self.assertRaisesRegex(ValueError,'distinct'): self.store.change(self.reg,self.seal,self.env,self.admin,self.integrity)
        with self.assertRaisesRegex(ValueError,'distinct'): SealedIntentStore.initialize(self.anchor.with_name('bad.db'),self.reg,self.seal,self.intent,self.intent,self.old)

    def test_seal_failure_rolls_back(self):
        def broken(db,key):
            if db.execute('SELECT phase FROM lifecycle').fetchone()[0]=='reserved': raise RuntimeError('injected seal failure')
            return seal(db,key)
        with patch('qryptpath.msp_anchor_sealed.seal',side_effect=broken):
            with self.assertRaisesRegex(RuntimeError,'injected seal failure'): self.store.reserve(self.env)
        self.assertEqual(self.store.status()['phase'],'idle')
        self.assertEqual(self.store.change(self.reg,self.seal,self.env,self.admin,self.next),2)
        self.assertEqual(SealedIntentStore(self.anchor,self.intent,self.integrity).status()['reference'],self.new)

    def test_race_and_reopen(self):
        self.store.reserve(self.env)
        def attempt(i):
            try:
                if i%2: self.store._dispatch(self.env)
                else: self.cancel()
                return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1)
        self.store=SealedIntentStore(self.anchor,self.intent,self.integrity)
        if self.store.status()['phase']=='idle':
            with self.assertRaisesRegex(PermissionError,'cancelled'): self.store.reserve(self.env)
        else:
            guarded_change(self.reg,self.seal,self.old,self.admin,self.next)
            self.assertEqual(self.store.recover(self.reg,self.seal)['reference'],self.new)
