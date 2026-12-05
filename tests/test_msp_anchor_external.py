import secrets
import shutil
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock
from qryptpath.msp_anchor_cancel import cancellation
from qryptpath.msp_anchor_external import ExternallyGuardedIntent
from qryptpath.msp_anchor_intent import issue_intent
from qryptpath.msp_anchor_sealed import SealedIntentStore
from qryptpath.msp_keyring_anchor import inspect, guarded_change
from qryptpath.msp_keyring_sealed import SealedKeyring
from qryptpath.msp_sealed import SealedPortfolio


class FakeExternal:
    """Linearizable in-memory fixture only; not a durable service."""
    def __init__(self, mac):
        self.value = (0, mac, False)
        self.lock = Lock()
        self.fail = False
        self.ticket = None

    def read(self):
        with self.lock: return self.value

    def claim(self, expected):
        with self.lock:
            if self.value != expected or self.value[2]: raise PermissionError('claim conflict')
            self.ticket = secrets.token_hex(32)
            self.value = (expected[0], expected[1], True)
            return self.ticket

    def finish(self, claim, mac):
        with self.lock:
            if self.fail: raise RuntimeError('external unavailable')
            if not self.value[2] or claim != self.ticket: raise PermissionError('claim conflict')
            self.value = (self.value[0]+1, mac, False)
            self.ticket = None


class ExternalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        p=Path(tmp.name); self.reg=p/'keys.db'; self.anchor=p/'anchor.db'; self.backup=p/'backup.db'
        state,self.admin,auth,self.seal,self.intent,self.integrity,self.next=[secrets.token_bytes(32) for _ in range(7)]
        SealedPortfolio.initialize(p/'live.db',[('a','a','editor')],state,lambda:10**12)
        SealedKeyring.initialize(self.reg,p/'live.db',state,self.admin,auth,self.seal)
        old=inspect(self.reg,self.seal)
        SealedIntentStore.initialize(self.anchor,self.reg,self.seal,self.intent,self.integrity,old)
        shutil.copyfile(self.anchor,self.backup)
        shutil.copyfile(self.reg,p/'preview.db')
        new=guarded_change(p/'preview.db',self.seal,old,self.admin,self.next)['next_reference']
        self.env=issue_intent(self.intent,old,new)
        with sqlite3.connect(self.anchor) as db: mac=db.execute('SELECT mac FROM anchor_seal').fetchone()[0]
        self.external=FakeExternal(mac)
        self.store=self.open(self.anchor)

    def open(self,path):
        return ExternallyGuardedIntent(path,self.intent,self.integrity,self.external)

    def test_change(self):
        self.assertEqual(self.store.change(self.reg,self.seal,self.env,self.admin,self.next),2)
        self.assertEqual(self.external.read()[0],3)
        self.assertEqual(self.open(self.anchor).status()['phase'],'idle')

    def test_rollback_after_cancellation(self):
        self.store.reserve(self.env)
        self.store.cancel(self.reg,self.seal,self.env,cancellation(self.intent,self.env))
        shutil.copyfile(self.backup,self.anchor)
        with self.assertRaises(PermissionError): self.open(self.anchor)
        with self.assertRaises(PermissionError): self.store.reserve(self.env)

    def test_pending_claim(self):
        self.external.claim(self.external.read())
        with self.assertRaises(PermissionError): self.open(self.anchor)
        with self.assertRaises(PermissionError): self.store.reserve(self.env)

    def test_finish_failure(self):
        self.external.fail=True
        with self.assertRaisesRegex(RuntimeError,'unavailable'): self.store.reserve(self.env)
        self.assertTrue(self.external.read()[2])
        with self.assertRaises(PermissionError): self.open(self.anchor)

    def test_failed_mutation_blocks(self):
        self.store.reserve(self.env)
        with self.assertRaises(PermissionError): self.store.cancel(self.reg,self.seal,self.env,'0'*64)
        # Authentication failure before the transaction does not claim.
        self.assertFalse(self.external.read()[2])
        with self.assertRaises(PermissionError): self.store.reserve(self.env)
        self.assertTrue(self.external.read()[2])

    def test_two_clones(self):
        clone=self.open(self.backup)
        def reserve(store):
            try: store.reserve(self.env); return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=2) as pool: results=list(pool.map(reserve,[self.store,clone]))
        self.assertEqual(results.count(True),1)
        self.assertFalse(self.external.read()[2])

    def test_status_read_only(self):
        before=self.anchor.read_bytes(); ext=self.external.read()
        self.assertEqual(self.store.status()['phase'],'idle')
        self.assertEqual(self.anchor.read_bytes(),before)
        self.assertEqual(self.external.read(),ext)
