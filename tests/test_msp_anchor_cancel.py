import secrets
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from qryptpath.msp_anchor_cancel import CancellableIntentStore, cancellation
from qryptpath.msp_anchor_intent import IntentStore, issue_intent
from qryptpath.msp_keyring_anchor import inspect, guarded_change
from qryptpath.msp_keyring_sealed import SealedKeyring
from qryptpath.msp_sealed import SealedPortfolio


class CancelTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.reg=self.path.with_name('keys.db')
        self.anchor=self.path.with_name('anchor.db'); self.preview=self.path.with_name('preview.db')
        self.state,self.admin,self.auth,self.seal,self.intent,self.next=[secrets.token_bytes(32) for _ in range(6)]
        SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,lambda:10**12)
        SealedKeyring.initialize(self.reg,self.path,self.state,self.admin,self.auth,self.seal)
        self.old=inspect(self.reg,self.seal)
        self.store=CancellableIntentStore.initialize(self.anchor,self.reg,self.seal,self.intent,self.old)
        shutil.copyfile(self.reg,self.preview)
        self.new=guarded_change(self.preview,self.seal,self.old,self.admin,self.next)['next_reference']
        self.env=issue_intent(self.intent,self.old,self.new)
        self.cancel_mac=cancellation(self.intent,self.env)

    def cancel(self,mac=None):
        return self.store.cancel(self.reg,self.seal,self.env,self.cancel_mac if mac is None else mac)

    def test_cancel_reopen_and_replay(self):
        self.store.reserve(self.env)
        self.assertTrue(self.cancel()['cancelled'])
        self.store=CancellableIntentStore(self.anchor,self.intent)
        self.assertEqual(self.store.status()['phase'],'idle')
        with self.assertRaisesRegex(PermissionError,'cancelled'): self.store.reserve(self.env)
        self.assertEqual(inspect(self.reg,self.seal),self.old)

    def test_invalid_cancel(self):
        self.store.reserve(self.env)
        with self.assertRaisesRegex(PermissionError,'denied'): self.cancel('0'*64)
        self.assertEqual(self.store.status()['phase'],'reserved')

    def test_dispatch_blocks_cancellation_even_old_state(self):
        self.store.reserve(self.env); self.store._dispatch(self.env)
        self.store=CancellableIntentStore(self.anchor,self.intent)
        with self.assertRaisesRegex(PermissionError,'unavailable'): self.cancel()
        with self.assertRaises(PermissionError): self.store.recover(self.reg,self.seal)
        self.assertEqual(self.store.status()['phase'],'dispatched')

    def test_recover_committed_exact(self):
        self.store.reserve(self.env); self.store._dispatch(self.env)
        guarded_change(self.reg,self.seal,self.old,self.admin,self.next)
        with self.assertRaises(PermissionError): self.cancel()
        self.assertEqual(self.store.recover(self.reg,self.seal)['reference'],self.new)
        self.assertEqual(self.store.status()['phase'],'idle')

    def test_changed_registry_cannot_cancel(self):
        self.store.reserve(self.env)
        guarded_change(self.reg,self.seal,self.old,self.admin,self.next)
        with self.assertRaises(PermissionError): self.cancel()
        self.assertEqual(self.store.status()['phase'],'reserved')

    def test_normal_change_and_legacy(self):
        with self.assertRaises(ValueError): IntentStore(self.anchor,self.intent)
        self.assertEqual(self.store.change(self.reg,self.seal,self.env,self.admin,self.next),2)
        self.assertEqual(self.store.status()['reference'],self.new)
        self.assertEqual(self.store.status()['phase'],'idle')

    def test_dispatch_cancel_race(self):
        self.store.reserve(self.env)
        def attempt(i):
            try:
                if i%2: self.store._dispatch(self.env)
                else: self.cancel()
                return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1)
        self.assertIn(self.store.status()['phase'],('idle','dispatched'))

    def test_wrong_operation_stays_dispatched(self):
        with self.assertRaises(PermissionError): self.store.change(self.reg,self.seal,self.env,self.admin)
        self.assertEqual(inspect(self.reg,self.seal),self.old)
        self.assertEqual(self.store.status()['phase'],'dispatched')
        with self.assertRaises(PermissionError): self.cancel()
