import copy
import secrets
import shutil
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_anchor_intent import IntentStore, issue_intent
from qryptpath.msp_anchor_store import AnchorStore
from qryptpath.msp_approval import issue
from qryptpath.msp_keyring_anchor import inspect, guarded_change, guarded_apply
from qryptpath.msp_keyring_sealed import SealedKeyring
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from test_msp_portfolio import document


class IntentTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.registry=self.path.with_name('keys.db')
        self.anchor=self.path.with_name('anchor.db'); self.preview=self.path.with_name('preview.db')
        self.state,self.admin,self.auth,self.seal,self.intent,self.next=[secrets.token_bytes(32) for _ in range(6)]
        self.clock=lambda:10**12
        self.p,keys,_=SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,self.clock)
        self.token=self.p.login(keys['a'])
        SealedKeyring.initialize(self.registry,self.path,self.state,self.admin,self.auth,self.seal)
        self.old=inspect(self.registry,self.seal)
        self.store=IntentStore.initialize(self.anchor,self.registry,self.seal,self.intent,self.old)
        shutil.copyfile(self.registry,self.preview)
        self.new=guarded_change(self.preview,self.seal,self.old,self.admin,self.next)['next_reference']
        self.envelope=issue_intent(self.intent,self.old,self.new)

    def test_exact_change(self):
        self.assertEqual(self.store.change(self.registry,self.seal,self.envelope,self.admin,self.next),2)
        self.assertEqual(IntentStore(self.anchor,self.intent).status()['reference'],self.new)
        with self.assertRaises(PermissionError): self.store.reserve(self.envelope)

    def test_tampered_intent(self):
        bad=copy.deepcopy(self.envelope); bad['payload']['successor']['mac']='0'*64
        with self.assertRaises(PermissionError): self.store.reserve(bad)
        self.assertIsNone(self.store.status()['pending'])

    def test_wrong_operation_rolled_back(self):
        with self.assertRaises(PermissionError): self.store.change(self.registry,self.seal,self.envelope,self.admin)
        self.assertEqual(inspect(self.registry,self.seal),self.old)
        self.assertIsNotNone(self.store.status()['pending'])

    def test_pending_old_state_blocked(self):
        self.store.reserve(self.envelope)
        with self.assertRaises(PermissionError): self.store.recover(self.registry,self.seal)
        self.assertIsNotNone(self.store.status()['pending'])

    def test_recover_exact_successor(self):
        self.store.reserve(self.envelope)
        guarded_change(self.registry,self.seal,self.old,self.admin,self.next)
        reopened=IntentStore(self.anchor,self.intent)
        self.assertEqual(reopened.recover(self.registry,self.seal)['reference'],self.new)
        with self.assertRaises(PermissionError): reopened.recover(self.registry,self.seal)

    def test_divergent_successor_rejected(self):
        self.store.reserve(self.envelope)
        guarded_change(self.registry,self.seal,self.old,self.admin)
        with self.assertRaises(PermissionError): self.store.recover(self.registry,self.seal)
        self.assertIsNotNone(self.store.status()['pending'])

    def test_wrong_key_and_legacy(self):
        with self.assertRaises(PermissionError): IntentStore(self.anchor,self.next)
        with self.assertRaises(ValueError): AnchorStore(self.anchor)
        with self.assertRaises(ValueError): issue_intent(self.intent,self.old,self.old)

    def test_exact_apply(self):
        self.p.put(self.token,'a',document('a'),0)
        checkpoint=inspect_snapshot(self.path,self.state)
        approval=issue(self.auth,self.old['checkpoint'],checkpoint,10**12,10**12+100)
        shutil.copyfile(self.registry,self.preview)
        new=guarded_apply(self.preview,self.seal,self.old,self.path,self.state,self.auth,approval,clock=self.clock)['next_reference']
        envelope=issue_intent(self.intent,self.old,new)
        result=self.store.apply(self.registry,self.seal,envelope,self.path,self.state,self.auth,approval,clock=self.clock)
        self.assertTrue(result['approval_consumed']); self.assertEqual(self.store.status()['reference'],new)
