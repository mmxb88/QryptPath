import secrets
import shutil
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from qryptpath.msp_approval import issue
from qryptpath.msp_keyring_anchor import inspect, qualify, guarded_change, guarded_apply
from qryptpath.msp_keyring_sealed import SealedKeyring
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from test_msp_portfolio import document


class KeyringAnchorTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.wpath=self.path.with_name('keys.db')
        self.backup=self.path.with_name('old.db')
        self.state,self.admin,self.auth,self.integrity,self.next=[secrets.token_bytes(32) for _ in range(5)]
        self.now=10**12; self.clock=lambda:self.now
        self.p,keys,_=SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,self.clock)
        self.token=self.p.login(keys['a'])
        SealedKeyring.initialize(self.wpath,self.path,self.state,self.admin,self.auth,self.integrity)
        self.old=inspect(self.wpath,self.integrity); shutil.copyfile(self.wpath,self.backup)
        self.p.put(self.token,'a',document('a'),0)
        self.new=inspect_snapshot(self.path,self.state)
        self.envelope=issue(self.auth,self.old['checkpoint'],self.new,self.now,self.now+100)

    def change(self,expected,new_key=None,path=None):
        return guarded_change(path or self.wpath,self.integrity,expected,self.admin,new_key)

    def apply(self,expected,path=None):
        return guarded_apply(path or self.wpath,self.integrity,expected,self.path,self.state,self.auth,self.envelope,clock=self.clock)

    def test_read_only(self):
        before=self.wpath.read_bytes()
        self.assertEqual(qualify(self.wpath,self.integrity,self.old),self.old)
        self.assertEqual(self.wpath.read_bytes(),before)

    def test_revoked_key_restore(self):
        latest=self.change(self.old)['next_reference']
        shutil.copyfile(self.backup,self.wpath)
        self.assertEqual(inspect(self.wpath,self.integrity),self.old)
        with self.assertRaisesRegex(PermissionError,'reference mismatch'): self.apply(latest)
        with self.assertRaisesRegex(PermissionError,'reference mismatch'): self.change(latest,self.next)
        self.assertEqual(inspect(self.wpath,self.integrity),self.old)

    def test_same_epoch_rollback(self):
        latest=self.apply(self.old)['next_reference']
        self.assertEqual(latest['epoch'],self.old['epoch'])
        with self.assertRaisesRegex(PermissionError,'reference mismatch'): qualify(self.backup,self.integrity,latest)

    def test_divergent_equal_epoch(self):
        latest=self.change(self.old,self.next)['next_reference']
        fork=self.change(self.old,secrets.token_bytes(32),self.backup)['next_reference']
        self.assertEqual(latest['epoch'],fork['epoch'])
        with self.assertRaisesRegex(PermissionError,'reference mismatch'): qualify(self.backup,self.integrity,latest)

    def test_next_reference_and_stale(self):
        latest=self.change(self.old,self.next)['next_reference']
        self.assertEqual(qualify(self.wpath,self.integrity,latest),latest)
        with self.assertRaisesRegex(PermissionError,'reference mismatch'): self.change(self.old)
        self.assertEqual(self.change(latest)['epoch'],3)

    def test_malformed_and_wrong_key(self):
        for ref in (None,{},dict(self.old,epoch=True),dict(self.old,mac='bad')):
            with self.assertRaises(ValueError): self.change(ref)
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): qualify(self.wpath,self.next,self.old)
        self.assertEqual(inspect(self.wpath,self.integrity),self.old)

    def test_concurrent_reference(self):
        def attempt(_):
            try: return self.change(self.old,secrets.token_bytes(32))['next_reference']
            except PermissionError: return None
        with ThreadPoolExecutor(max_workers=8) as pool: results=[r for r in pool.map(attempt,range(32)) if r is not None]
        self.assertEqual(len(results),1)
        self.assertEqual(inspect(self.wpath,self.integrity),results[0])

    def test_failed_change_preserves_reference(self):
        with self.assertRaises(ValueError): self.change(self.old,self.integrity)
        self.assertEqual(qualify(self.wpath,self.integrity,self.old),self.old)
