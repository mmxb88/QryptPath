import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from qryptpath.msp_anchor_store import AnchorStore
from qryptpath.msp_approval import issue
from qryptpath.msp_restore import inspect_snapshot
from test_msp_portfolio import document
from qryptpath.msp_keyring_anchor import inspect
from qryptpath.msp_keyring_sealed import SealedKeyring
from qryptpath.msp_sealed import SealedPortfolio


class AnchorStoreTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.registry=self.path.with_name('keys.db'); self.anchor=self.path.with_name('anchor.db')
        self.state,self.admin,self.auth,self.integrity,self.next=[secrets.token_bytes(32) for _ in range(5)]
        self.p,keys,_=SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,lambda:10**12)
        self.token=self.p.login(keys['a'])
        SealedKeyring.initialize(self.registry,self.path,self.state,self.admin,self.auth,self.integrity)
        self.old=inspect(self.registry,self.integrity)
        self.store=AnchorStore.initialize(self.anchor,self.registry,self.integrity,self.old)

    def change(self):
        return self.store.change(self.registry,self.integrity,self.old,self.admin,self.next)

    def test_change_reopen(self):
        new=self.change()['next_reference']
        self.assertEqual(AnchorStore(self.anchor).status(),dict(reference=new,pending=None,runtime_authorized=False))
        with self.assertRaisesRegex(PermissionError,'anchor conflict'): self.change()

    def test_failed_operation_pending(self):
        with self.assertRaises(ValueError): self.store.change(self.registry,self.integrity,self.old,self.admin,self.integrity)
        status=self.store.status(); self.assertEqual(status['reference'],self.old)
        with self.assertRaisesRegex(PermissionError,'pending'): self.change()
        self.store.recover(self.registry,self.integrity,status['pending'],self.old)
        self.change()

    def test_rollback_rejected(self):
        backup=self.registry.with_name('backup.db'); shutil.copyfile(self.registry,backup)
        new=self.change()['next_reference']; shutil.copyfile(backup,self.registry)
        with self.assertRaises(PermissionError): self.store.change(self.registry,self.integrity,new,self.admin)
        status=self.store.status()
        with self.assertRaisesRegex(PermissionError,'regression'): self.store.recover(self.registry,self.integrity,status['pending'],self.old)
        self.assertEqual(self.store.status(),status)

    def test_concurrent(self):
        def attempt(_):
            try: self.change(); return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1)

    def test_crash_after_registry_commit(self):
        code='''import json,os,sys
import qryptpath.msp_anchor_store as m
key,admin,new,old=json.load(sys.stdin)
original=m.guarded_change
def crash(*args):
    original(*args)
    os._exit(79)
m.guarded_change=crash
m.AnchorStore(sys.argv[1]).change(sys.argv[2],bytes.fromhex(key),old,bytes.fromhex(admin),bytes.fromhex(new))
'''
        child=subprocess.run([sys.executable,'-c',code,str(self.anchor),str(self.registry)],input=json.dumps([self.integrity.hex(),self.admin.hex(),self.next.hex(),self.old]),text=True,timeout=10)
        self.assertEqual(child.returncode,79)
        store=AnchorStore(self.anchor); status=store.status(); self.assertEqual(status['reference'],self.old)
        self.assertIsNotNone(status['pending'])
        new=inspect(self.registry,self.integrity); self.assertEqual(new['epoch'],2)
        with self.assertRaises(PermissionError): store.recover(self.registry,self.integrity,status['pending'],self.old)
        self.assertEqual(store.recover(self.registry,self.integrity,status['pending'],new)['reference'],new)
        with self.assertRaises(PermissionError): store.recover(self.registry,self.integrity,status['pending'],new)

    def test_crash_after_reservation(self):
        code='import json,os,sys; from qryptpath.msp_anchor_store import AnchorStore; AnchorStore(sys.argv[1])._reserve(json.load(sys.stdin)); os._exit(78)'
        child=subprocess.run([sys.executable,'-c',code,str(self.anchor)],input=json.dumps(self.old),text=True,timeout=10)
        self.assertEqual(child.returncode,78)
        status=AnchorStore(self.anchor).status(); self.assertIsNotNone(status['pending'])
        self.assertEqual(inspect(self.registry,self.integrity),self.old)
        self.store.recover(self.registry,self.integrity,status['pending'],self.old)
        self.change()

    def test_apply(self):
        self.p.put(self.token,'a',document('a'),0)
        new=inspect_snapshot(self.path,self.state)
        envelope=issue(self.auth,self.old['checkpoint'],new,10**12,10**12+100)
        result=self.store.apply(self.registry,self.integrity,self.old,self.path,self.state,self.auth,envelope,clock=lambda:10**12)
        self.assertTrue(result['approval_consumed'])
        self.assertEqual(self.store.status()['reference'],result['next_reference'])
        self.assertIsNone(self.store.status()['pending'])
