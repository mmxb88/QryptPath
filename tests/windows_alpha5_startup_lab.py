"""Alpha 5 startup admission: existing stores only, no implicit activation."""
import hashlib
import json
import os
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_third_audit_activation_lab as base
from qryptpath.msp_alpha5_startup import admit_pilot
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_receipt_rpc import ReceiptDispatcher
from qryptpath.msp_windows_rpc import encode_frame,decode_frame

class Tests(base.Tests):
    def setUp(self):
        super().setUp()
        self.wpath=self.root/'workspace.db'
        self.rpath=self.root/'registry.db'
        self.wkey=os.urandom(32)
        self.rkey=os.urandom(32)
        self.password=os.urandom(24).hex()
        self.w=ReceiptWorkspace.create(self.wpath,self.wkey)
        self.w.initialize_receipts(authorized=True)
        self.r=AccessRegistry.create(self.rpath,self.rkey,'admin',self.password,workspace=self.w)

    def startup(self,**overrides):
        d=json.loads((self.root/'third-activation-input.json').read_text())
        opts=dict(workspace=self.wpath,registry=self.rpath,workspace_key=self.wkey,
                  registry_key=self.rkey,legacy=self.src,source=self.dst,successor=self.third,
                  new_key=self.third_key,entries=d['entries'],archives=self.physical(),
                  catalog_key=self.ck,stream=self.stream,anchors=dict(d['options'],**d['cold']))
        opts.update(overrides)
        return admit_pilot(**opts)

    def hashes(self):
        return [hashlib.sha256(p.read_bytes()).digest() for p in
                (self.wpath,self.rpath,self.src,self.arc,self.dst,self.out,self.third)]

    def test_existing_startup_and_rpc(self):
        self.ready_third()
        base.reopen(self.root)
        before=self.hashes()
        b,j=self.startup()
        try:
            self.assertEqual(before,self.hashes())
            d=ReceiptDispatcher(b,j)
            result=decode_frame(d.exchange(encode_frame(dict(operation='login',
                args=dict(username='admin',password=self.password)))))
            self.assertTrue(result['ok'])
            self.assertEqual(j.verify()['events'],2)
            self.assertEqual(j.verify()['cumulative_events'],104)
        finally:b.close()
        b,j=self.startup()
        try:self.assertEqual(j.verify()['events'],2)
        finally:b.close()
        print('ALPHA5_STARTUP_OK stores=7 readback_unchanged=true rpc_events=2 reopened=true',flush=True)

    def test_sealed_no_implicit_claim(self):
        self.ready_third()
        before=self.hashes()
        with self.assertRaises(ValueError):self.startup()
        self.assertEqual(before,self.hashes())

    def test_unretired_no_mutation(self):
        self.ready_third(False)
        before=self.hashes()
        with self.assertRaises(ValueError):self.startup()
        self.assertEqual(before,self.hashes())

    def test_pending_requires_offline_recovery(self):
        self.ready_third()
        j=base.reopen(self.root)
        j.append('f'*32,'save-receipt-v1','intent')
        before=self.hashes()
        with self.assertRaisesRegex(ValueError,'offline receipt recovery'):self.startup()
        self.assertEqual(before,self.hashes())

    def test_wrong_binding_and_keys(self):
        self.ready_third();base.reopen(self.root)
        before=self.hashes()
        with self.assertRaises(ValueError):self.startup(registry_key=self.wkey)
        with self.assertRaises(ValueError):self.startup(workspace_key=os.urandom(32))
        other=self.root/'other.db';key=os.urandom(32)
        w=ReceiptWorkspace.create(other,key)
        w.initialize_receipts(authorized=True)
        with self.assertRaises(ValueError):self.startup(workspace=other,workspace_key=key)
        self.assertEqual(before,self.hashes())

    def test_missing_store_refused(self):
        self.ready_third();base.reopen(self.root)
        missing=self.root/'missing.db'
        with self.assertRaises(OSError):self.startup(workspace=missing)
        self.assertFalse(missing.exists())

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
