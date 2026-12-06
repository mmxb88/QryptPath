"""Receipt RPC integration qualification; real SQLCipher stores, synthetic data."""
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_receipt_rpc import ReceiptBroker,ReceiptDispatcher,reconcile_committed
from qryptpath.msp_windows_rpc import encode_frame,decode_frame

FIXTURE=Path(__file__).resolve().parents[1]/'examples'/'synthetic.json'
def raw(tenant):
    r=json.loads(FIXTURE.read_bytes());r['tenant']=tenant
    return json.dumps(r).encode()

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.keys={n:os.urandom(32) for n in ('workspace','registry','audit')}
        self.w=ReceiptWorkspace.create(self.root/'workspace.db',self.keys['workspace'])
        self.w.save('alpha',raw('alpha'),'json',[60,180],0)
        self.w.initialize_receipts(authorized=True)
        self.r=AccessRegistry.create(self.root/'registry.db',self.keys['registry'],'admin','synthetic-admin-pass',workspace=self.w)
        self.r.add('analyst','synthetic-analyst-pass','analyst','alpha')
        self.j=AuditJournal.create(self.root/'audit.db',self.keys['audit'])
        self.b=ReceiptBroker(self.w,self.r)
        self.d=ReceiptDispatcher(self.b,self.j)
        self.token=self.call('login',username='analyst',password='synthetic-analyst-pass')['result']
    def call(self,op,**args):
        return decode_frame(self.d.exchange(encode_frame(dict(operation=op,args=args))))
    def save(self,tenant='alpha',revision=1):
        return self.call('save',token=self.token,tenant=tenant,raw_b64=base64.b64encode(raw(tenant)).decode(),fmt='json',horizon=[60,180],expected_revision=revision)
    def reopen(self):
        self.w=ReceiptWorkspace(self.root/'workspace.db',self.keys['workspace'])
        self.r=AccessRegistry(self.root/'registry.db',self.keys['registry'])
        self.j=AuditJournal(self.root/'audit.db',self.keys['audit'])
        self.b=ReceiptBroker(self.w,self.r)
    def test_normal_rpc(self):
        self.assertEqual(self.save(),{'ok':True,'result':2})
        ev=self.j.events()
        self.assertEqual((ev[-2]['operation'],ev[-1]['state']),('save-receipt-v1','success'))
        self.assertEqual(self.j.verify()['unresolved_intents'],0)
        self.assertEqual(self.save()['error'],'invalid-request')
        self.assertFalse(self.d.failed)
    def test_permission_refusal(self):
        self.assertEqual(self.save('beta')['error'],'permission-refused')
        self.assertFalse(self.d.failed)
        self.assertEqual(self.j.verify()['unresolved_intents'],0)
        self.assertEqual(self.w.history('beta'),[])
    def test_committed_audit_failure_reconcile(self):
        original=self.j.append
        def fail(c,op,state,**kwargs):
            if op=='save-receipt-v1' and state=='success':raise OSError('injected audit failure')
            return original(c,op,state,**kwargs)
        with patch.object(self.j,'append',side_effect=fail):
            self.assertEqual(self.save()['error'],'operation-refused')
        self.assertTrue(self.d.failed)
        self.reopen()
        with self.assertRaises(ValueError):ReceiptDispatcher(self.b,self.j)
        self.assertEqual(reconcile_committed(self.b,self.j,authorized=True),2)
        self.assertEqual(self.j.events()[-1]['state'],'recovered-commit')
        self.assertEqual(self.j.verify()['unresolved_intents'],0)
        ReceiptDispatcher(self.b,self.j)
        with self.assertRaises(ValueError):reconcile_committed(self.b,self.j,authorized=True)
        self.assertEqual(len(self.w.history('alpha')),2)
        print('RPC_RECEIPT_RECOVERED committed=true duplicate=false reply_not_claimed=true',flush=True)
    def test_missing_receipt_remains_pending(self):
        with patch.object(self.b,'save_receipted',side_effect=OSError('injected storage failure')):
            self.assertEqual(self.save()['error'],'operation-refused')
        self.reopen()
        with self.assertRaises(ValueError):reconcile_committed(self.b,self.j,authorized=True)
        self.assertEqual(self.j.verify()['unresolved_intents'],1)
        self.assertEqual(len(self.w.history('alpha')),1)
    def test_legacy_intent_refused(self):
        self.j.append('a'*32,'save','intent')
        with self.assertRaises(ValueError):reconcile_committed(self.b,self.j,authorized=True)
        self.assertEqual(self.j.verify()['unresolved_intents'],1)
    def test_wrong_binding_refused(self):
        self.j.append('a'*32,'save-receipt-v1','intent')
        self.w.save_with_receipt('alpha',raw('alpha'),'json',[60,180],1,correlation='a'*32,binding='b'*64)
        with self.assertRaises(ValueError):reconcile_committed(self.b,self.j,authorized=True)
        self.assertEqual(self.j.verify()['unresolved_intents'],1)
    def test_changed_head_refused(self):
        self.j.append('a'*32,'save-receipt-v1','intent')
        c,b,head=self.j.pending_receipt()
        self.j.append('d'*32,'login','intent')
        with self.assertRaises(ValueError):self.j.append(c,'save-receipt-v1','recovered-commit',expected_head=head)
    def test_explicit_authorization(self):
        with self.assertRaises(PermissionError):reconcile_committed(self.b,self.j)

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('disposable hosted Windows only')
    unittest.main(verbosity=2)
