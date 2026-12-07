"""Receipt RPC on an activated SQLCipher successor; synthetic hosted lab only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_sqlcipher_receipt_rpc_lab as base
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_receipt_rpc import ReceiptBroker,ReceiptDispatcher,reconcile_committed
from qryptpath.msp_windows_rpc import encode_frame,decode_frame
from qryptpath.msp_audit_archive import create_archive
from qryptpath.msp_archive_admission import admit_archive
from qryptpath.msp_archive_chain import ZERO
from qryptpath.msp_audit_successor import prepare_successor
from qryptpath.msp_audit_retirement import retire_predecessor
from qryptpath.msp_audit_activation import activate_successor

def open_active(root,data):
    keys={k:bytes.fromhex(v) for k,v in data['keys'].items()}
    args=(root/'audit.db',root/'successor.db',keys['audit'],keys['next'],data['entries'],
          [(root/'archive.db',keys['audit'],keys['archive'])],keys['catalog'],data['stream'])
    return activate_successor(*args,authorized=True,**data['anchor'])

def child(root):
    data=json.loads((root/'lab-input.json').read_text())
    keys={k:bytes.fromhex(v) for k,v in data['keys'].items()}
    w=ReceiptWorkspace(root/'workspace.db',keys['workspace'])
    r=AccessRegistry(root/'registry.db',keys['registry'])
    j=open_active(root,data)
    b=ReceiptBroker(w,r)
    d=ReceiptDispatcher(b,j)
    def call(op,**args):
        return decode_frame(d.exchange(encode_frame(dict(operation=op,args=args))))
    token=call('login',username='analyst',password='synthetic-analyst-pass')['result']
    original=b.save_receipted
    def crash(*args,**kw):
        original(*args,**kw)
        os._exit(71)
    with patch.object(b,'save_receipted',side_effect=crash):
        call('save',token=token,tenant='alpha',raw_b64=base64.b64encode(base.raw('alpha')).decode(),fmt='json',horizon=[60,180],expected_revision=1)
    raise AssertionError('expected abrupt exit after committed receipt')

class Tests(base.Tests):
    def setUp(self):
        super().setUp()
        self.b.close()
        self.old=self.j
        self.keys.update({n:os.urandom(32) for n in ('next','archive','catalog')})
        src=self.root/'audit.db';arc=self.root/'archive.db';dst=self.root/'successor.db'
        proof=create_archive(src,arc,self.keys['audit'],self.keys['archive'],authorized=True)
        self.archives=[(arc,self.keys['audit'],self.keys['archive'])]
        stream=os.urandom(32).hex()
        entries=admit_archive([],[],self.archives[0],self.keys['catalog'],stream,expected_segments=0,
            expected_tip=ZERO,expected_count=proof['events'],expected_head=proof['head'],authorized=True)
        anchor=dict(expected_segments=1,expected_tip=entries[-1]['tag'],successor_id=os.urandom(32).hex())
        args=(src,dst,self.keys['audit'],self.keys['next'],entries,self.archives,self.keys['catalog'],stream)
        prepare_successor(*args,authorized=True,**anchor)
        retire_predecessor(*args,authorized=True,**anchor)
        self.data=dict(keys={k:v.hex() for k,v in self.keys.items()},entries=entries,stream=stream,anchor=anchor)
        self.j=open_active(self.root,self.data)
        self.b=ReceiptBroker(self.w,self.r)
        self.d=ReceiptDispatcher(self.b,self.j)
        self.token=self.call('login',username='analyst',password='synthetic-analyst-pass')['result']

    def reopen(self):
        self.b.close()
        self.w=ReceiptWorkspace(self.root/'workspace.db',self.keys['workspace'])
        self.r=AccessRegistry(self.root/'registry.db',self.keys['registry'])
        self.j=open_active(self.root,self.data)
        self.b=ReceiptBroker(self.w,self.r)

    def test_live_authority_refusal(self):
        with self.old.connection() as db:
            db.execute('UPDATE activation_claim SET mac=?',(b'\0'*32,))
        self.assertEqual(self.save()['error'],'operation-refused')
        self.assertTrue(self.d.failed)
        self.assertEqual(len(self.w.history('alpha')),1)
        with self.assertRaises(ValueError):self.j.verify()

    def test_cumulative_history(self):
        before=hashlib.sha256((self.root/'archive.db').read_bytes()).digest()
        self.assertEqual(self.save(),{'ok':True,'result':2})
        proof=self.j.verify()
        self.assertEqual(proof['events'],4)
        self.assertEqual(proof['cumulative_events'],6)
        self.assertEqual(hashlib.sha256((self.root/'archive.db').read_bytes()).digest(),before)
        print('ACTIVE_RECEIPT_RPC_OK cumulative=6 archive_unchanged=true',flush=True)

    def test_real_commit_exit(self):
        self.b.close()
        (self.root/'lab-input.json').write_text(json.dumps(self.data))
        p=subprocess.run([sys.executable,__file__,'child',str(self.root)],timeout=40)
        self.assertEqual(p.returncode,71)
        self.reopen()
        self.assertEqual(len(self.w.history('alpha')),2)
        self.assertEqual(self.j.verify()['unresolved_intents'],1)
        with self.assertRaises(ValueError):ReceiptDispatcher(self.b,self.j)
        self.assertEqual(reconcile_committed(self.b,self.j,authorized=True),2)
        self.assertEqual(self.j.events()[-1]['state'],'recovered-commit')
        self.assertEqual(self.j.verify()['unresolved_intents'],0)
        self.assertEqual(len(self.w.history('alpha')),2)
        ReceiptDispatcher(self.b,self.j)
        print('ACTIVE_RECEIPT_RPC_CRASH_OK exit=71 revision=2 duplicate=false pending=0',flush=True)

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    if len(sys.argv)==3 and sys.argv[1]=='child':
        child(Path(sys.argv[2]))
    else:
        unittest.main(verbosity=2)
