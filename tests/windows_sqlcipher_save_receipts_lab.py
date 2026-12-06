"""Native encrypted receipt proof. Disposable test data; no automatic audit recovery."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_encrypted_workspace import generate_key,load_key
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_windows_rpc import AuditedDispatcher

BINDING='b'*64
CORRELATION='c'*32
FIXTURE=Path(__file__).resolve().parents[1]/'examples'/'synthetic.json'

def raw(revision):
    r=json.loads(FIXTURE.read_bytes())
    r['tenant']='alpha'
    r['assets'][0]['duration_months']=7+revision
    return json.dumps(r).encode()

def open_workspace(root):
    return ReceiptWorkspace(root/'workspace.db',load_key(root/'workspace.key'))

def save(w,correlation=CORRELATION,binding=BINDING,revision=2):
    return w.save_with_receipt('alpha',raw(revision),'json',[60,180],1,
                               correlation=correlation,binding=binding)

def child(root,mode):
    w=open_workspace(root)
    if mode=='before-commit':
        original=w.connection
        @contextmanager
        def interrupted():
            with original() as db:
                yield db
                assert db.in_transaction
                assert db.execute('SELECT count(*) FROM save_receipts_v1').fetchone()==(1,)
                assert db.execute("SELECT MAX(revision) FROM snapshots WHERE tenant='alpha'").fetchone()==(2,)
                os._exit(71)
        w.connection=interrupted
    assert save(w)==2
    os._exit(71)

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        generate_key(self.root/'workspace.key')
        self.key=load_key(self.root/'workspace.key')
        self.w=ReceiptWorkspace.create(self.root/'workspace.db',self.key)
        self.assertIsInstance(self.w,ReceiptWorkspace)
        self.assertEqual(self.w.save('alpha',raw(1),'json',[60,180],0),1)
        self.w.initialize_receipts(authorized=True)

    def crash(self,mode):
        p=subprocess.run([sys.executable,__file__,'child',str(self.root),mode],timeout=30)
        self.assertEqual(p.returncode,71)
        w=open_workspace(self.root)
        self.assertTrue(w.integrity())
        self.assertEqual(load_key(self.root/'workspace.key'),self.key)
        return w

    def test_before_commit_both_rolled_back(self):
        w=self.crash('before-commit')
        self.assertIsNone(w.receipt(CORRELATION,BINDING))
        self.assertEqual([x['revision'] for x in w.history('alpha')],[1])
        print('RECEIPT_ATOMIC_ROLLBACK revision=1 receipt=absent',flush=True)

    def test_after_commit_both_preserved(self):
        w=self.crash('after-commit')
        r=w.receipt(CORRELATION,BINDING)
        self.assertEqual(r['revision'],2)
        self.assertEqual(r['source_sha256'],hashlib.sha256(raw(2)).hexdigest())
        self.assertEqual(save(w),2)
        self.assertEqual([x['revision'] for x in w.history('alpha')],[2,1])
        print('RECEIPT_ATOMIC_COMMIT revision=2 receipt=verified duplicate=false',flush=True)

    def test_correlation_conflict_and_binding(self):
        save(self.w)
        with self.assertRaises(ValueError): save(self.w,revision=3)
        with self.assertRaises(ValueError): save(self.w,binding='d'*64)
        with self.assertRaises(ValueError): self.w.receipt(CORRELATION,'d'*64)
        self.assertEqual(len(self.w.history('alpha')),2)

    def test_revision_conflict_no_receipt(self):
        save(self.w)
        with self.assertRaises(ValueError): save(self.w,correlation='e'*32)
        self.assertIsNone(self.w.receipt('e'*32,BINDING))

    def test_tampered_mac_refused(self):
        save(self.w)
        with self.w.connection() as db:
            db.execute('UPDATE save_receipts_v1 SET mac=?',(b'\0'*32,))
        with self.assertRaises(ValueError): self.w.receipt(CORRELATION,BINDING)

    def test_snapshot_mismatch_refused(self):
        save(self.w)
        with self.w.connection() as db:
            db.execute("UPDATE snapshots SET raw=? WHERE tenant='alpha' AND revision=2",(raw(1),))
        with self.assertRaises(ValueError): self.w.receipt(CORRELATION,BINDING)

    def test_legacy_audit_still_blocked(self):
        generate_key(self.root/'audit.key')
        j=AuditJournal.create(self.root/'audit.db',load_key(self.root/'audit.key'))
        j.append(CORRELATION,'save','intent')
        save(self.w)
        with self.assertRaisesRegex(ValueError,'audit admission refused'):
            AuditedDispatcher(None,j)
        self.assertEqual(j.verify()['unresolved_intents'],1)

    def test_schema_requires_authorization(self):
        with self.assertRaises(PermissionError): self.w.initialize_receipts()
        with self.assertRaises(ValueError): self.w.initialize_receipts(authorized=True)

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('disposable hosted Windows only')
    if len(sys.argv)==4 and sys.argv[1]=='child':
        child(Path(sys.argv[2]),sys.argv[3])
    else:
        unittest.main(verbosity=2)
