import json
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_recovery import recovery_status, reconcile
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from qryptpath.msp_witness import Witness
from test_msp_portfolio import document


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'live.db'; self.old = self.path.with_name('old.db')
        self.key = secrets.token_bytes(32); self.clock = lambda: 10**12
        self.p, keys, _ = SealedPortfolio.initialize(self.path, [('a','a','editor')], self.key, self.clock)
        self.token = self.p.login(keys['a'])
        self.w = Witness.initialize(self.path.with_name('witness.db'), self.path, self.key)
        self.previous = self.w.read(); shutil.copyfile(self.path,self.old)

    def advance(self):
        self.p.put(self.token,'a',document('a'),0)
        return inspect_snapshot(self.path,self.key)

    def test_observe_no_advance(self):
        self.assertEqual(recovery_status(self.w,self.path,self.key)['status'],'aligned')
        approved = self.advance()
        status = recovery_status(self.w,self.path,self.key)
        self.assertEqual(status['status'],'pending-review')
        self.assertEqual(status['observed'],approved)
        self.assertFalse(status['runtime_authorized'])
        self.assertEqual(self.w.read(),self.previous)

    def test_exact_approval_and_retry(self):
        approved = self.advance()
        result = reconcile(self.w,self.path,self.key,self.previous,approved)
        self.assertTrue(result['changed']); self.assertFalse(result['replay_executed'])
        self.assertFalse(result['runtime_authorized'])
        retry = reconcile(Witness(self.w.path),self.path,self.key,self.previous,approved)
        self.assertFalse(retry['changed']); self.assertEqual(self.w.read(),approved)

    def test_unapproved_descendant(self):
        approved = self.advance()
        self.p.read(self.token,'a')
        with self.assertRaisesRegex(ValueError,'approval mismatch'):
            reconcile(self.w,self.path,self.key,self.previous,approved)
        self.assertEqual(self.w.read(),self.previous)

    def test_old_snapshot_and_fork(self):
        approved = self.advance()
        reconcile(self.w,self.path,self.key,self.previous,approved)
        branch = SealedPortfolio(self.old,self.key,self.clock)
        branch.read(self.token,'a'); branch.read(self.token,'a')
        with self.assertRaisesRegex(ValueError,'not descended'):
            recovery_status(self.w,self.old,self.key)
        self.assertEqual(self.w.read(),approved)

    def test_conflicting_witness(self):
        approved = self.advance()
        self.p.read(self.token,'a')
        newer = self.w.advance(self.path,self.key,self.previous)
        with self.assertRaisesRegex(ValueError,'witness conflict'):
            reconcile(self.w,self.path,self.key,self.previous,approved)
        self.assertEqual(self.w.read(),newer)

    def test_process_exit_after_portfolio_commit(self):
        # The child commits a harmless audited read, then exits before witness update.
        code = "import json,os,sys; from qryptpath.msp_sealed import SealedPortfolio; key,token=json.load(sys.stdin); p=SealedPortfolio(sys.argv[1],bytes.fromhex(key),lambda:10**12); p.read(token,'a'); os._exit(74)"
        child = subprocess.run([sys.executable,'-c',code,str(self.path)],input=json.dumps([self.key.hex(),self.token]),text=True,timeout=10)
        self.assertEqual(child.returncode,74)
        self.assertEqual(self.w.read(),self.previous)
        status = recovery_status(self.w,self.path,self.key)
        self.assertEqual(status['status'],'pending-review')
        # Test fixture simulates independent approval of the exact expected result.
        approved = inspect_snapshot(self.path,self.key)
        self.assertEqual(approved['sequence'],self.previous['sequence']+1)
        reconcile(self.w,self.path,self.key,self.previous,approved)
        self.assertEqual(self.w.read(),approved)

    def crash_reconcile(self, approved, boundary):
        code = """import json,os,sys
from contextlib import contextmanager
from qryptpath.msp_witness import Witness
from qryptpath.msp_recovery import reconcile
key,previous,approved=json.load(sys.stdin)
w=Witness(sys.argv[1])
if sys.argv[3]=='before':
    original=w._transaction
    @contextmanager
    def interrupted():
        with original() as db:
            yield db
            os._exit(75)
    w._transaction=interrupted
reconcile(w,sys.argv[2],bytes.fromhex(key),previous,approved)
os._exit(76)
"""
        return subprocess.run([sys.executable,'-c',code,str(self.w.path),str(self.path),boundary],
                              input=json.dumps([self.key.hex(),self.previous,approved]),text=True,timeout=10).returncode

    def test_exit_before_witness_commit(self):
        approved = self.advance()
        self.assertEqual(self.crash_reconcile(approved,'before'),75)
        w = Witness(self.w.path)
        self.assertEqual(w.read(),self.previous)
        self.assertTrue(reconcile(w,self.path,self.key,self.previous,approved)['changed'])

    def test_exit_after_witness_commit(self):
        approved = self.advance()
        self.assertEqual(self.crash_reconcile(approved,'after'),76)
        w = Witness(self.w.path)
        self.assertEqual(w.read(),approved)
        self.assertFalse(reconcile(w,self.path,self.key,self.previous,approved)['changed'])
