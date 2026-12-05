import copy
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from qryptpath.msp_approval import issue, apply, MAX_TTL
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from qryptpath.msp_witness import Witness
from test_msp_portfolio import document


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.key=secrets.token_bytes(32); self.auth=secrets.token_bytes(32)
        self.now=10**12; self.clock=lambda:self.now
        self.p,keys,_=SealedPortfolio.initialize(self.path,[('a','a','editor')],self.key,self.clock)
        self.token=self.p.login(keys['a'])
        self.w=Witness.initialize(self.path.with_name('witness.db'),self.path,self.key)
        self.old=self.w.read(); self.p.put(self.token,'a',document('a'),0)
        self.new=inspect_snapshot(self.path,self.key)
        self.envelope=issue(self.auth,self.old,self.new,self.now,self.now+100)

    def run_apply(self, envelope=None, key=None, clock=None):
        return apply(self.w,self.path,self.key,self.auth if key is None else key,
                     self.envelope if envelope is None else envelope,self.clock if clock is None else clock)

    def test_valid_and_replay(self):
        result=self.run_apply(); self.assertTrue(result['approval_consumed'])
        self.assertFalse(result['runtime_authorized']); self.assertEqual(self.w.read(),self.new)
        self.w=Witness(self.w.path)
        with self.assertRaisesRegex(PermissionError,'already used'): self.run_apply()

    def test_tamper(self):
        for field,value in [('expires',self.now+101),('issued',self.now-1)]:
            altered=copy.deepcopy(self.envelope); altered['payload'][field]=value
            with self.assertRaisesRegex(PermissionError,'authentication'): self.run_apply(altered)
        altered=copy.deepcopy(self.envelope); altered['payload']['approved']['state_mac']='0'*64
        with self.assertRaisesRegex(PermissionError,'authentication'): self.run_apply(altered)
        self.assertEqual(self.w.read(),self.old)

    def test_wrong_key(self):
        with self.assertRaisesRegex(PermissionError,'authentication'): self.run_apply(key=secrets.token_bytes(32))
        with self.assertRaisesRegex(ValueError,'distinct'): self.run_apply(key=self.key)
        self.assertEqual(self.w.read(),self.old)

    def test_expiry_and_future(self):
        self.now+=100
        with self.assertRaisesRegex(PermissionError,'validity'): self.run_apply()
        self.now-=101
        with self.assertRaisesRegex(PermissionError,'validity'): self.run_apply()
        self.assertEqual(self.w.read(),self.old)

    def test_expiry_during_verification(self):
        ticks=iter([self.now,self.now+100])
        with self.assertRaisesRegex(PermissionError,'validity'): self.run_apply(clock=lambda:next(ticks))
        self.assertEqual(self.w.read(),self.old)

    def test_snapshot_changed(self):
        self.p.read(self.token,'a')
        with self.assertRaisesRegex(PermissionError,'snapshot mismatch'): self.run_apply()
        self.assertEqual(self.w.read(),self.old)

    def test_scope_and_bounds(self):
        for approved,expiry in [(self.old,self.now+100),(dict(self.new,instance='0'*64),self.now+100),(self.new,self.now+MAX_TTL+1),(self.new,self.now)]:
            with self.assertRaises(ValueError): issue(self.auth,self.old,approved,self.now,expiry)
        with self.assertRaises(ValueError): self.run_apply({'payload':{},'mac':'0'*64})

    def test_concurrent_consumption(self):
        def attempt(_):
            try: self.run_apply(); return True
            except PermissionError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1); self.assertEqual(self.w.read(),self.new)
