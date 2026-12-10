"""Synthetic adapter boundary tests; no network or provider credentials."""
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from commercial_lab.entitlements import Binding, Evidence
from commercial_lab.provider_worker import reconcile
from commercial_lab.reconciliation import authorize, begin, finish

NOW=1800000000
ACCOUNT="acct_lab"

class Adapter:
    account=ACCOUNT
    livemode=False
    def __init__(self, callback):self.callback=callback
    def fetch(self,binding):return self.callback(binding)

class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db=Path(self.temp.name)/"billing.sqlite"
        self.binding=Binding(ACCOUNT,"tenant_a","cus_lab","sub_lab","price_pro_lab")
        self.evidence=Evidence(ACCOUNT,"tenant_a","cus_lab","sub_lab","price_pro_lab",False,
            "active",1,NOW-100,NOW+1000,NOW+1,True,False,False,False)
    def access(self):
        return authorize(self.db,self.binding,account=ACCOUNT,tenant="tenant_a",
            prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
            service="managed-reports",now=NOW+2)["allowed"]
    def run_worker(self,adapter=None,times=(NOW,NOW+2)):
        return reconcile(self.db,self.binding,
            adapter=Adapter(lambda b:self.evidence) if adapter is None else adapter,
            expected_account=ACCOUNT,clock=iter(times).__next__)
    def test_success(self):
        self.assertTrue(self.run_worker()["committed"])
        self.assertTrue(self.access())
    def test_provider_failure_revokes_previous_cache(self):
        self.run_worker()
        def fail(b):raise OSError("synthetic outage")
        self.assertFalse(self.run_worker(Adapter(fail),times=(NOW+2,))["committed"])
        self.assertFalse(self.access())
    def test_live_or_wrong_account_refused_before_fetch(self):
        def fail(b):self.fail("adapter should not be called")
        for key,value in (("livemode",True),("livemode",0),("account","acct_other")):
            adapter=Adapter(fail)
            setattr(adapter,key,value)
            with self.assertRaises(ValueError):self.run_worker(adapter)
        self.assertFalse(self.db.exists())
    def test_slow_or_backward_clock(self):
        for times in ((NOW,NOW+31),(NOW,NOW-1)):
            self.assertFalse(self.run_worker(times=times)["committed"])
        self.assertFalse(self.access())
    def test_stale_or_future_evidence(self):
        for stamp in (NOW-1,NOW+3):
            adapter=Adapter(lambda b:replace(self.evidence,reconciled_at=stamp))
            self.assertFalse(self.run_worker(adapter)["committed"])
            self.assertFalse(self.access())
    def test_invalid_type_or_cross_tenant(self):
        for evidence in ({"paid":True},replace(self.evidence,tenant="tenant_b"),replace(self.evidence,livemode=True)):
            self.assertFalse(self.run_worker(Adapter(lambda b:evidence))["committed"])
            self.assertFalse(self.access())
    def test_superseded_worker_cannot_restore_access(self):
        def superseded(b):
            generation=begin(self.db,b,now=NOW+1)
            finish(self.db,b,generation,replace(self.evidence,paid=False),now=NOW+1)
            return self.evidence
        self.assertFalse(self.run_worker(Adapter(superseded))["committed"])
        self.assertFalse(self.access())

if __name__=="__main__":unittest.main()
