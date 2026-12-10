"""Local scheduler tests with real SQLite and synthetic provider observations."""
import tempfile
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding,Evidence
from commercial_lab.reconciliation import authorize
from commercial_lab.reconciliation_dispatch import Dispatcher,due
from commercial_lab.webhook_inbox import receive
from commercial_lab.test_webhook_inbox import SECRET,ACCOUNT,NOW,payload,header

class Adapter:
    account=ACCOUNT
    livemode=False
    def __init__(self,clock):
        self.clock=clock
        self.calls=[]
        self.fail=False
        self.refunded=False
    def fetch(self,b):
        self.calls.append(b.tenant)
        if self.fail:
            raise OSError("test outage")
        now=self.clock()
        return Evidence(b.account,b.tenant,b.customer,b.subscription,b.price,False,
                        "active",1,NOW-100,NOW+1000,now,True,self.refunded,False,False)

class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"billing.sqlite"
        self.now=NOW
        self.clock=lambda:self.now
        self.adapter=Adapter(self.clock)
        self.bindings=[Binding(ACCOUNT,"tenant_"+str(i),"cus_"+str(i),"sub_"+str(i),"price_pro_lab") for i in range(3)]
    def dispatcher(self,bindings=None,batch=1):
        return Dispatcher(self.db,bindings=self.bindings if bindings is None else bindings,
                          adapter=self.adapter,account=ACCOUNT,clock=self.clock,batch=batch)
    def allowed(self,b):
        return authorize(self.db,b,account=ACCOUNT,tenant=b.tenant,
                         prices={"professional":b.price,"msp":"price_msp_lab"},
                         service="managed-reports",now=self.now)["allowed"]
    def notify(self,event_id="evt_lab"):
        raw=payload(id=event_id)
        return receive(self.db,raw,header(raw,stamp=self.now),SECRET,account=ACCOUNT,now=self.now)
    def test_bounded_fair_initial_passes(self):
        d=self.dispatcher()
        for b in self.bindings:
            self.assertEqual(d.run_pass()["committed"],1)
            self.assertTrue(self.allowed(b))
        self.assertEqual(self.adapter.calls,[b.tenant for b in self.bindings])
        self.assertEqual(d.run_pass()["attempted"],0)
    def test_refresh_and_restart(self):
        b=self.bindings[0]
        self.dispatcher([b]).run_pass()
        self.now+=59
        self.assertEqual(self.dispatcher([b]).run_pass()["attempted"],0)
        self.now+=1
        self.assertEqual(self.dispatcher([b]).run_pass()["committed"],1)
        self.assertTrue(self.allowed(b))
    def test_notification_invalidates_then_refund_is_denied(self):
        b=self.bindings[0]
        d=self.dispatcher([b])
        d.run_pass()
        self.assertTrue(self.allowed(b))
        self.notify()
        self.assertFalse(self.allowed(b))
        self.adapter.refunded=True
        self.assertEqual(d.run_pass()["committed"],1)
        self.assertFalse(self.allowed(b))
        self.notify()
        self.assertEqual(d.run_pass()["attempted"],0)
    def test_provider_failure_and_bounded_retry(self):
        b=self.bindings[0]
        d=self.dispatcher([b])
        self.adapter.fail=True
        self.assertEqual(d.run_pass()["committed"],0)
        self.assertFalse(self.allowed(b))
        self.now+=9
        self.assertEqual(d.run_pass()["attempted"],0)
        self.now+=1
        self.adapter.fail=False
        self.assertEqual(d.run_pass()["committed"],1)
        self.assertTrue(self.allowed(b))
    def test_new_event_bypasses_retry_delay(self):
        b=self.bindings[0]
        d=self.dispatcher([b])
        self.adapter.fail=True
        d.run_pass()
        self.notify()
        self.adapter.fail=False
        self.assertEqual(d.run_pass()["committed"],1)
    def test_invalid_registry_rejected(self):
        b=self.bindings[0]
        for registry in ([b,b],[Binding("acct_other",b.tenant,b.customer,b.subscription,b.price)],[]):
            with self.assertRaises(ValueError):
                self.dispatcher(registry)
        with self.assertRaises(ValueError):
            self.dispatcher(batch=5)
    def test_clock_regression_refused(self):
        b=self.bindings[0]
        self.dispatcher([b]).run_pass()
        self.now-=1
        with self.assertRaises(ValueError):
            due(self.db,b,now=self.now)

if __name__=="__main__":unittest.main()
