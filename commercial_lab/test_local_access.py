"""Process-local gate tests with native SQLite and local service lifecycle."""
import threading
import unittest
from commercial_lab.local_access import LocalAccess
from commercial_lab.reconciliation import begin,finish,authorize
from commercial_lab.test_local_service import LifecycleTests
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

class AccessTests(LifecycleTests):
    # Reuse the native service harness without repeating inherited tests.
    def config(self):
        d=super().config()
        d.update(access_prices={"professional":self.binding.price,"msp":"price_msp_lab"},
                 on_access_ready=lambda gate:setattr(self,"gate",gate))
        return d
    def decision(self,tenant=None):
        return self.gate.check(authenticated_tenant=self.binding.tenant if tenant is None else tenant,
                               service="managed-reports")
    def test_access_requires_running_process(self):
        self.start()
        self.wait_until(lambda:self.decision()["allowed"])
        self.assertFalse(self.decision("tenant_other")["allowed"])
        self.stop.set()
        self.assertFalse(self.decision()["allowed"])
        self.shutdown()
        self.assertEqual(self.decision()["reason"],"service-inactive")
        with self.assertRaises(ValueError):self.gate.open()
    def test_unopened_gate_denies_even_with_persisted_grant(self):
        g=begin(self.db,self.binding,now=NOW)
        finish(self.db,self.binding,g,self.adapter.fetch(self.binding),now=NOW)
        self.assertTrue(self.allowed())
        gate=LocalAccess(self.db,account=ACCOUNT,bindings=[self.binding],
                         prices={"professional":self.binding.price,"msp":"price_msp_lab"},
                         stop=threading.Event(),clock=lambda:NOW)
        self.assertFalse(gate.check(authenticated_tenant=self.binding.tenant,service="managed-reports")["allowed"])
        gate.close()
        with self.assertRaises(ValueError):gate.open()
    def test_storage_failure_refused(self):
        self.start()
        self.wait_until(lambda:self.decision()["allowed"])
        self.gate._database=self.db.parent/"missing"/"db.sqlite"
        self.assertEqual(self.decision()["reason"],"evidence-unavailable")

# unittest discovers imported TestCase classes too; keep only new cases.
for _name in tuple(vars(LifecycleTests)):
    if _name.startswith("test_"):
        setattr(AccessTests,_name,None)
del LifecycleTests

if __name__=="__main__":unittest.main()
