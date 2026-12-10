"""Customer service sessions using native SQLite and synthetic paid evidence."""
import tempfile
import threading
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.local_access import LocalAccess
from commercial_lab.managed_report import MachineSummary
from commercial_lab.msp_portfolio import DurableDelegations
from commercial_lab.customer_sessions import CustomerSessions
from commercial_lab.reconciliation import begin,finish,invalidate_account
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

class CustomerSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"db.sqlite"
        self.now=NOW
        self.clock=lambda:self.now
        self.stop=threading.Event()
        self.pro=Binding(ACCOUNT,"pro_a","cus_a","sub_a","price_pro_lab")
        self.msp=Binding(ACCOUNT,"msp_a","cus_b","sub_b","price_msp_lab")
        self.gate=LocalAccess(self.db,account=ACCOUNT,bindings=[self.pro,self.msp],
            prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
            stop=self.stop,clock=self.clock)
        self.gate.open()
        self.addCleanup(self.gate.close)
        for b in (self.pro,self.msp):
            g=begin(self.db,b,now=NOW)
            finish(self.db,b,g,Adapter(self.clock).fetch(b),now=NOW)
        self.d=DurableDelegations(self.db,account=ACCOUNT)
        self.d.grant(msp="msp_a",owner="owner_a",machines=["machine_a"],
                     now=NOW,expires=NOW+300,authorized=True)
        self.calls=[]
        self.hook=lambda:None
        self.sessions=self.make_sessions()
        self.addCleanup(self.sessions.close)
        self.a=self.sessions.issue(tenant="pro_a",ttl=60,authorized=True)
        self.b=self.sessions.issue(tenant="msp_a",ttl=60,authorized=True)
    def source(self,tenant):
        self.calls.append(tenant)
        self.hook()
        return [MachineSummary(tenant,"machine_a",NOW-10,10,3,1)]
    def make_sessions(self):
        return CustomerSessions(self.gate,clock=self.clock,report_source=self.source,
            fleet_source=self.source,roster_source=lambda t:["machine_a"],delegations=self.d)
    def test_report_identity_derived_from_session(self):
        r=self.sessions.managed_report(self.a)
        self.assertIn("Inventory observations: 10",r["content"])
        self.assertEqual(self.calls,["pro_a"])
    def test_msp_scope_and_professional_refusal(self):
        with self.assertRaises(PermissionError):self.sessions.own_fleet(self.a)
        with self.assertRaises(PermissionError):
            self.sessions.delegated_fleet(self.a,owners=["owner_a"])
        self.assertEqual(self.calls,[])
        self.assertEqual(self.sessions.own_fleet(self.b)["fresh_machines"],1)
        self.assertEqual(self.sessions.delegated_fleet(self.b,owners=["owner_a"])["organizations"],1)
        self.assertEqual(self.calls,["msp_a","owner_a"])
    def test_undelegated_owner_refused_before_read(self):
        with self.assertRaises(PermissionError):
            self.sessions.delegated_fleet(self.b,owners=["owner_a","owner_b"])
        self.assertEqual(self.calls,[])
    def test_enrollment_requires_verified_identity_and_entitlement(self):
        with self.assertRaises(PermissionError):self.sessions.issue(tenant="pro_a",ttl=60)
        with self.assertRaises(PermissionError):
            self.sessions.issue(tenant="unknown",ttl=60,authorized=True)
    def test_logout_during_read_denies_delivery(self):
        self.hook=lambda:self.sessions.logout(self.a)
        with self.assertRaises(PermissionError):self.sessions.managed_report(self.a)
    def test_subscription_revocation_during_read_denies_delivery(self):
        self.hook=lambda:invalidate_account(self.db,account=ACCOUNT)
        with self.assertRaises(PermissionError):self.sessions.managed_report(self.a)
    def test_expiry_and_rollback(self):
        self.now=NOW+60
        with self.assertRaises(PermissionError):self.sessions.managed_report(self.a)
        self.now=NOW+1
        with self.assertRaises(PermissionError):self.sessions.managed_report(self.a)
        self.assertEqual(self.calls,[])
    def test_restart_and_plaintext_minimization(self):
        fresh=self.make_sessions()
        self.addCleanup(fresh.close)
        with self.assertRaises(PermissionError):fresh.managed_report(self.a)
        self.assertNotIn(self.a,repr(self.sessions._sessions))
        self.assertTrue(all(type(k) is bytes and len(k)==32 for k in self.sessions._sessions))
        self.sessions.close()
        with self.assertRaises(PermissionError):self.sessions.managed_report(self.a)

if __name__=="__main__":unittest.main()
