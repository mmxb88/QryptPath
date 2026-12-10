"""Managed report tests: real SQLite, synthetic observations, no network."""
import threading
import tempfile
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.local_access import LocalAccess
from commercial_lab.managed_report import MachineSummary,report
from commercial_lab.reconciliation import begin,finish,invalidate_account
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

class ManagedReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"db.sqlite"
        self.binding=Binding(ACCOUNT,"tenant_a","cus_a","sub_a","price_pro_lab")
        self.stop=threading.Event()
        self.now=NOW
        self.clock=lambda:self.now
        self.access=LocalAccess(self.db,account=ACCOUNT,bindings=[self.binding],
            prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
            stop=self.stop,clock=self.clock)
        self.access.open()
        self.addCleanup(self.access.close)
        g=begin(self.db,self.binding,now=NOW)
        finish(self.db,self.binding,g,Adapter(self.clock).fetch(self.binding),now=NOW)
        self.rows=[MachineSummary("tenant_a","machine_secret_a",NOW-60,10,3,1),
                   MachineSummary("tenant_a","machine_secret_b",NOW-120,20,5,2)]
    def render(self,source=None,tenant="tenant_a"):
        return report(self.access,authenticated_tenant=tenant,
                      source=(lambda t:self.rows) if source is None else source,clock=self.clock)
    def test_report_aggregates_and_minimizes(self):
        r=self.render()
        self.assertEqual(r["format"],"text/markdown")
        self.assertTrue(r["laboratory_only"])
        for phrase in ("Machines represented: 2","Inventory observations: 30",
                       "Observations requiring migration review: 8","Reported coverage gaps: 3",
                       "Oldest observation age (seconds): 120","not a compliance assessment"):
            self.assertIn(phrase,r["content"])
        self.assertNotIn("machine_secret",r["content"])
        self.assertNotIn("tenant_a",r["content"])
    def test_unknown_tenant_denied_before_source_access(self):
        def forbidden(t):self.fail("source called for unauthorized tenant")
        with self.assertRaises(PermissionError):self.render(forbidden,tenant="tenant_b")
    def test_foreign_row_denied(self):
        self.rows.append(MachineSummary("tenant_b","other",NOW,2,1,0))
        with self.assertRaises(ValueError):self.render()
    def test_bad_or_duplicate_observations_denied(self):
        for row in (self.rows[0],MachineSummary("tenant_a","other",NOW+1,2,1,0),
                    MachineSummary("tenant_a","other",NOW-86401,2,1,0),
                    MachineSummary("tenant_a","other",NOW,2,3,0),
                    MachineSummary("tenant_a","other",NOW,True,0,0)):
            with self.subTest(row=row),self.assertRaises(ValueError):
                self.render(lambda t:[self.rows[0],row])
    def test_revocation_during_acquisition_denies_delivery(self):
        def source(t):
            invalidate_account(self.db,account=ACCOUNT)
            return self.rows
        with self.assertRaises(PermissionError):self.render(source)
    def test_stop_during_acquisition_denies_delivery(self):
        def source(t):
            self.stop.set()
            return self.rows
        with self.assertRaises(PermissionError):self.render(source)
    def test_report_time_budget(self):
        def source(t):
            self.now+=31
            return self.rows
        with self.assertRaises(ValueError):self.render(source)

if __name__=="__main__":unittest.main()
