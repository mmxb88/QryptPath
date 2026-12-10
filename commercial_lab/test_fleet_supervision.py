"""MSP fleet tests using SQLite entitlement state and native inventory review."""
import tempfile
import threading
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.local_access import LocalAccess
from commercial_lab.managed_report import MachineSummary
from commercial_lab.fleet_supervision import fleet
from commercial_lab.register_report import summarize
from commercial_lab.reconciliation import begin,finish,invalidate_account
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_register_report import build
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

class FleetTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"db.sqlite"
        self.stop=threading.Event()
        self.clock=lambda:NOW
        self.msp=Binding(ACCOUNT,"tenant_a","cus_a","sub_a","price_msp_lab")
        self.pro=Binding(ACCOUNT,"tenant_b","cus_b","sub_b","price_pro_lab")
        self.gate=LocalAccess(self.db,account=ACCOUNT,bindings=[self.msp,self.pro],
            prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
            stop=self.stop,clock=self.clock)
        self.gate.open()
        self.addCleanup(self.gate.close)
        for b in (self.msp,self.pro):
            g=begin(self.db,b,now=NOW)
            finish(self.db,b,g,Adapter(self.clock).fetch(b),now=NOW)
        self.roster=["machine_a","machine_b","machine_c"]
        self.rows=[MachineSummary("tenant_a","machine_a",NOW-60,10,2,1),
                   MachineSummary("tenant_a","machine_b",NOW-86401,20,5,2)]
    def run_fleet(self,source=None,tenant="tenant_a",roster=None,authorized=True):
        return fleet(self.gate,authenticated_tenant=tenant,
            expected_machines=self.roster if roster is None else roster,
            source=(lambda t:self.rows) if source is None else source,
            clock=self.clock,authorized=authorized)
    def test_stale_and_missing_are_not_removal(self):
        r=self.run_fleet()
        self.assertEqual((r["expected_machines"],r["fresh_machines"],r["stale_machines"],r["missing_machines"]),(3,1,1,1))
        self.assertEqual((r["fresh_observations"],r["fresh_migration_review"],r["fresh_coverage_gaps"]),(10,2,1))
        self.assertFalse(r["coverage_complete"])
        self.assertFalse(r["deletion_verified"])
        self.assertFalse(r["migration_authorized"])
        self.assertNotIn("machine_a",str(r))
    def test_existing_register_integration(self):
        r=self.run_fleet(lambda t:summarize(build(t),tenant=t,observed_at=NOW-60,authorized=True))
        self.assertEqual((r["fresh_machines"],r["missing_machines"],r["fresh_observations"],r["fresh_migration_review"],r["fresh_coverage_gaps"]),(2,1,3,1,1))
    def test_professional_and_unknown_denied_before_source(self):
        def forbidden(t):self.fail("unauthorized source read")
        for tenant in ("tenant_b","tenant_unknown"):
            with self.assertRaises(PermissionError):self.run_fleet(forbidden,tenant=tenant)
    def test_duplicate_roster_and_unlisted_or_foreign_rows_refused(self):
        with self.assertRaises(ValueError):self.run_fleet(roster=["machine_a","machine_a"])
        for row in (self.rows[0],MachineSummary("tenant_b","machine_c",NOW,1,0,0),
                    MachineSummary("tenant_a","machine_other",NOW,1,0,0),
                    MachineSummary("tenant_a","machine_c",NOW+1,1,0,0),
                    MachineSummary("tenant_a","machine_c",NOW,1,0,2)):
            with self.subTest(row=row),self.assertRaises(ValueError):
                self.run_fleet(lambda t:[self.rows[0],row])
    def test_empty_source_is_missing_coverage(self):
        r=self.run_fleet(lambda t:[])
        self.assertEqual((r["fresh_machines"],r["missing_machines"]),(0,3))
        self.assertFalse(r["coverage_complete"])
    def test_revocation_before_delivery(self):
        def source(t):
            invalidate_account(self.db,account=ACCOUNT)
            return self.rows
        with self.assertRaises(PermissionError):self.run_fleet(source)
    def test_consent_required(self):
        with self.assertRaises(PermissionError):self.run_fleet(authorized=False)

if __name__=="__main__":unittest.main()
