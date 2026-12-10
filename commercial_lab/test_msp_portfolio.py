"""MSP explicit delegated scope tests; real SQLite, synthetic observations."""
import tempfile
import threading
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.local_access import LocalAccess
from commercial_lab.managed_report import MachineSummary
from commercial_lab.msp_portfolio import Delegations,portfolio
from commercial_lab.reconciliation import begin,finish,invalidate_account
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

class PortfolioTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"db.sqlite"
        self.now=NOW
        self.clock=lambda:self.now
        self.msp=Binding(ACCOUNT,"msp_a","cus_a","sub_a","price_msp_lab")
        self.pro=Binding(ACCOUNT,"pro_a","cus_b","sub_b","price_pro_lab")
        self.gate=LocalAccess(self.db,account=ACCOUNT,bindings=[self.msp,self.pro],
            prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
            stop=threading.Event(),clock=self.clock)
        self.gate.open()
        self.addCleanup(self.gate.close)
        for b in (self.msp,self.pro):
            g=begin(self.db,b,now=NOW)
            finish(self.db,b,g,Adapter(self.clock).fetch(b),now=NOW)
        self.d=Delegations()
        self.calls=[]
        for owner in ("owner_a","owner_b"):self.grant(owner)
    def grant(self,owner,*,expires=NOW+60,msp="msp_a"):
        self.d.grant(msp=msp,owner=owner,machines=["machine_a","machine_b"],
                     now=self.now,expires=expires,authorized=True)
    def source(self,owner):
        self.calls.append(owner)
        return [MachineSummary(owner,"machine_a",NOW-60,10,2,1)]
    def run_portfolio(self,*,owners=("owner_a","owner_b"),source=None,msp="msp_a"):
        return portfolio(self.gate,self.d,authenticated_msp=msp,owners=owners,
            source=self.source if source is None else source,clock=self.clock,authorized=True)
    def test_two_explicit_scopes_aggregate_without_identifiers(self):
        r=self.run_portfolio()
        self.assertEqual((r["organizations"],r["expected_machines"],r["fresh_machines"],r["missing_machines"]),(2,4,2,2))
        self.assertEqual((r["fresh_observations"],r["fresh_migration_review"]),(20,4))
        self.assertFalse(r["coverage_complete"])
        self.assertNotIn("owner_a",str(r))
        self.assertNotIn("machine_a",str(r))
    def test_undelegated_owner_refuses_entire_request_before_read(self):
        with self.assertRaises(PermissionError):self.run_portfolio(owners=("owner_a","owner_c"))
        self.assertEqual(self.calls,[])
    def test_professional_cannot_use_delegation(self):
        self.grant("owner_a",msp="pro_a")
        with self.assertRaises(PermissionError):self.run_portfolio(msp="pro_a",owners=("owner_a",))
        self.assertEqual(self.calls,[])
    def test_expiration_and_revocation_during_read(self):
        def expire(owner):
            self.now=NOW+60
            return self.source(owner)
        # Expiry occurs within the time budget on a short-lived grant.
        self.grant("owner_a",expires=NOW+2)
        def short_expire(owner):
            self.now=NOW+2
            return self.source(owner)
        with self.assertRaises(PermissionError):self.run_portfolio(source=short_expire)
        self.now=NOW
        self.grant("owner_a")
        def revoke(owner):
            self.d.revoke(msp="msp_a",owner="owner_b",authorized=True)
            return self.source(owner)
        with self.assertRaises(PermissionError):self.run_portfolio(source=revoke)
    def test_revocation_and_regrant_cannot_reuse_previous_generation(self):
        def replace(owner):
            self.d.revoke(msp="msp_a",owner=owner,authorized=True)
            self.grant(owner)
            return self.source(owner)
        with self.assertRaises(PermissionError):self.run_portfolio(source=replace)
    def test_subscription_revocation_before_delivery(self):
        def revoke(owner):
            invalidate_account(self.db,account=ACCOUNT)
            return self.source(owner)
        with self.assertRaises(PermissionError):self.run_portfolio(source=revoke)
    def test_foreign_rows_and_missing_consent(self):
        with self.assertRaises(ValueError):
            self.run_portfolio(source=lambda owner:[MachineSummary("foreign","machine_a",NOW,1,0,0)])
        with self.assertRaises(PermissionError):
            self.d.grant(msp="msp_a",owner="owner_c",machines=["machine_a"],now=NOW,expires=NOW+60)
        with self.assertRaises(ValueError):
            self.run_portfolio(owners=("owner_a","owner_a"))

if __name__=="__main__":unittest.main()
