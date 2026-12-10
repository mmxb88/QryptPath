"""Durable MSP delegation tests: real SQLite, synthetic consent and inventory."""
import tempfile
import threading
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.local_access import LocalAccess
from commercial_lab.managed_report import MachineSummary
from commercial_lab.msp_portfolio import DurableDelegations,portfolio
from commercial_lab.reconciliation import begin,finish
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

class DurableTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"db.sqlite"
        self.d=DurableDelegations(self.db,account=ACCOUNT)
        self.now=NOW
        self.clock=lambda:self.now
        self.binding=Binding(ACCOUNT,"msp_a","cus_a","sub_a","price_msp_lab")
        self.gate=LocalAccess(self.db,account=ACCOUNT,bindings=[self.binding],
            prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
            stop=threading.Event(),clock=self.clock)
        self.gate.open()
        self.addCleanup(self.gate.close)
        g=begin(self.db,self.binding,now=NOW)
        finish(self.db,self.binding,g,Adapter(self.clock).fetch(self.binding),now=NOW)
        self.grant(self.d)
    def grant(self,d,owner="owner_a",machines=("machine_a",)):
        d.grant(msp="msp_a",owner=owner,machines=machines,now=self.now,
                expires=self.now+60,authorized=True)
    def snapshot(self,d,owners=("owner_a",)):
        return d.snapshot(msp="msp_a",owners=owners,now=self.now)
    def restart(self,account=ACCOUNT):
        return DurableDelegations(self.db,account=account)
    def run_portfolio(self,d,source=None):
        return portfolio(self.gate,d,authenticated_msp="msp_a",owners=("owner_a",),
            source=(lambda owner:[MachineSummary(owner,"machine_a",NOW,1,0,0)]) if source is None else source,
            clock=self.clock,authorized=True)
    def test_restart_preserves_grant_and_portfolio(self):
        self.assertEqual(self.snapshot(self.d),self.snapshot(self.restart()))
        self.assertEqual(self.run_portfolio(self.restart())["fresh_machines"],1)
    def test_revocation_persists_and_new_generation_is_distinct(self):
        old=self.snapshot(self.d)[0]
        self.assertTrue(self.restart().revoke(msp="msp_a",owner="owner_a",authorized=True))
        with self.assertRaises(PermissionError):self.snapshot(self.restart())
        self.grant(self.restart())
        self.assertGreater(self.snapshot(self.restart())[0].generation,old.generation)
    def test_expiry_cannot_be_reversed_by_clock_rollback(self):
        self.now=NOW+60
        with self.assertRaises(PermissionError):self.snapshot(self.restart())
        self.now=NOW+59
        with self.assertRaises(ValueError):self.snapshot(self.restart())
        with self.assertRaises(ValueError):self.grant(self.restart())
    def test_account_isolation(self):
        other=self.restart("acct_other")
        with self.assertRaises(PermissionError):self.snapshot(other)
        self.grant(other)
        with self.assertRaises(PermissionError):self.run_portfolio(other)
        other.revoke(msp="msp_a",owner="owner_a",authorized=True)
        self.assertEqual(len(self.snapshot(self.d)),1)
    def test_regrant_during_read_detected_across_instances(self):
        def source(owner):
            self.restart().revoke(msp="msp_a",owner=owner,authorized=True)
            self.grant(self.restart(),owner)
            return [MachineSummary(owner,"machine_a",NOW,1,0,0)]
        with self.assertRaises(PermissionError):self.run_portfolio(self.d,source)
    def test_scope_and_explicit_consent(self):
        with self.assertRaises(PermissionError):
            self.d.revoke(msp="msp_a",owner="owner_a")
        with self.assertRaises(PermissionError):
            self.d.grant(msp="msp_a",owner="owner_b",machines=["machine_a"],now=NOW,expires=NOW+60)
        with self.assertRaises(ValueError):
            self.grant(self.d,machines=("machine_a","machine_a"))
        with self.assertRaises(PermissionError):
            self.snapshot(self.d,("owner_a","owner_b"))
        self.assertEqual(len(self.snapshot(self.d)),1)
    def test_storage_failure_does_not_deliver_result(self):
        d=DurableDelegations(self.db.parent/"missing"/"db.sqlite",account=ACCOUNT)
        import sqlite3
        def forbidden(owner):self.fail("source must not be read")
        with self.assertRaises(sqlite3.Error):self.run_portfolio(d,forbidden)

if __name__=="__main__":unittest.main()
