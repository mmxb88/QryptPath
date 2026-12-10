"""Native SQLite persistence tests using synthetic reconciliation evidence."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from dataclasses import replace
from commercial_lab.entitlements import Binding,Evidence
from commercial_lab.reconciliation import begin,finish,authorize
from commercial_lab.webhook_inbox import receive
from commercial_lab.test_webhook_inbox import payload,header,SECRET,ACCOUNT,NOW

class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db=Path(self.temp.name)/"billing.sqlite"
        self.binding=Binding(ACCOUNT,"tenant_a","cus_lab","sub_lab","price_pro_lab")
        self.evidence=Evidence(ACCOUNT,"tenant_a","cus_lab","sub_lab","price_pro_lab",False,
                               "active",1,NOW-100,NOW+1000,NOW,True,False,False,False)
        self.prices={"professional":"price_pro_lab","msp":"price_msp_lab"}
    def access(self,now=NOW,**changes):
        args=dict(account=ACCOUNT,prices=self.prices,tenant="tenant_a",service="managed-reports",now=now)
        return authorize(self.db,self.binding,**dict(args,**changes))
    def start(self,now=NOW):
        return begin(self.db,self.binding,now=now)
    def commit(self,generation,evidence=None,now=NOW):
        return finish(self.db,self.binding,generation,self.evidence if evidence is None else evidence,now=now)
    def notify(self,event_id="evt_lab"):
        raw=payload(id=event_id)
        return receive(self.db,raw,header(raw),SECRET,account=ACCOUNT,now=NOW)
    def test_persistent_positive_decision(self):
        self.assertFalse(self.access()["allowed"])
        self.commit(self.start())
        self.assertTrue(self.access()["allowed"])
        self.assertFalse(self.access(service="fleet-supervision")["allowed"])
        self.assertFalse(self.access(tenant="tenant_b")["allowed"])
        self.assertFalse(self.access(now=NOW+121)["allowed"])
    def test_restart_during_reconciliation(self):
        self.commit(self.start())
        generation=self.start()
        self.assertFalse(self.access()["allowed"])
        self.commit(generation)
        self.assertTrue(self.access()["allowed"])
    def test_stale_generation_and_duplicate_commit(self):
        first=self.start()
        second=self.start()
        with self.assertRaises(ValueError):self.commit(first)
        self.assertFalse(self.access()["allowed"])
        self.commit(second)
        with self.assertRaises(ValueError):self.commit(second)
        self.assertTrue(self.access()["allowed"])
    def test_new_notification_invalidates_but_duplicate_does_not(self):
        self.commit(self.start())
        self.assertTrue(self.notify()["inserted"])
        self.assertFalse(self.access()["allowed"])
        self.commit(self.start())
        self.assertFalse(self.notify()["inserted"])
        self.assertTrue(self.access()["allowed"])
        self.assertTrue(self.notify("evt_other")["inserted"])
        self.assertFalse(self.access()["allowed"])
    def test_event_arriving_during_fetch_refuses_commit(self):
        generation=self.start()
        self.notify()
        with self.assertRaises(ValueError):self.commit(generation)
        self.assertFalse(self.access()["allowed"])
        self.commit(self.start())
        self.assertTrue(self.access()["allowed"])
    def test_revoked_payment_states(self):
        self.commit(self.start())
        for changes in (dict(status="canceled"),dict(paid=False),dict(refunded=True),dict(disputed=True),dict(status="past_due")):
            self.commit(self.start(),replace(self.evidence,**changes))
            self.assertFalse(self.access()["allowed"])
    def test_bindings_cannot_be_reassigned(self):
        self.commit(self.start())
        for binding in (replace(self.binding,price="price_msp_lab"),replace(self.binding,customer="cus_other")):
            with self.assertRaises(ValueError):begin(self.db,binding,now=NOW)
        for binding in (replace(self.binding,tenant="tenant_b"),replace(self.binding,tenant="tenant_b",customer="cus_other")):
            with self.assertRaises(sqlite3.IntegrityError):begin(self.db,binding,now=NOW)
        self.assertTrue(self.access()["allowed"])
    def test_wrong_scope_and_invalid_evidence(self):
        generation=self.start()
        for e in (replace(self.evidence,tenant="tenant_b"),replace(self.evidence,livemode=True),
                  replace(self.evidence,paid=None),replace(self.evidence,reconciled_at=NOW-1),
                  replace(self.evidence,reconciled_at=NOW+1)):
            with self.assertRaises(ValueError):self.commit(generation,e)
        self.assertFalse(self.access()["allowed"])
    def test_clock_regression_before_generation(self):
        self.commit(self.start())
        with self.assertRaises(ValueError):self.start(NOW-1)
        self.assertFalse(self.access(now=NOW-1)["allowed"])
    def test_other_account_notification_does_not_invalidate(self):
        self.commit(self.start())
        raw=payload(account="acct_other")
        receive(self.db,raw,header(raw),SECRET,account="acct_other",now=NOW)
        self.assertTrue(self.access()["allowed"])

if __name__=="__main__":unittest.main()
