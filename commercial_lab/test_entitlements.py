"""Pure policy tests. No Stripe credentials, network or real billing."""
import unittest
from dataclasses import replace
from commercial_lab.entitlements import Binding, Evidence, decide

class EntitlementTests(unittest.TestCase):
    def setUp(self):
        self.binding = Binding("acct_lab", "tenant_a", "cus_lab", "sub_lab", "price_pro_lab")
        self.evidence = Evidence("acct_lab", "tenant_a", "cus_lab", "sub_lab", "price_pro_lab",
                                 False, "active", 1, 1000, 2000, 1490, True, False, False, False)
        self.args = dict(account="acct_lab", prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
                         tenant="tenant_a", service="managed-reports", now=1500)
    def check(self, *, binding=None, evidence=None, **kw):
        return decide(self.binding if binding is None else binding,
                      self.evidence if evidence is None else evidence, **dict(self.args, **kw))
    def test_professional_report(self):
        self.assertTrue(self.check()["allowed"])
    def test_professional_cannot_supervise_fleet(self):
        self.assertFalse(self.check(service="fleet-supervision")["allowed"])
    def test_msp_service(self):
        b=replace(self.binding,price="price_msp_lab")
        e=replace(self.evidence,price="price_msp_lab")
        for service in ("managed-reports","fleet-supervision"):
            with self.subTest(service=service):
                self.assertEqual(self.check(binding=b,evidence=e,service=service)["tier"],"msp")
    def test_unknown_service(self):
        self.assertFalse(self.check(service="admin")["allowed"])
    def test_binding_mismatches(self):
        for key in ("account","tenant","customer","subscription","price"):
            with self.subTest(key=key):
                self.assertFalse(self.check(evidence=replace(self.evidence,**{key:"different"}))["allowed"])
    def test_wrong_request_tenant_or_account(self):
        self.assertFalse(self.check(tenant="tenant_b")["allowed"])
        self.assertFalse(self.check(account="acct_other")["allowed"])
    def test_live_mode_and_non_boolean_refused(self):
        for value in (True,0,None):
            with self.subTest(value=value):
                self.assertFalse(self.check(evidence=replace(self.evidence,livemode=value))["allowed"])
    def test_all_nonactive_states(self):
        for state in ("trialing","past_due","unpaid","canceled","incomplete","incomplete_expired","paused",None):
            with self.subTest(state=state):
                self.assertFalse(self.check(evidence=replace(self.evidence,status=state))["allowed"])
    def test_unpaid_refund_dispute_or_unknown(self):
        for key,values in (("paid",(False,None,1)),("refunded",(True,None,0)),("disputed",(True,None,0))):
            for value in values:
                with self.subTest(key=key,value=value):
                    self.assertFalse(self.check(evidence=replace(self.evidence,**{key:value}))["allowed"])
    def test_cancel_at_period_end(self):
        e=replace(self.evidence,cancel_at_period_end=True,reconciled_at=1999)
        self.assertTrue(self.check(evidence=e,now=1999)["allowed"])
        self.assertFalse(self.check(evidence=e,now=2000)["allowed"])
    def test_time_boundaries(self):
        for e,now in ((replace(self.evidence,reconciled_at=1380),1500),
                      (replace(self.evidence,reconciled_at=1000),1000)):
            self.assertTrue(self.check(evidence=e,now=now)["allowed"])
        for e,now in ((replace(self.evidence,reconciled_at=1379),1500),
                      (replace(self.evidence,reconciled_at=1501),1500),
                      (replace(self.evidence,reconciled_at=999),1000),
                      (self.evidence,999),(self.evidence,2000)):
            self.assertFalse(self.check(evidence=e,now=now)["allowed"])
    def test_malformed_types_and_config(self):
        for kwargs in (dict(now=True),dict(prices={"professional":"price_pro_lab"}),
                       dict(prices={"professional":"same","msp":"same"}),
                       dict(service=None),dict(tenant="bad tenant")):
            self.assertFalse(self.check(**kwargs)["allowed"])
        for e in (replace(self.evidence,quantity=True),replace(self.evidence,quantity=2),
                  replace(self.evidence,period_end="2000"),replace(self.evidence,cancel_at_period_end=None)):
            self.assertFalse(self.check(evidence=e)["allowed"])

if __name__=="__main__":unittest.main()
