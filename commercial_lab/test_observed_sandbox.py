"""Replay minimized real sandbox observations; no live network or credentials."""
import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.stripe_reader import SandboxAdapter
from commercial_lab.provider_worker import reconcile
from commercial_lab.reconciliation import authorize

FIXTURE=Path(__file__).parent/"fixtures"/"observed_sandbox_cases.json"

class RecordedReader:
    def __init__(self, case):
        self.case=case
        self.calls=[]
    def get(self,path,*,timeout):
        self.calls.append(path)
        o=self.case["objects"]
        if path=="/v1/account":
            return dict(object="account",id=self.case["binding"]["account"])
        routes={
            "/v1/subscriptions/"+o["subscription"]["id"]:"subscription",
            "/v1/invoices/"+o["invoice"]["id"]:"invoice",
            "/v1/invoice_payments?invoice="+o["invoice"]["id"]+"&limit=2":"payments",
            "/v1/payment_intents/"+o["intent"]["id"]:"intent",
            "/v1/charges/"+o["charge"]["id"]:"charge",
        }
        return deepcopy(o[routes[path]])

class ObservedSandboxTests(unittest.TestCase):
    def test_refunded_and_canceled_observed_chains(self):
        document=json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual(document["schema"],"qryptpath-sanitized-stripe-observations-1")
        cases=document["cases"]
        self.assertEqual({c["tier"] for c in cases},{"professional","msp"})
        prices={c["tier"]:c["binding"]["price"] for c in cases}
        for case in cases:
            with self.subTest(tier=case["tier"]),tempfile.TemporaryDirectory() as root:
                b=Binding(**case["binding"])
                now=case["observed_at"]
                reader=RecordedReader(case)
                adapter=SandboxAdapter(reader=reader,account=b.account,prices=prices,
                                       clock=lambda:now,monotonic=lambda:0)
                db=Path(root)/"reconciliation.sqlite"
                result=reconcile(db,b,adapter=adapter,expected_account=b.account,clock=lambda:now)
                self.assertTrue(result["committed"])
                self.assertEqual(len(reader.calls),12)
                decision=authorize(db,b,account=b.account,prices=prices,tenant=b.tenant,
                                   service="managed-reports",now=now)
                self.assertFalse(case["expected_allowed"])
                self.assertFalse(decision["allowed"])
                if case["tier"]=="professional":
                    self.assertEqual(case["objects"]["subscription"]["status"],"active")
                    self.assertEqual(case["objects"]["invoice"]["status"],"paid")
                    self.assertEqual(case["objects"]["charge"]["amount_refunded"],2900)
                    self.assertEqual(decision["reason"],"payment-not-eligible")
                else:
                    self.assertEqual(case["objects"]["subscription"]["status"],"canceled")
                    self.assertEqual(decision["reason"],"subscription-not-active")

class FailedPaymentReplayTests(unittest.TestCase):
    def setUp(self):
        document=json.loads((FIXTURE.parent/"observed_failed_payment.json").read_text(encoding="utf-8"))
        self.assertEqual(document["schema"],"qryptpath-sanitized-stripe-failed-payment-1")
        self.case=document["case"]
        self.binding=Binding(**self.case["binding"])
        self.now=self.case["observed_at"]
        self.prices={"professional":self.binding.price,"msp":"price_observed_msp"}
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db=Path(self.temp.name)/"reconciliation.sqlite"

    def reconcile(self,case):
        adapter=SandboxAdapter(reader=RecordedReader(case),account=self.binding.account,
            prices=self.prices,clock=lambda:self.now,monotonic=lambda:0)
        return reconcile(self.db,self.binding,adapter=adapter,
            expected_account=self.binding.account,clock=lambda:self.now)

    def decision(self):
        return authorize(self.db,self.binding,account=self.binding.account,prices=self.prices,
                         tenant=self.binding.tenant,service="managed-reports",now=self.now)

    def test_actual_failed_payment_replay_refuses_access(self):
        o=self.case["objects"]
        self.assertEqual(o["subscription"]["status"],"incomplete")
        self.assertEqual(o["invoice"]["status"],"open")
        self.assertEqual(o["invoice"]["amount_paid"],0)
        self.assertEqual(o["payments"]["data"][0]["status"],"open")
        self.assertEqual(o["intent"]["status"],"requires_payment_method")
        self.assertEqual(o["intent"]["amount_received"],0)
        self.assertFalse(self.reconcile(self.case)["committed"])
        self.assertFalse(self.decision()["allowed"])

    def test_synthetic_recovery_requires_new_complete_payment_evidence(self):
        # Hypothetical paid response for the same binding; NOT a captured
        # Stripe recovery or an actual renewal.
        paid=deepcopy(self.case)
        o=paid["objects"]
        o["subscription"]["status"]="active"
        o["invoice"].update(status="paid",amount_paid=2900,amount_remaining=0)
        o["payments"]["data"][0].update(status="paid",amount_paid=2900)
        o["intent"].update(status="succeeded",amount_received=2900,
                           latest_charge="ch_synthetic_recovery")
        o["charge"].update(id="ch_synthetic_recovery",status="succeeded",paid=True,
                           captured=True,refunded=False,amount_refunded=0,disputed=False)
        self.assertTrue(self.reconcile(paid)["committed"])
        self.assertTrue(self.decision()["allowed"])
        self.assertFalse(self.reconcile(self.case)["committed"])
        self.assertFalse(self.decision()["allowed"])
        incomplete=deepcopy(paid)
        incomplete["objects"]["charge"]["captured"]=False
        self.assertFalse(self.reconcile(incomplete)["committed"])
        self.assertFalse(self.decision()["allowed"])
        self.assertTrue(self.reconcile(paid)["committed"])
        self.assertTrue(self.decision()["allowed"])

class PositivePaymentReplayTests(unittest.TestCase):
    def test_real_sandbox_paid_chain_eligible_until_period_end(self):
        document=json.loads((FIXTURE.parent/"observed_positive_payment.json").read_text(encoding="utf-8"))
        self.assertEqual(document["schema"],"qryptpath-sanitized-stripe-positive-payment-1")
        c=document["case"]
        b=Binding(**c["binding"])
        now=c["observed_at"]
        prices={"professional":b.price,"msp":"price_observed_msp"}
        o=c["objects"]
        self.assertEqual(o["subscription"]["status"],"active")
        self.assertIs(o["subscription"]["cancel_at_period_end"],True)
        self.assertEqual(o["invoice"]["amount_paid"],2900)
        self.assertIs(o["charge"]["refunded"],False)
        reader=RecordedReader(c)
        adapter=SandboxAdapter(reader=reader,account=b.account,prices=prices,
                               clock=lambda:now,monotonic=lambda:0)
        with tempfile.TemporaryDirectory() as root:
            db=Path(root)/"reconciliation.sqlite"
            self.assertTrue(reconcile(db,b,adapter=adapter,expected_account=b.account,
                                      clock=lambda:now)["committed"])
            def decision(service="managed-reports",tenant=b.tenant,at=now):
                return authorize(db,b,account=b.account,prices=prices,tenant=tenant,
                                 service=service,now=at)
            self.assertTrue(decision()["allowed"])
            self.assertFalse(decision(service="fleet-supervision")["allowed"])
            self.assertFalse(decision(tenant="tenant_other")["allowed"])
            self.assertFalse(decision(at=now+121)["allowed"])
            self.assertFalse(decision(at=o["invoice"]["lines"]["data"][0]["period"]["end"])["allowed"])

class PositiveMSPReplayTests(unittest.TestCase):
    def test_real_paid_msp_and_professional_separation(self):
        cases=[]
        for name in ("observed_positive_payment.json","observed_positive_msp_payment.json"):
            document=json.loads((FIXTURE.parent/name).read_text(encoding="utf-8"))
            self.assertEqual(document["schema"],"qryptpath-sanitized-stripe-positive-payment-1")
            cases.append(document["case"])
        prices={c["tier"]:c["binding"]["price"] for c in cases}
        pro,msp=(Binding(**c["binding"]) for c in cases)
        now=cases[0]["observed_at"]
        self.assertEqual(cases[1]["observed_at"],now)
        with tempfile.TemporaryDirectory() as root:
            db=Path(root)/"reconciliation.sqlite"
            for c,b in zip(cases,(pro,msp)):
                reader=RecordedReader(c)
                adapter=SandboxAdapter(reader=reader,account=b.account,prices=prices,
                                       clock=lambda:now,monotonic=lambda:0)
                self.assertTrue(reconcile(db,b,adapter=adapter,expected_account=b.account,
                                          clock=lambda:now)["committed"])
            def decision(b,service,tenant=None):
                return authorize(db,b,account=b.account,prices=prices,
                                 tenant=b.tenant if tenant is None else tenant,
                                 service=service,now=now)
            self.assertEqual(cases[1]["objects"]["invoice"]["amount_paid"],9900)
            self.assertTrue(decision(pro,"managed-reports")["allowed"])
            self.assertFalse(decision(pro,"fleet-supervision")["allowed"])
            self.assertTrue(decision(msp,"managed-reports")["allowed"])
            self.assertTrue(decision(msp,"fleet-supervision")["allowed"])
            self.assertFalse(decision(msp,"fleet-supervision",pro.tenant)["allowed"])
            self.assertFalse(decision(pro,"managed-reports",msp.tenant)["allowed"])

if __name__=="__main__":unittest.main()
