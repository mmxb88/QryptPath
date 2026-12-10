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

if __name__=="__main__":unittest.main()
