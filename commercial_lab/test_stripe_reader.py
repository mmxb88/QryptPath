"""Offline reader/adapter contract tests. No network or real credentials."""
from copy import deepcopy
import json
import ssl
import unittest
from unittest.mock import patch, Mock
from commercial_lab.stripe_reader import RestrictedReader, SandboxAdapter, API_VERSION
from commercial_lab.test_stripe_projection import fixture, B, NOW
from commercial_lab.entitlements import decide

ROUTES=("/v1/subscriptions/sub_lab","/v1/invoices/in_lab",
        "/v1/invoice_payments?invoice=in_lab&limit=2",
        "/v1/payment_intents/pi_lab","/v1/charges/ch_lab")
KEY="rk_test_synthetic123"

class Reader:
    def __init__(self, first=None, second=None):
        self.calls=[]
        self.first=fixture() if first is None else first
        self.second=self.first if second is None else second
    def get(self,path,*,timeout):
        self.calls.append(path)
        if path=="/v1/account":
            return dict(object="account",id=B.account)
        key=dict(zip(ROUTES,("subscription","invoice","payments","intent","charge")))[path]
        source=self.first if len(self.calls)<=6 else self.second
        return deepcopy(source[key])

def adapter(reader,**kwargs):
    args=dict(reader=reader,account=B.account,prices={"professional":B.price,"msp":"price_other"},
              clock=lambda:NOW,monotonic=lambda:0)
    return SandboxAdapter(**dict(args,**kwargs))

class AdapterTests(unittest.TestCase):
    def test_double_read_exact_routes(self):
        reader=Reader()
        evidence=adapter(reader).fetch(B)
        self.assertTrue(evidence.paid)
        self.assertEqual(reader.calls,["/v1/account",*ROUTES,*ROUTES,"/v1/account"])
    def test_stable_refund_denied_by_policy(self):
        d=fixture()
        d["charge"].update(refunded=True,amount_refunded=2900)
        e=adapter(Reader(d)).fetch(B)
        self.assertTrue(e.refunded)
        self.assertFalse(decide(B,e,account=B.account,tenant=B.tenant,
             prices={"professional":B.price,"msp":"price_other"},service="managed-reports",now=NOW)["allowed"])
    def test_changed_refund_between_reads(self):
        d=fixture()
        d["charge"].update(refunded=True,amount_refunded=2900)
        with self.assertRaises(ValueError):adapter(Reader(second=d)).fetch(B)
    def test_wrong_account_stops_before_subscription(self):
        reader=Reader()
        reader.get=Mock(return_value=dict(object="account",id="acct_wrong"))
        with self.assertRaises(ValueError):adapter(reader).fetch(B)
        self.assertEqual(reader.get.call_count,1)
    def test_live_subscription_stops_before_invoice(self):
        d=fixture()
        d["subscription"]["livemode"]=True
        reader=Reader(d)
        with self.assertRaises(ValueError):adapter(reader).fetch(B)
        self.assertEqual(reader.calls,["/v1/account",ROUTES[0]])
    def test_budget_refused(self):
        with self.assertRaises(ValueError):
            adapter(Reader(),monotonic=iter((0,26)).__next__).fetch(B)
    def test_missing_payment_is_refused(self):
        d=fixture()
        d["payments"]["data"]=[]
        with self.assertRaises(ValueError):adapter(Reader(d)).fetch(B)

class TransportTests(unittest.TestCase):
    def test_only_restricted_test_key(self):
        for key in ("sk_test_synthetic123","rk_live_synthetic123","sk_live_synthetic123","rk_test_bad",None):
            with self.assertRaises(ValueError):RestrictedReader(key)
    def test_get_tls_and_version(self):
        with patch("commercial_lab.stripe_reader.http.client.HTTPSConnection") as connection:
            conn=connection.return_value
            conn.getresponse.return_value.status=200
            conn.getresponse.return_value.read.return_value=json.dumps({"id":"acct_lab"}).encode()
            result=RestrictedReader(KEY).get("/v1/account",timeout=2)
            self.assertEqual(result,{"id":"acct_lab"})
            self.assertEqual(connection.call_args.args,("api.stripe.com",443))
            context=connection.call_args.kwargs["context"]
            self.assertTrue(context.check_hostname)
            self.assertEqual(context.verify_mode,ssl.CERT_REQUIRED)
            self.assertEqual(conn.request.call_args.args,("GET","/v1/account"))
            self.assertEqual(conn.request.call_args.kwargs["headers"]["Stripe-Version"],API_VERSION)
            conn.close.assert_called_once()
    def test_redirect_and_bad_route_refused(self):
        with patch("commercial_lab.stripe_reader.http.client.HTTPSConnection") as connection:
            r=RestrictedReader(KEY)
            for path in ("https://other.example/v1/account","/v1/customers","/v1/account?x=1","/v1/charges/../account"):
                with self.assertRaises(ValueError):r.get(path,timeout=2)
            connection.assert_not_called()
            connection.return_value.getresponse.return_value.status=302
            with self.assertRaises(ValueError):r.get("/v1/account",timeout=2)
            connection.assert_called_once()
            connection.return_value.close.assert_called_once()

if __name__=="__main__":unittest.main()
