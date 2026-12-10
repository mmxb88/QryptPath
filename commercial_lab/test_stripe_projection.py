"""Synthetic fixtures based on observed sandbox Basil object relationships."""
import unittest
from copy import deepcopy
from commercial_lab.entitlements import Binding, decide
from commercial_lab.stripe_projection import project

NOW=1800000000
B=Binding("acct_lab","tenant_a","cus_lab","sub_lab","price_lab")

def fixture():
    price=dict(id=B.price,object="price",livemode=False,currency="cad",unit_amount=2900,
               type="recurring",billing_scheme="per_unit",product="prod_lab",
               recurring=dict(interval="month",interval_count=1,usage_type="licensed"))
    item=dict(id="si_lab",object="subscription_item",subscription=B.subscription,quantity=1,
              current_period_start=NOW-100,current_period_end=NOW+1000,price=price)
    s=dict(id=B.subscription,object="subscription",livemode=False,customer=B.customer,currency="cad",
           status="active",cancel_at_period_end=True,latest_invoice="in_lab",
           items=dict(has_more=False,data=[item]))
    line=dict(id="il_lab",object="line_item",amount=2900,currency="cad",quantity=1,
              period=dict(start=NOW-100,end=NOW+1000),
              parent=dict(type="subscription_item_details",subscription_item_details=dict(
                  subscription=B.subscription,subscription_item=item["id"],proration=False)),
              pricing=dict(type="price_details",price_details=dict(price=B.price,product="prod_lab")))
    inv=dict(id="in_lab",object="invoice",livemode=False,customer=B.customer,currency="cad",
             parent=dict(type="subscription_details",subscription_details=dict(subscription=B.subscription)),
             lines=dict(has_more=False,data=[line]),status="paid",amount_due=2900,amount_paid=2900,amount_remaining=0)
    payment=dict(id="inpay_lab",object="invoice_payment",livemode=False,invoice=inv["id"],
                 status="paid",currency="cad",amount_paid=2900,
                 payment=dict(type="payment_intent",payment_intent="pi_lab"))
    pi=dict(id="pi_lab",object="payment_intent",livemode=False,customer=B.customer,
            currency="cad",status="succeeded",amount=2900,amount_received=2900,latest_charge="ch_lab")
    charge=dict(id="ch_lab",object="charge",livemode=False,customer=B.customer,
                payment_intent=pi["id"],currency="cad",amount=2900,status="succeeded",
                paid=True,captured=True,refunded=False,disputed=False,amount_refunded=0)
    return dict(verified_account=B.account,expected_amount=2900,subscription=s,invoice=inv,
                payments=dict(has_more=False,data=[payment]),intent=pi,charge=charge,observed_at=NOW)

class ProjectionTests(unittest.TestCase):
    def allowed(self, data):
        e=project(B,**data)
        return decide(B,e,account=B.account,prices={"professional":B.price,"msp":"price_other"},
                      tenant=B.tenant,service="managed-reports",now=NOW)["allowed"]
    def test_paid_chain(self):
        self.assertTrue(self.allowed(fixture()))
    def test_refunded_active_paid_invoice(self):
        d=fixture()
        d["charge"].update(refunded=True,amount_refunded=2900)
        self.assertFalse(self.allowed(d))
    def test_partial_refund_and_dispute(self):
        for change in (dict(amount_refunded=100),dict(disputed=True)):
            d=fixture()
            d["charge"].update(change)
            self.assertFalse(self.allowed(d))
    def test_canceled_paid_subscription(self):
        d=fixture()
        d["subscription"]["status"]="canceled"
        self.assertFalse(self.allowed(d))
    def test_each_live_object_refused(self):
        for key in ("subscription","invoice","intent","charge"):
            d=fixture()
            d[key]["livemode"]=True
            with self.assertRaises(ValueError):project(B,**d)
        for key in ("price","payment"):
            d=fixture()
            target=d["subscription"]["items"]["data"][0]["price"] if key=="price" else d["payments"]["data"][0]
            target["livemode"]=True
            with self.assertRaises(ValueError):project(B,**d)
    def test_wrong_relationships(self):
        for key,field in (("subscription","customer"),("invoice","customer"),
                          ("intent","customer"),("intent","latest_charge"),("charge","payment_intent")):
            d=fixture()
            d[key][field]="wrong"
            with self.assertRaises(ValueError):project(B,**d)
    def test_incomplete_or_multipage(self):
        for key in ("items","lines","payments"):
            d=fixture()
            target=d["subscription"]["items"] if key=="items" else d["invoice"]["lines"] if key=="lines" else d["payments"]
            target["has_more"]=True
            with self.assertRaises(ValueError):project(B,**d)
        d=fixture()
        del d["charge"]["disputed"]
        with self.assertRaises(ValueError):project(B,**d)
    def test_amount_and_period_refused(self):
        for key,field,value in (("invoice","amount_paid",0),("intent","amount_received",2899),
                                ("charge","amount_refunded",2901),("charge","amount_refunded",True)):
            d=fixture()
            d[key][field]=value
            with self.assertRaises(ValueError):project(B,**d)
        d=fixture()
        d["invoice"]["lines"]["data"][0]["period"]["end"]+=1
        with self.assertRaises(ValueError):project(B,**d)
    def test_proration_and_multiple_payments(self):
        d=fixture()
        d["invoice"]["lines"]["data"][0]["parent"]["subscription_item_details"]["proration"]=True
        with self.assertRaises(ValueError):project(B,**d)
        d=fixture()
        d["payments"]["data"].append(deepcopy(d["payments"]["data"][0]))
        with self.assertRaises(ValueError):project(B,**d)
    def test_wrong_account_and_unpaid_invoice(self):
        d=fixture()
        d["verified_account"]="acct_other"
        with self.assertRaises(ValueError):project(B,**d)
        d=fixture()
        d["invoice"]["status"]="open"
        with self.assertRaises(ValueError):project(B,**d)

if __name__=="__main__":unittest.main()
