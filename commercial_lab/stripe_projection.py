"""Conservative Basil-shaped sandbox evidence projection.

Inputs are complete authenticated API reads from one independently verified
sandbox account, NOT webhook bodies or client requests. No transport is
implemented. Only one fixed CAD monthly item and one full card payment are
supported; credits, discounts, prorations and split payments are refused.
"""
from .entitlements import Binding, Evidence, token

def require(condition):
    if not condition:
        raise ValueError("unsupported or inconsistent Stripe evidence")

def obj(value, kind, identifier=None):
    require(type(value) is dict and value.get("object")==kind)
    require(token(value.get("id")))
    if identifier is not None:
        require(value["id"]==identifier)
    return value

def sandbox(value):
    require(value.get("livemode") is False)

def one(value):
    require(type(value) is dict and value.get("has_more") is False)
    rows=value.get("data")
    require(type(rows) is list and len(rows)==1)
    return rows[0]

def integer(value):
    require(type(value) is int and value>=0)
    return value

def project(binding, *, verified_account, expected_amount, subscription, invoice,
            payments, intent, charge, observed_at):
    require(type(binding) is Binding and verified_account==binding.account)
    require(type(expected_amount) is int and expected_amount in (2900,9900))
    integer(observed_at)
    try:
        s=obj(subscription,"subscription",binding.subscription)
        sandbox(s)
        require(s["customer"]==binding.customer and s["currency"]=="cad")
        require(type(s["status"]) is str and type(s["cancel_at_period_end"]) is bool)
        item=obj(one(s["items"]),"subscription_item")
        require(item["subscription"]==binding.subscription and integer(item["quantity"])==1)
        p=obj(item["price"],"price",binding.price)
        sandbox(p)
        require(p["currency"]=="cad" and integer(p["unit_amount"])==expected_amount
                and p["type"]=="recurring" and p["billing_scheme"]=="per_unit"
                and p["recurring"]["interval"]=="month"
                and integer(p["recurring"]["interval_count"])==1
                and p["recurring"]["usage_type"]=="licensed")
        start=integer(item["current_period_start"])
        end=integer(item["current_period_end"])
        require(start<end)
        inv=obj(invoice,"invoice",s["latest_invoice"])
        sandbox(inv)
        require(inv["customer"]==binding.customer and inv["currency"]=="cad"
                and inv["parent"]["type"]=="subscription_details"
                and inv["parent"]["subscription_details"]["subscription"]==binding.subscription)
        line=obj(one(inv["lines"]),"line_item")
        details=line["parent"]["subscription_item_details"]
        require(line["parent"]["type"]=="subscription_item_details"
                and details["subscription"]==binding.subscription
                and details["subscription_item"]==item["id"]
                and details["proration"] is False
                and line["pricing"]["type"]=="price_details"
                and line["pricing"]["price_details"]["price"]==binding.price
                and line["pricing"]["price_details"]["product"]==p["product"]
                and line["currency"]=="cad" and integer(line["quantity"])==1
                and integer(line["amount"])==expected_amount
                and integer(line["period"]["start"])==start
                and integer(line["period"]["end"])==end)
        require(inv["status"]=="paid" and integer(inv["amount_due"])==expected_amount
                and integer(inv["amount_paid"])==expected_amount
                and integer(inv["amount_remaining"])==0)
        pay=obj(one(payments),"invoice_payment")
        sandbox(pay)
        require(pay["invoice"]==inv["id"] and pay["status"]=="paid"
                and pay["currency"]=="cad" and integer(pay["amount_paid"])==expected_amount
                and pay["payment"]["type"]=="payment_intent")
        pi=obj(intent,"payment_intent",pay["payment"]["payment_intent"])
        sandbox(pi)
        require(pi["customer"]==binding.customer and pi["currency"]=="cad"
                and pi["status"]=="succeeded" and integer(pi["amount"])==expected_amount
                and integer(pi["amount_received"])==expected_amount)
        ch=obj(charge,"charge",pi["latest_charge"])
        sandbox(ch)
        require(ch["customer"]==binding.customer and ch["payment_intent"]==pi["id"]
                and ch["currency"]=="cad" and integer(ch["amount"])==expected_amount
                and ch["status"]=="succeeded" and ch["paid"] is True and ch["captured"] is True
                and type(ch["refunded"]) is bool and type(ch["disputed"]) is bool)
        refunded=integer(ch["amount_refunded"])
        require(refunded<=expected_amount and ch["refunded"]==(refunded==expected_amount))
        return Evidence(binding.account,binding.tenant,binding.customer,binding.subscription,
                        binding.price,False,s["status"],1,start,end,observed_at,True,
                        refunded>0,ch["disputed"],s["cancel_at_period_end"])
    except (KeyError,TypeError,IndexError,AttributeError) as exc:
        raise ValueError("incomplete Stripe evidence") from exc
