"""Read-only Stripe sandbox adapter; not an activated billing service.

A dedicated restricted TEST key is supplied by the trusted operator.
The actual permissions of that key must be verified outside this module.
Fixed host, TLS verification, GET only, no redirect or live-key fallback.
No HTTP listener and no persistent credentials. Multiple API reads are
not an atomic Stripe snapshot; matching observations reduce, not eliminate,
the risk of change between calls.
"""
import http.client
import json
import re
import ssl
import time
from urllib.parse import urlencode
from .entitlements import Binding, token
from .stripe_projection import project, one, require
from .webhook_inbox import pairs, reject_constant

API_VERSION = "2025-08-27.basil"
KEY = re.compile(r"rk_test_[A-Za-z0-9]{8,256}", re.ASCII)
ROUTE = re.compile(r"/v1/(?:account|(?:subscriptions|invoices|payment_intents|charges)/[A-Za-z0-9_-]{1,128}|invoice_payments\?invoice=in_[A-Za-z0-9_-]{1,125}&limit=2)", re.ASCII)
MAX_RESPONSE = 1048576
MAX_FETCH_SECONDS = 25

def identifier(value, prefix):
    require(token(value) and value.startswith(prefix))
    return value

class RestrictedReader:
    """Transport for the narrow set of reads needed by this adapter."""
    def __init__(self, key):
        if type(key) is not str or not KEY.fullmatch(key):
            raise ValueError("restricted test key required")
        self._key = key

    def get(self, path, *, timeout):
        if type(path) is not str or not ROUTE.fullmatch(path):
            raise ValueError("read route refused")
        if type(timeout) not in (int,float) or not 0 < timeout <= 5:
            raise ValueError("invalid read timeout")
        conn = http.client.HTTPSConnection("api.stripe.com",443,timeout=timeout,
                                            context=ssl.create_default_context())
        try:
            conn.request("GET",path,headers={"Authorization":"Bearer "+self._key,
                                            "Stripe-Version":API_VERSION,
                                            "Accept":"application/json"})
            response=conn.getresponse()
            if response.status!=200:
                raise ValueError("Stripe read refused")
            raw=response.read(MAX_RESPONSE+1)
            if len(raw)>MAX_RESPONSE:
                raise ValueError("Stripe response too large")
            data=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,
                            parse_constant=reject_constant)
            require(type(data) is dict)
            return data
        except (OSError,http.client.HTTPException,UnicodeError,RecursionError) as exc:
            raise ValueError("Stripe read unavailable") from None
        finally:
            conn.close()

class SandboxAdapter:
    livemode=False

    def __init__(self, *, reader, account, prices, clock=time.time, monotonic=time.monotonic):
        self.account=identifier(account,"acct_")
        if (type(prices) is not dict or set(prices)!={"professional","msp"}
                or not all(token(v) and v.startswith("price_") for v in prices.values())
                or len(set(prices.values()))!=2):
            raise ValueError("invalid test prices")
        self._amounts={prices["professional"]:2900,prices["msp"]:9900}
        self._reader=reader
        self._clock=clock
        self._monotonic=monotonic

    def preflight(self,bindings):
        """Check configured test account and exact subscription bindings.

        GET only. No payment evidence is produced and no rights are granted.
        A canceled or incomplete subscription can be a valid test fixture.
        A successful result does not establish the API key's write permissions.
        """
        from .reconciliation import scope
        from .reconciliation_dispatch import MAX_BINDINGS
        if type(bindings) not in (list,tuple) or not 1<=len(bindings)<=MAX_BINDINGS:
            raise ValueError("invalid preflight registry")
        for binding in bindings:
            scope(binding,0)
            require(binding.account==self.account and binding.price in self._amounts)
        for field in ("tenant","customer","subscription"):
            require(len({getattr(b,field) for b in bindings})==len(bindings))
        deadline=self._monotonic()+MAX_FETCH_SECONDS
        def get(path):
            remaining=deadline-self._monotonic()
            require(remaining>0)
            data=self._reader.get(path,timeout=min(5,remaining))
            require(self._monotonic()<=deadline and type(data) is dict)
            return data
        def check_account():
            a=get("/v1/account")
            require(a.get("object")=="account" and a.get("id")==self.account)
        try:
            check_account()
            for binding in bindings:
                s=get("/v1/subscriptions/"+identifier(binding.subscription,"sub_"))
                require(s.get("object")=="subscription" and s.get("id")==binding.subscription
                        and s.get("livemode") is False and s.get("customer")==binding.customer
                        and s.get("currency")=="cad")
                item=one(s["items"])
                require(item["object"]=="subscription_item" and item["subscription"]==binding.subscription
                        and type(item["quantity"]) is int and item["quantity"]==1)
                p=item["price"]
                require(p["object"]=="price" and p["id"]==binding.price
                        and p["livemode"] is False and p["currency"]=="cad"
                        and p["type"]=="recurring" and p["billing_scheme"]=="per_unit"
                        and type(p["unit_amount"]) is int and p["unit_amount"]==self._amounts[binding.price]
                        and p["recurring"]["interval"]=="month"
                        and type(p["recurring"]["interval_count"]) is int
                        and p["recurring"]["interval_count"]==1
                        and p["recurring"]["usage_type"]=="licensed")
            check_account()
        except (KeyError,TypeError,AttributeError,IndexError) as exc:
            raise ValueError("incomplete sandbox preflight") from None
        return {"checked":len(bindings),"laboratory_only":True}

    def probe(self,bindings):
        """Full read-only sandbox observations, with no persistence or grants.

        Aggregate counts only. A fetch failure is unresolved, NOT a verified
        negative payment result. The caller must compare against its planned
        fixture outcomes. No webhook or renewal qualification is implied.
        """
        from .entitlements import decide
        self.preflight(bindings)
        prices={tier:next(p for p,amount in self._amounts.items() if amount==value)
                for tier,value in (("professional",2900),("msp",9900))}
        result={"checked":len(bindings),"eligible":0,"ineligible":0,"unresolved":0,
                "laboratory_only":True}
        for b in bindings:
            try:
                e=self.fetch(b)
            except (ValueError,OSError):
                result["unresolved"]+=1
                continue
            d=decide(b,e,account=self.account,prices=prices,tenant=b.tenant,
                     service="managed-reports",now=int(self._clock()))
            result["eligible" if d["allowed"] else "ineligible"]+=1
        return result

    def fetch(self,binding):
        return self.fetch_with_references(binding)[0]

    def fetch_with_references(self,binding):
        """Return object identities verified on both reads."""
        if type(binding) is not Binding or binding.account!=self.account or binding.price not in self._amounts:
            raise ValueError("sandbox binding refused")
        sub_id=identifier(binding.subscription,"sub_")
        identifier(binding.customer,"cus_")
        deadline=self._monotonic()+MAX_FETCH_SECONDS
        def get(path):
            remaining=deadline-self._monotonic()
            if remaining<=0:
                raise ValueError("read budget exceeded")
            data=self._reader.get(path,timeout=min(5,remaining))
            if self._monotonic()>deadline:
                raise ValueError("read budget exceeded")
            return data
        def account_check():
            a=get("/v1/account")
            require(type(a) is dict and a.get("object")=="account" and a.get("id")==self.account)
        def read_chain():
            s=get("/v1/subscriptions/"+sub_id)
            require(s.get("livemode") is False and s.get("id")==sub_id and s.get("customer")==binding.customer)
            i=identifier(s.get("latest_invoice"),"in_")
            inv=get("/v1/invoices/"+i)
            require(inv.get("livemode") is False and inv.get("id")==i and inv.get("customer")==binding.customer)
            payments=get("/v1/invoice_payments?"+urlencode({"invoice":i,"limit":2}))
            pay=one(payments)
            require(pay.get("livemode") is False and pay.get("invoice")==i)
            require(pay["payment"]["type"]=="payment_intent")
            p=identifier(pay["payment"]["payment_intent"],"pi_")
            pi=get("/v1/payment_intents/"+p)
            require(pi.get("livemode") is False and pi.get("id")==p and pi.get("customer")==binding.customer)
            c=identifier(pi.get("latest_charge"),"ch_")
            ch=get("/v1/charges/"+c)
            return dict(subscription=s,invoice=inv,payments=payments,intent=pi,charge=ch)
        try:
            account_check()
            first=read_chain()
            second=read_chain()
            account_check()
            observed=int(self._clock())
            scope=dict(verified_account=self.account,expected_amount=self._amounts[binding.price],observed_at=observed)
            a=project(binding,**scope,**first)
            b=project(binding,**scope,**second)
            require(a==b)
            # Identity changes between reads must not be hidden by projection.
            for field in ("subscription","invoice","intent","charge"):
                require(first[field]["id"]==second[field]["id"])
            require(one(first["payments"])["id"]==one(second["payments"])["id"])
            require(one(first["subscription"]["items"])["id"]==one(second["subscription"]["items"])["id"])
            refs=(identifier(second["invoice"]["id"],"in_"),
                  identifier(second["intent"]["id"],"pi_"),
                  identifier(second["charge"]["id"],"ch_"))
            return b,refs
        except (KeyError,TypeError,AttributeError,IndexError) as exc:
            raise ValueError("incomplete sandbox response") from None
