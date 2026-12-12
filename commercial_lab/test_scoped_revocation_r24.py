import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding, Evidence
from commercial_lab.reconciliation import begin, finish, authorize, install_colocated_fence, transaction, load
from commercial_lab.reconciliation_dispatch import due
from commercial_lab.test_webhook_inbox import ACCOUNT, NOW, SECRET, header, payload
from commercial_lab.webhook_inbox import receive

PRICES={"professional":"price_pro_lab","msp":"price_msp_lab"}
A=Binding(ACCOUNT,"tenant_a","cus_a","sub_a",PRICES["professional"])
B=Binding(ACCOUNT,"tenant_b","cus_b","sub_b",PRICES["msp"])

class ScopedFenceTest(unittest.TestCase):
    def setUp(self):
        home=tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.db=Path(home.name)/"test.sqlite"
        install_colocated_fence(self.db)

    def proof(self,b,now=NOW):
        return Evidence(b.account,b.tenant,b.customer,b.subscription,b.price,False,
           "active",1,now-60,now+3600,now,True,False,False,False)

    def grant(self,b,now=NOW):
        generation=begin(self.db,b,now=now)
        finish(self.db,b,generation,self.proof(b,now),now=now)
        return generation

    def allowed(self,b,now=NOW):
        return authorize(self.db,b,account=ACCOUNT,prices=PRICES,tenant=b.tenant,
                         service="managed-reports",now=now)["allowed"]

    def send(self,ident="evt_unique_a",sub="sub_a",event="customer.subscription.updated",
             obj="subscription",now=NOW,**fields):
        raw=payload(id=ident,type=event,data={"object":{"object":obj,"id":sub,**fields}})
        return receive(self.db,raw,header(raw,stamp=now),SECRET,account=ACCOUNT,now=now)

    def generation(self,b):
        with transaction(self.db) as db:
            return load(db,(b.account,b.tenant))[3]

    def test_bound_subscription_only_revokes_its_own_tenant_and_is_idempotent(self):
        ga,gb=self.grant(A),self.grant(B)
        self.assertTrue(self.allowed(A) and self.allowed(B))
        self.assertTrue(self.send(tenant="tenant_b",metadata={"tenant":"tenant_b"})["inserted"])
        self.assertFalse(self.allowed(A))
        self.assertTrue(self.allowed(B))
        self.assertTrue(due(self.db,A,now=NOW))
        self.assertFalse(due(self.db,B,now=NOW))
        self.assertFalse(self.send(tenant="tenant_b",metadata={"tenant":"tenant_b"})["inserted"])
        self.assertEqual((self.generation(A),self.generation(B)),(ga+1,gb))
        install_colocated_fence(self.db)
        self.assertTrue(self.allowed(B))

    def test_out_of_order_distinct_signed_notifications_grant_nothing(self):
        self.grant(A);self.grant(B)
        self.send("evt_recent",event="customer.subscription.deleted",now=NOW+2)
        self.send("evt_older",event="customer.subscription.created",now=NOW+1)
        self.assertFalse(self.allowed(A,NOW+2))
        self.assertTrue(self.allowed(B,NOW+2))

    def test_stale_reconciliation_fenced_for_a_but_b_can_complete(self):
        ga=begin(self.db,A,now=NOW)
        gb=begin(self.db,B,now=NOW)
        self.send()
        with self.assertRaisesRegex(ValueError,"superseded"):
            finish(self.db,A,ga,self.proof(A),now=NOW)
        finish(self.db,B,gb,self.proof(B),now=NOW)
        self.assertTrue(self.allowed(B))

    def test_unknown_subscription_and_refund_preserve_safe_account_fence(self):
        for k,sub,typ,obj in (("unknown","sub_unknown","customer.subscription.updated","subscription"),
                              ("refund","ch_x","charge.refunded","charge")):
            self.grant(A);self.grant(B)
            self.send("evt_"+k,sub,event=typ,obj=obj)
            self.assertFalse(self.allowed(A));self.assertFalse(self.allowed(B))

    def test_historical_inbox_record_stays_account_scope_at_upgrade(self):
        self.grant(A);self.grant(B)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("DROP TRIGGER msp_inbox_invalidate_r24")
            db.execute("DROP TABLE inbox_scope_r24")
            db.execute("CREATE TRIGGER msp_inbox_invalidate_r22 AFTER INSERT ON inbox "
                       "BEGIN UPDATE reconciliation SET generation=generation+1,evidence=NULL WHERE account=NEW.account; END")
        self.send()
        self.assertFalse(self.allowed(A));self.assertFalse(self.allowed(B))
        self.grant(B)
        install_colocated_fence(self.db)
        self.assertTrue(self.allowed(B))
        self.assertFalse(self.allowed(A))
