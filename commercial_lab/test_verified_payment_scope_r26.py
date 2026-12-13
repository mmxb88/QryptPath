from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
import sqlite3
import tempfile
import unittest
from pathlib import Path

from commercial_lab.provider_worker import reconcile
from commercial_lab.reconciliation import authorize, begin, finish, install_colocated_fence
from commercial_lab.test_stripe_projection import B as A, NOW, fixture
from commercial_lab.test_stripe_reader import Reader, adapter
from commercial_lab.test_webhook_inbox import ACCOUNT, SECRET, header, payload
from commercial_lab.webhook_inbox import receive

PRICES={"professional":A.price,"msp":"price_other"}
B=replace(A,tenant="tenant_b",subscription="sub_other",customer="cus_other",price=PRICES["msp"])

class VerifiedScopeTests(unittest.TestCase):
    def setUp(self):
        home=tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.db=Path(home.name)/"db.sqlite"
        install_colocated_fence(self.db)

    def grant(self):
        # Production adapter parses and compares both full fixture responses.
        assert reconcile(self.db,A,adapter=adapter(Reader()),expected_account=A.account,clock=lambda:NOW)["committed"]
        e=adapter(Reader()).fetch(A)
        eb=replace(e,tenant=B.tenant,customer=B.customer,subscription=B.subscription,price=B.price)
        gb=begin(self.db,B,now=NOW)
        finish(self.db,B,gb,eb,now=NOW)
        return eb

    def allowed(self,b):
        return authorize(self.db,b,account=ACCOUNT,prices=PRICES,tenant=b.tenant,
                         service="managed-reports",now=NOW)["allowed"]

    def notify(self,event,kind,ident,event_id):
        raw=payload(id=event_id,type=event,data={"object":{"object":kind,"id":ident,
                    "metadata":{"tenant":"tenant_b"},"customer":"cus_other"}})
        return receive(self.db,raw,header(raw),SECRET,account=ACCOUNT,now=NOW)

    def test_known_charge_refund_does_not_revoke_other_org(self):
        self.grant()
        assert self.allowed(A) and self.allowed(B)
        args=("charge.refunded","charge","ch_lab","evt_refund_a")
        first=self.notify(*args)
        assert first["inserted"] and not first["entitlement_granted"]
        assert not self.allowed(A) and self.allowed(B)
        assert not self.notify(*args)["inserted"]
        install_colocated_fence(self.db)
        assert self.allowed(B)
        changed=fixture();changed["charge"].update(refunded=True,amount_refunded=2900)
        assert reconcile(self.db,A,adapter=adapter(Reader(changed)),expected_account=A.account,clock=lambda:NOW)["committed"]
        assert not self.allowed(A) and self.allowed(B)

    def test_known_invoice_and_payment_intent_target_only_a(self):
        for event,kind,ident in (("invoice.paid","invoice","in_lab"),
                                 ("payment_intent.succeeded","payment_intent","pi_lab")):
            self.grant()
            self.notify(event,kind,ident,"evt_"+kind)
            assert not self.allowed(A) and self.allowed(B)

    def test_unknown_charge_and_dispute_keep_conservative_scope(self):
        for event,kind,ident in (("charge.refunded","charge","ch_unknown"),
                                  ("charge.dispute.created","dispute","dp_unknown")):
            self.grant()
            self.notify(event,kind,ident,"evt_"+kind)
            assert not self.allowed(A) and not self.allowed(B)

    def test_conflicting_provider_binding_quarantines_reference(self):
        eb=self.grant()
        gb=begin(self.db,B,now=NOW)
        assert not finish(self.db,B,gb,eb,now=NOW,provider_refs=("in_other","pi_other","ch_lab"))["committed"]
        assert not self.allowed(A) and not self.allowed(B)
        with closing(sqlite3.connect(self.db)) as c:
            assert c.execute("SELECT tenant FROM stripe_reference_r26 WHERE object_id='ch_lab'").fetchone()==(None,)
        assert not reconcile(self.db,A,adapter=adapter(Reader()),expected_account=A.account,clock=lambda:NOW)["committed"]

    def test_concurrent_reads_and_inbox_releases_database_handles(self):
        self.grant()
        args=("charge.refunded","charge","ch_lab","evt_refund_a")
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(lambda _: self.notify(*args)["inserted"],range(12)))
            assert sum(results)==1
            assert all(pool.map(lambda _: self.allowed(B),range(16)))
        # Unlike a Unix unlink, rename/unlink of this file is blocked on
        # Windows if any of the relevant SQLite handles was left open.
        there=self.db.with_suffix(".done")
        self.db.rename(there)
        there.unlink()
