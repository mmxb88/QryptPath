"""Native QryptPath import/review and managed report integration; synthetic data."""
import tempfile
import threading
import unittest
from pathlib import Path
from qryptpath.offline_observation_register import ObservationRegister,encode
from qryptpath.offline_crypto_components import snapshot
from commercial_lab.register_report import summarize,report_register
from commercial_lab.local_access import LocalAccess
from commercial_lab.entitlements import Binding
from commercial_lab.reconciliation import begin,finish
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

def build(tenant="tenant_a"):
    r=ObservationRegister(tenant)
    r.add("machine_a",encode(snapshot([dict(source="debian-dpkg",name="openssl",
        version="3.0.1",architecture="amd64")])),authorized=True)
    r.add("machine_a",encode(dict(schema="qryptpath-windows-application-availability-1",
        application="app_a",status="not-running")),authorized=True)
    r.add("machine_b",encode(dict(schema="qryptpath-windows-certificates-2",
        location="CurrentUser",store="My",total=1,rows=[dict(sha256="a"*64,
        public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")])),
        authorized=True)
    return r

class RegisterReportTests(unittest.TestCase):
    def test_aggregation_uses_native_review(self):
        r=build()
        old=r.serialize()
        a,b=summarize(r,tenant="tenant_a",observed_at=NOW-60,authorized=True)
        self.assertEqual((a.machine,a.observations,a.migration_review,a.coverage_gaps),
                         ("machine_a",2,0,1))
        self.assertEqual((b.machine,b.observations,b.migration_review,b.coverage_gaps),
                         ("machine_b",1,1,0))
        self.assertEqual(r.serialize(),old)
    def test_foreign_register_and_missing_consent(self):
        r=build()
        with self.assertRaises(ValueError):summarize(r,tenant="tenant_b",observed_at=NOW,authorized=True)
        with self.assertRaises(PermissionError):summarize(r,tenant="tenant_a",observed_at=NOW)
    def test_empty_and_invalid_time(self):
        with self.assertRaises(ValueError):
            summarize(ObservationRegister("tenant_a"),tenant="tenant_a",observed_at=NOW,authorized=True)
        with self.assertRaises(ValueError):
            summarize(build(),tenant="tenant_a",observed_at=True,authorized=True)
    def test_report_gate_and_minimized_output(self):
        b=Binding(ACCOUNT,"tenant_a","cus_a","sub_a","price_pro_lab")
        with tempfile.TemporaryDirectory() as root:
            db=Path(root)/"db.sqlite"
            gate=LocalAccess(db,account=ACCOUNT,bindings=[b],
                prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
                stop=threading.Event(),clock=lambda:NOW)
            gate.open()
            g=begin(db,b,now=NOW)
            finish(db,b,g,Adapter(lambda:NOW).fetch(b),now=NOW)
            def render(register,tenant="tenant_a",at=NOW-60):
                return report_register(gate,authenticated_tenant=tenant,register=register,
                    observed_at=at,clock=lambda:NOW,authorized=True)
            result=render(build())["content"]
            for phrase in ("Machines represented: 2","Inventory observations: 3",
                           "Observations requiring migration review: 1","Reported coverage gaps: 1"):
                self.assertIn(phrase,result)
            for secret in ("machine_a","app_a","openssl","tenant_a","a"*64):
                self.assertNotIn(secret,result)
            with self.assertRaises(ValueError):render(build("tenant_b"))
            with self.assertRaises(ValueError):render(build(),at=NOW-86401)
            gate.close()
            with self.assertRaises(PermissionError):render(build())

if __name__=="__main__":unittest.main()
