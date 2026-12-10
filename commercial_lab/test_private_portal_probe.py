"""Offline qualification of the operator probe with native sockets and SQLite."""
import tempfile
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.private_portal_probe import qualify
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW

class ProbeAdapter(Adapter):
    def __init__(self,clock):
        super().__init__(clock)
        self.preflights=0
    def preflight(self,bindings):
        self.preflights+=1

class PrivatePortalProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"db.sqlite"
        self.adapter=ProbeAdapter(lambda:NOW)
        self.prices={"professional":"price_pro_lab","msp":"price_msp_lab"}
        self.bindings=[Binding(ACCOUNT,"pro_a","cus_a","sub_a",self.prices["professional"]),
                       Binding(ACCOUNT,"msp_a","cus_b","sub_b",self.prices["msp"])]
    def run_probe(self):
        return qualify(self.db,account=ACCOUNT,bindings=self.bindings,
                       prices=self.prices,adapter=self.adapter,clock=lambda:NOW)
    def test_both_tiers_and_logout_over_http(self):
        result=self.run_probe()
        self.assertEqual(self.adapter.preflights,1)
        self.assertEqual(result["paid_bindings"],2)
        self.assertEqual(result["reports"],2)
        self.assertEqual(result["msp_fleet"],1)
        self.assertEqual(result["professional_fleet_refused"],1)
        self.assertEqual(result["logout_refused"],2)
        self.assertFalse(result["real_webhook_tested"])
        self.assertFalse(result["browser_tested"])
    def test_missing_tier_refused_before_provider(self):
        self.bindings=self.bindings[:1]
        with self.assertRaises(ValueError):self.run_probe()
        self.assertEqual(self.adapter.preflights,0)
    def test_refunded_subscription_cannot_enter_portal(self):
        self.adapter.refunded=True
        with self.assertRaises(PermissionError):self.run_probe()

if __name__=="__main__":unittest.main()
