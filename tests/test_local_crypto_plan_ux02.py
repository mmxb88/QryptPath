import unittest

from qryptpath.local_crypto_plan_ux02 import SCHEMA, proposals


class PlanUX02(unittest.TestCase):
    def test_evidence_gates_usage_before_migration(self):
        inv = dict(schema=SCHEMA, summary={"observed": 2, "unknown": 1},
                   observations=[{"kind": "certificate", "label": "RSA / ?"}])
        for locale in ("fr","en"):
            out = proposals(inv, locale)
            self.assertEqual([r["id"] for r in out], ["coverage","usage","migration"])
            self.assertEqual(out[1]["depends_on"], ("coverage",))
            self.assertEqual(out[2]["depends_on"], ("usage",))
            self.assertTrue(all(r["verification"] for r in out))

    def test_refused_scope_never_creates_migration(self):
        inv = dict(schema=SCHEMA, summary={"refused": 3}, observations=[])
        self.assertEqual([r["id"] for r in proposals(inv)], ["coverage"])
