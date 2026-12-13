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

    def test_extended_metadata_requires_dependency_check_before_migration(self):
        inv = dict(schema=SCHEMA, summary={"observed": 4, "unknown": 1},
                   observations=[{"kind": "certificate", "label": "RSA / RSA-SHA256"},
                                 {"kind": "loaded_library", "label": "bcrypt.dll"},
                                 {"kind": "application", "label": "machine_uninstall_entries"}])
        out=proposals(inv,"en")
        self.assertEqual([r["id"] for r in out], ["coverage","usage","binding","migration"])
        self.assertEqual([r["priority"] for r in out], [1,2,3,4])
        self.assertEqual(out[-1]["depends_on"], ("binding",))
