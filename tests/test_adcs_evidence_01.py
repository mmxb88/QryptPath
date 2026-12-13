import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from qryptpath.offline_planner import PlanningSession, TEMPLATE

NOW = "2026-12-13T17:04:00Z"
T1, T2, T3 = "1" * 64, "2" * 64, "3" * 64


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(doc):
    return json.dumps(doc, sort_keys=True).encode("utf-8")


def policy(template):
    return {"template_id": template, "schema_version": 4, "minimum_key_bits": 2048,
            "asymmetric_algorithm": "RSA", "request_hash": "SHA256"}


class ADCSEvidenceReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        inv = Path(tmp.name) / "inventory.csv"
        inv.write_text(TEMPLATE, encoding="utf-8")
        self.session = PlanningSession()
        self.plan = self.session.analyze(inv, (1, 5), "lab", authorized=True)
        self.publications = {"schema": "qryptpath-adcs-1", "tenant": "lab", "forest": "forest-lab",
                             "templates": [T1], "authorities": [{"id": "ca1", "kind": "enterprise",
                                                                 "templates": [T2, T1]},
                                                                {"id": "ca2", "kind": "standalone",
                                                                 "templates": []}]}
        self.policies = {"schema": "qryptpath-adcs-templates-1", "total": 2,
                         "rows": [policy(T3), policy(T1)]}
        self.scope = {"tenant": "lab", "forest": "forest-lab", "inventory_sha256": self.plan["source_sha256"],
                      "observed_at": "2026-12-13T17:00:00Z", "source": "fixture-export",
                      "authorities": {"ca1": "ca"}, "templates": {T1: "gateway"}}

    def run_review(self, options=None, **kw):
        pubs = blob(self.publications)
        policies = None if self.policies is None else blob(self.policies)
        scope = dict(self.scope, publications_sha256=digest(pubs),
                     policies_sha256=None if policies is None else digest(policies))
        return self.session.review_adcs(pubs, policies, scope | (options or {}),
                                        **({"as_of": NOW, "authorized": True} | kw))

    def test_topology_and_declared_template_policy(self):
        result = self.run_review()
        self.assertEqual(result["publications"][0]["inventory_relation"], "declared-in-approved-inventory")
        self.assertEqual(result["publications"][1]["inventory_relation"], "unbound")
        self.assertEqual(result["unresolved_templates"], [T2])
        self.assertEqual(result["unmatched_policy_ids"], [T3])
        self.assertEqual(result["template_rows"][0]["declared_policy"]["asymmetric_algorithm"], "RSA")
        self.assertEqual([r["reported_publications"] for r in result["authority_rows"]], [2, 0])
        self.assertEqual([r["unresolved_publications"] for r in result["authority_rows"]], [1, 0])
        self.assertEqual(result["policy_coverage"], "selected-template-container-only")

    def test_not_authority_for_use_rights_or_migration_and_no_mutation(self):
        result = self.run_review()
        self.assertFalse(result["issuance_verified"])
        self.assertFalse(result["enrollment_rights_verified"])
        self.assertFalse(result["migration_ready"])
        self.assertFalse(result["migration_authorized"])
        self.assertEqual(result["coverage"], "unknown")
        self.assertEqual(self.session._report, self.plan)

    def test_mismatched_sha_tenant_and_forest_rejected(self):
        for field in ("publications_sha256", "policies_sha256", "inventory_sha256", "forest", "tenant"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "scope mismatch"):
                self.run_review({field: "different"})
        self.publications["tenant"] = "other"
        with self.assertRaisesRegex(ValueError, "scope mismatch"):
            self.run_review()

    def test_wrong_or_reused_binding_rejected(self):
        for overrides in ({"templates": {T2: "gateway"}}, {"templates": {T1: "ca"}},
                          {"authorities": {"ca3": "ca"}}, {"authorities": {"ca1": "unlisted"}}):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(ValueError, "binding"):
                self.run_review(overrides)

    def test_preexisting_edge_does_not_follow_publication(self):
        result = self.run_review({"authorities": {"ca1": "gateway"}, "templates": {T1: "ca"}})
        self.assertEqual(result["publications"][0]["inventory_relation"], "not-declared-in-approved-inventory")
        self.assertEqual(self.session._report, self.plan)

    def test_missing_policies_and_empty_snapshots_do_not_show_absence(self):
        self.policies = None
        result = self.run_review()
        self.assertIsNone(result["template_rows"][0]["declared_policy"])
        self.assertIsNone(result["policy_coverage"])
        self.publications.update({"templates": [], "authorities": []})
        result = self.run_review({"authorities": {}, "templates": {}})
        self.assertEqual(result["authority_rows"], [])
        self.assertEqual(result["coverage"], "unknown")

    def test_source_and_time_not_attestation(self):
        self.assertEqual(self.run_review(max_age_seconds=240)["freshness"], "reported-recent")
        self.assertEqual(self.run_review(max_age_seconds=239)["freshness"], "reported-stale")
        self.assertIn("not-authenticated", self.run_review()["provenance"])
        with self.assertRaisesRegex(ValueError, "future"):
            self.run_review({"observed_at": "2026-12-13T17:04:01Z"})
        with self.assertRaisesRegex(ValueError, "opaque"):
            self.run_review({"source": "Full CA name"})

    def test_explicit_consent_and_fresh_analysis_required(self):
        with self.assertRaises(PermissionError):
            self.run_review(authorized=1)
        self.session.clear()
        with self.assertRaisesRegex(ValueError, "fresh analysis"):
            self.run_review()


if __name__ == "__main__":
    unittest.main()
