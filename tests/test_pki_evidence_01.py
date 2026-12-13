import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from qryptpath.offline_planner import PlanningSession, TEMPLATE

FP = ["1" * 64, "2" * 64, "3" * 64]
NOW = "2026-12-13T16:00:00Z"


def cert(fp, *, until, ca=None, before="2026-01-01T00:00:00Z", signature="1.2.840.10045.4.3.2"):
    return {"sha256": fp, "public_key_oid": "1.2.840.113549.1.1.1",
            "signature_oid": signature, "key_bits": 2048, "not_before": before,
            "not_after": until, "ca_declared": ca, "key_usage_mask": None}


class PKIEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "inventory.csv"
        path.write_text(TEMPLATE, encoding="utf-8")
        self.session = PlanningSession()
        self.plan = self.session.analyze(path, (1, 5), "lab-pki", authorized=True)
        self.certs = [cert(FP[0], until="2026-12-20T00:00:00Z"),
                      cert(FP[1], until="2026-12-01T00:00:00Z", ca=True)]
        self.bindings = [{"asset": "gateway", "sha256": FP[0], "issuer_asset": "ca"},
                         {"asset": "ca", "sha256": FP[1], "issuer_asset": None}]

    def input(self):
        raw = json.dumps({"schema": "qryptpath-windows-pki-1", "location": "CurrentUser",
                          "store": "Root", "total": len(self.certs), "rows": self.certs}).encode()
        return raw, {"tenant": "lab-pki", "inventory_sha256": self.plan["source_sha256"],
                     "snapshot_sha256": hashlib.sha256(raw).hexdigest(), "bindings": self.bindings}

    def review(self, **kw):
        raw, mapping = self.input()
        return self.session.review_pki(raw, mapping, **({"as_of": NOW, "authorized": True} | kw))

    def test_links_and_separates_public_key_certificate_signature(self):
        result = self.review()
        ca, gateway = result["rows"]
        self.assertEqual((ca["date_status"], gateway["date_status"]), ("expired", "expiring"))
        self.assertEqual(gateway["issuer_date_status"], "expired")
        self.assertEqual(gateway["inventory_dependencies"], ["ca"])
        self.assertEqual(gateway["issuer_link"], "declared-not-verified")
        self.assertEqual(gateway["certificate_metadata"]["public_key"]["algorithm"], "RSA")
        self.assertEqual(gateway["certificate_metadata"]["certificate_signature"]["algorithm"], "ECDSA-SHA256")

    def test_root_membership_does_not_prove_trust_or_freshness(self):
        result = self.review()
        self.assertEqual(result["store"]["name"], "Root")
        self.assertFalse(result["chain_verified"])
        self.assertFalse(result["migration_authorized"])
        self.assertEqual((result["trust"], result["snapshot_freshness"], result["revocation"]),
                         ("unknown", "unknown", "unknown"))

    def test_absent_certificate_is_unknown_not_removed(self):
        self.bindings[1]["sha256"] = FP[2]
        ca, gateway = self.review()["rows"]
        self.assertEqual((ca["date_status"], gateway["issuer_link"]), ("unknown", "metadata-missing"))
        self.assertIsNone(ca["certificate_metadata"])

    def test_date_boundaries_inclusive_and_future(self):
        self.assertEqual(self.review(as_of="2026-12-20T00:00:00Z", warning_days=0)["rows"][1]["date_status"], "expiring")
        self.assertEqual(self.review(as_of="2026-12-20T00:00:01Z")["rows"][1]["date_status"], "expired")
        self.assertEqual(self.review(as_of="2025-12-31T23:59:59Z")["rows"][1]["date_status"], "not-yet-valid")

    def test_signature_classification_unknown_without_guessing(self):
        self.certs[0]["signature_oid"] = "1.2.3.999"
        row = self.review()["rows"][1]["certificate_metadata"]["certificate_signature"]
        self.assertIsNone(row["algorithm"])
        self.assertEqual(row["classification"], "unknown-review-required")

    def test_store_and_mapping_cannot_cross_tenant_or_digests(self):
        raw, mapping = self.input()
        for field in ("tenant", "inventory_sha256", "snapshot_sha256"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "scope mismatch"):
                self.session.review_pki(raw, mapping | {field: FP[2]}, as_of=NOW, authorized=True)

    def test_duplicate_and_unapproved_issuer_dependency_rejected(self):
        b = copy.deepcopy(self.bindings)
        self.bindings += [self.bindings[0]]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.review()
        self.bindings = b
        self.bindings[0]["issuer_asset"] = "storage"
        with self.assertRaisesRegex(ValueError, "PKI binding"):
            self.review()

    def test_same_certificate_and_ca_flag_dont_make_a_chain(self):
        self.bindings[1]["sha256"] = FP[0]
        self.assertEqual(self.review()["rows"][1]["issuer_link"], "same-certificate-review")
        self.bindings[1]["sha256"] = FP[1]
        self.certs[1]["ca_declared"] = False
        self.assertEqual(self.review()["rows"][1]["issuer_link"], "issuer-not-declared-ca")

    def test_malformed_time_and_missing_consent_refused(self):
        with self.assertRaises(ValueError):
            self.review(as_of="2026-02-31T00:00:00Z")
        with self.assertRaises(ValueError):
            self.review(warning_days=True)
        with self.assertRaises(PermissionError):
            self.review(authorized=1)

    def test_no_plan_mutation_and_no_review_after_invalidation(self):
        before = copy.deepcopy(self.session._report)
        self.review()
        self.assertEqual(before, self.session._report)
        self.session.clear()
        with self.assertRaisesRegex(ValueError, "fresh analysis"):
            self.review()


if __name__ == "__main__":
    unittest.main()
