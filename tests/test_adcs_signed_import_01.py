import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qryptpath.adcs_signed_import_01 import DOMAIN, SCHEMA
from qryptpath.offline_planner import PlanningSession, TEMPLATE

NOW = "2026-12-13T17:09:00Z"


def encode(doc):
    return json.dumps(doc, sort_keys=True).encode("ascii")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class SignedADCSImportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        inventory = Path(tmp.name) / "inventory.csv"
        inventory.write_text(TEMPLATE, encoding="utf-8")
        self.session = PlanningSession()
        self.report = self.session.analyze(inventory, (1, 5), "artifact-lab", authorized=True)
        self.publications = encode({"schema": "qryptpath-adcs-1", "tenant": "artifact-lab",
                                    "forest": "forest-artifact", "templates": ["0" * 64],
                                    "authorities": [{"id": "issuer", "kind": "enterprise",
                                                     "templates": ["0" * 64]}]})
        self.policies = encode({"schema": "qryptpath-adcs-templates-1", "total": 1,
                                "rows": [{"template_id": "0" * 64, "schema_version": 4,
                                          "minimum_key_bits": 2048, "asymmetric_algorithm": "RSA",
                                          "request_hash": "SHA256"}]})
        self.key = Ed25519PrivateKey.generate()
        self.pub = self.key.public_key().public_bytes_raw()
        self.pin = digest(self.pub)
        self.scope = {"tenant": "artifact-lab", "forest": "forest-artifact",
                      "inventory_sha256": self.report["source_sha256"],
                      "publications_sha256": digest(self.publications), "policies_sha256": digest(self.policies),
                      "observed_at": "2026-12-13T17:00:00Z", "source": "synthetic-export",
                      "authorities": {"issuer": "ca"}, "templates": {"0" * 64: "gateway"}}
        self.manifest = encode({"schema": SCHEMA, "scope": self.scope})

    def verify(self, **kw):
        env = {"publications": self.publications, "policies": self.policies,
               "manifest": self.manifest, "signature": self.key.sign(DOMAIN + self.manifest),
               "public_key": self.pub, "expected_key_sha256": self.pin, "as_of": NOW, "authorized": True} | kw
        return self.session.review_signed_adcs(**env)

    def verify_manifest(self, raw):
        return self.verify(manifest=raw, signature=self.key.sign(DOMAIN + raw))

    def test_two_real_cryptographic_layers_and_no_live_assertions(self):
        result = self.verify()
        provenance = result["artifact_provenance"]
        self.assertTrue(provenance["signature_verified"])
        self.assertEqual(provenance["manifest_sha256"], digest(self.manifest))
        self.assertEqual(provenance["signer_key_sha256"], self.pin)
        self.assertFalse(provenance["directory_attested"])
        self.assertFalse(result["issuance_verified"])
        self.assertFalse(result["migration_authorized"])
        self.assertEqual(result["template_rows"][0]["declared_policy"]["request_hash"], "SHA256")
        self.assertEqual(self.session._report, self.report)

    def test_key_from_envelope_cannot_override_pinned_key(self):
        outsider = Ed25519PrivateKey.generate()
        with self.assertRaisesRegex(ValueError, "not pinned"):
            self.verify(public_key=outsider.public_key().public_bytes_raw(),
                        signature=outsider.sign(DOMAIN + self.manifest))

    def test_signed_bytes_and_domain_cannot_change(self):
        with self.assertRaisesRegex(ValueError, "signature not verified"):
            self.verify(manifest=self.manifest + b" ")
        with self.assertRaisesRegex(ValueError, "signature not verified"):
            self.verify(signature=self.key.sign(self.manifest))

    def test_both_payloads_must_match_signed_raw_digests(self):
        for field, raw in (("publications", self.publications), ("policies", self.policies)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "scope mismatch"):
                self.verify(**{field: raw + b" "})
        with self.assertRaisesRegex(ValueError, "scope mismatch"):
            self.verify(policies=None)

    def test_valid_signature_cannot_change_forest_or_binding(self):
        for field in ("forest", "tenant", "inventory_sha256"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "scope mismatch"):
                self.verify_manifest(encode({"schema": SCHEMA, "scope": self.scope | {field: "bogus"}}))
        changed = self.scope | {"authorities": {"issuer": "unapproved"}}
        with self.assertRaisesRegex(ValueError, "binding"):
            self.verify_manifest(encode({"schema": SCHEMA, "scope": changed}))

    def test_duplicate_and_extra_manifest_members_are_refused(self):
        raw = b'{"schema":"ignored",' + self.manifest[1:]
        with self.assertRaises(ValueError):
            self.verify_manifest(raw)
        with self.assertRaisesRegex(ValueError, "manifest schema"):
            self.verify_manifest(encode({"schema": SCHEMA, "scope": self.scope, "extra": None}))

    def test_stale_artifact_never_becomes_fresh_because_signed(self):
        result = self.verify(max_age_seconds=10)
        self.assertEqual(result["freshness"], "reported-stale")
        self.assertTrue(result["artifact_provenance"]["signature_verified"])
        self.assertFalse(result["migration_ready"])

    def test_explicit_consent_and_live_inventory_session(self):
        with self.assertRaises(PermissionError):
            self.verify(authorized=1)
        self.session.clear()
        with self.assertRaisesRegex(ValueError, "fresh analysis"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
