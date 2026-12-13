import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qryptpath.adcs_continuity_02 import SignedADCSArtifact
from qryptpath.adcs_signed_import_01 import DOMAIN, SCHEMA
from qryptpath.offline_planner import PlanningSession, TEMPLATE

FIRST, SECOND, AS_OF = ("2026-12-13T17:00:00Z", "2026-12-13T17:10:00Z", "2026-12-13T17:11:00Z")
T1, T2, T3 = "1"*64, "2"*64, "3"*64


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True).encode("ascii")


class ADCSContinuityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        inventory = Path(temp.name) / "inventory.csv"
        inventory.write_text(TEMPLATE, encoding="utf-8")
        self.session = PlanningSession()
        self.report = self.session.analyze(inventory, (1, 5), "continuity-lab", authorized=True)
        self.key = Ed25519PrivateKey.generate()
        self.pub = self.key.public_key().public_bytes_raw()
        self.pin = digest(self.pub)
        self.baseline = self.artifact(FIRST)

    def artifact(self, at=SECOND, *, templates=(T1,T2), refs=(T1,T2), kind="enterprise",
                 policies=True, bits=2048, forest="forest", source="exporter",
                 remap=False, extra_authority=False, key=None, tenant="continuity-lab"):
        author = [{"id": "authority", "kind": kind, "templates": list(refs)}]
        if extra_authority:
            author.append({"id": "new-ca", "kind": "unknown", "templates": []})
        publications = encode({"schema": "qryptpath-adcs-1", "tenant": tenant, "forest": forest,
                               "templates": list(templates), "authorities": author})
        rows = [{"template_id": t, "schema_version": 4, "minimum_key_bits": bits,
                 "asymmetric_algorithm": "RSA", "request_hash": "SHA256"} for t in templates]
        policy_bytes = encode({"schema": "qryptpath-adcs-templates-1",
                               "total": len(rows), "rows": rows}) if policies else None
        scope = {"tenant": tenant, "forest": forest, "inventory_sha256": self.report["source_sha256"],
                 "publications_sha256": digest(publications),
                 "policies_sha256": None if policy_bytes is None else digest(policy_bytes),
                 "observed_at": at, "source": source,
                 "authorities": {} if remap else {"authority": "ca"},
                 "templates": {T1: "gateway"} if T1 in templates else {}}
        manifest = encode({"schema": SCHEMA, "scope": scope})
        return SignedADCSArtifact(publications, policy_bytes, manifest,
                                  (key or self.key).sign(DOMAIN + manifest))

    def compare(self, candidate=None, baseline=None, **kwargs):
        base = self.baseline if baseline is None else baseline
        options = {"as_of": AS_OF, "authorized": True} | kwargs
        expected_pin = options.pop("baseline_pin", digest(base.manifest))
        return self.session.compare_signed_adcs(base, candidate or self.artifact(), self.pub, self.pin,
                                                expected_pin, **options)

    def test_verified_drift_never_proves_removal_or_enrollment(self):
        result = self.compare(self.artifact(templates=(T1,T3), refs=(T1,T3), kind="unknown",
                                           bits=3072, extra_authority=True))
        self.assertTrue(result["artifact_signatures_verified"])
        self.assertEqual(result["status"], "comparable-declarations")
        drift = result["drift"]
        self.assertEqual(drift["publications_newly_reported"], [["authority", T3]])
        self.assertEqual(drift["publications_not_reobserved"], [["authority", T2]])
        self.assertEqual(drift["templates_not_reobserved"], [T2])
        self.assertEqual(drift["authorities_newly_reported"], ["new-ca"])
        self.assertEqual(drift["authority_kind_changed"][0]["before"], "enterprise")
        self.assertEqual(drift["policy_declarations_changed"], [{"template": T1, "changed_fields": ["minimum_key_bits"]}])
        self.assertEqual(result["review_priorities"][0]["category"], "authority_kind_changed")
        self.assertEqual(self.report, self.session._report)
        for key in ("directory_attested", "removal_verified", "enrollment_rights_verified",
                    "issuance_verified", "migration_ready", "migration_authorized"):
            self.assertIs(result[key], False)

    def test_verified_replay_and_same_time_ambiguity_never_emit_drift(self):
        for artifact, status in ((self.baseline, "baseline-replay"),
                                 (self.artifact(FIRST, refs=(T1,)), "same-time-ambiguous")):
            result = self.compare(artifact)
            self.assertEqual(result["status"], status)
            self.assertIsNone(result["drift"])

    def test_out_of_order_and_stale_cannot_supersede(self):
        out = self.compare(self.artifact("2026-12-13T16:00:00Z", refs=()))
        self.assertEqual(out["status"], "out-of-order")
        self.assertIsNone(out["drift"])
        stale = self.compare(max_age_seconds=59)
        self.assertEqual(stale["status"], "candidate-reported-stale")
        self.assertIsNone(stale["drift"])
        fresh = self.compare(max_age_seconds=60)
        self.assertEqual(fresh["status"], "comparable-declarations")
        self.assertEqual(fresh["baseline_freshness"], "reported-stale")

    def test_baseline_pin_and_signature_are_independent_guards(self):
        with self.assertRaisesRegex(ValueError, "baseline manifest is not pinned"):
            self.compare(baseline_pin="0"*64)
        with self.assertRaisesRegex(ValueError, "signature not verified"):
            self.compare(baseline=replace(self.baseline, signature=bytes(64)))
        with self.assertRaisesRegex(ValueError, "signature not verified"):
            self.compare(self.artifact(key=Ed25519PrivateKey.generate()))

    def test_reject_each_tampered_payload_even_when_signature_still_matches(self):
        after = self.artifact()
        for changed in (replace(after, publications=after.publications + b" "),
                        replace(after, policies=after.policies + b" ")):
            with self.assertRaisesRegex(ValueError, "scope mismatch"):
                self.compare(changed)

    def test_forest_export_source_and_tenant_can_never_mix(self):
        for other in (self.artifact(forest="other"), self.artifact(source="other")):
            with self.assertRaisesRegex(ValueError, "same forest and export source"):
                self.compare(other)
        with self.assertRaisesRegex(ValueError, "scope mismatch"):
            self.compare(self.artifact(tenant="other"))

    def test_scope_mapping_change_refused_and_future_not_promoted(self):
        with self.assertRaisesRegex(ValueError, "mapping changed"):
            self.compare(self.artifact(remap=True))
        with self.assertRaisesRegex(ValueError, "future"):
            self.compare(self.artifact("2026-12-13T17:12:00Z"))

    def test_unresolved_publication_and_policy_gaps_separate_from_policy_change(self):
        r = self.compare(self.artifact(templates=(T1,), refs=(T1,T2), policies=False))["drift"]
        self.assertEqual(r["candidate_unresolved_templates"], [T2])
        self.assertEqual(r["publication_resolution_changed"], [{"authority": "authority", "template": T2,
                    "before_template_present": True, "after_template_present": False}])
        self.assertEqual(r["policies_not_comparable"], [T1])
        self.assertEqual(r["policy_declarations_changed"], [])

    def test_requires_explicit_consent_and_current_analysis(self):
        with self.assertRaises(PermissionError):
            self.compare(authorized=1)
        self.session.clear()
        with self.assertRaisesRegex(ValueError, "fresh analysis"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
