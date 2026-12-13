import json
import tempfile
import unittest
from pathlib import Path

from qryptpath.offline_cbom import build_cbom, export_cbom
from qryptpath.offline_observation_register import ObservationRegister
from qryptpath.offline_planner import PlanningSession, TEMPLATE
from qryptpath.tls_evidence_v2 import METHODS, VERSION, review

AT = "2026-12-13T07:00:00Z"
ASOF = "2026-12-13T07:01:00Z"
CL = "X25519"
HY = "X25519MLKEM768"
AES = "TLS_AES_128_GCM_SHA256"


def claim(source, extract, **overrides):
    return dict(schema=VERSION, tenant="lab", asset="gateway", context="tls-profile",
                collector="lab-import", observed_at=AT, source=source,
                method=METHODS[source], field="group", extract=extract) | overrides


def sample():
    return [claim("capability", CL + "\n" + HY), claim("configuration", HY),
            claim("negotiation", HY)]


def run(rows):
    return review("lab", rows, as_of=ASOF, max_age_seconds=60)


def slot(rows, name="group"):
    return next(f for f in run(rows)["contexts"][0]["fields"] if f["field"] == name)


class TLSReview(unittest.TestCase):
    def test_matching(self):
        result = run(sample())
        self.assertEqual(slot(sample())["status"], "consistent-reported")
        self.assertEqual(slot(sample())["single_reported_negotiation"], HY)
        self.assertFalse(result["handshake_verified"])
        self.assertFalse(result["migration_authorized"])
        self.assertEqual({x["classification"] for v in result["manifest"] for x in v["algorithms"]},
                         {"classical-kex-reported", "hybrid-pqc-reported"})

    def test_cipher_never_supplies_group(self):
        rows = [claim("negotiation", AES, field="cipher-suite")]
        self.assertEqual(slot(rows, "cipher-suite")["single_reported_negotiation"], AES)
        self.assertIsNone(slot(rows)["single_reported_negotiation"])

    def test_unsupported_and_ambiguous(self):
        self.assertIn("unclassified-algorithm", slot([claim("negotiation", "MLKEM-768")])["flags"])
        with self.assertRaises(ValueError):
            run([claim("negotiation", CL + "\n" + HY)])

    def test_mismatch_and_multiple(self):
        self.assertIn("negotiation-outside-configuration", slot(sample()[:2] + [claim("negotiation", CL)])["flags"])
        conflicting = slot(sample() + [claim("negotiation", CL)])
        self.assertIsNone(conflicting["single_reported_negotiation"])
        self.assertEqual(conflicting["status"], "review-required")

    def test_scope(self):
        r = run(sample() + [claim("negotiation", CL, context="tls-separate")])
        self.assertEqual(len(r["contexts"]), 2)
        self.assertEqual(slot(sample())["status"], "consistent-reported")
        for changes in ({"tenant": "other"}, {"method": "guess"}, {"schema": "v3"}, {"extra": False}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                run([claim("negotiation", CL, **changes)])

    def test_freshness(self):
        self.assertEqual(slot(sample())["status"], "consistent-reported")
        old = claim("negotiation", CL, observed_at="2026-12-13T06:59:59Z")
        self.assertIn("stale-negotiation", slot([old])["flags"])
        self.assertIsNone(slot([old])["single_reported_negotiation"])
        with self.assertRaises(ValueError):
            run([claim("negotiation", CL, observed_at="2026-12-13T07:01:01Z")])

    def test_provenance_link_and_order(self):
        r = run(sample())
        self.assertEqual(r, run(list(reversed(sample())) + sample()))
        self.assertNotIn('"extract"', json.dumps(r))
        indexes = {x["graph_evidence_sha256"] for x in r["manifest"]}
        g = r["contexts"][0]["graph_groups"]
        self.assertTrue(g)
        self.assertEqual(indexes, {h for x in g for v in x["variants"] for h in v["evidence"]})

    def test_cbom_export_is_metadata_with_consent(self):
        reg = ObservationRegister("lab")
        args = dict(tls_records=sample(), tls_as_of=ASOF, tls_max_age_seconds=60)
        self.assertEqual(build_cbom(reg, **args)["components"], [])
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "test.cdx.json"
            with self.assertRaises(PermissionError):
                export_cbom(reg, path, **args)
            self.assertFalse(path.exists())
            export_cbom(reg, path, plaintext_confirmed=True, **args)
            result = json.loads(path.read_bytes())
        p = next(x for x in result["metadata"]["properties"] if x["name"] == "qryptpath:tls-evidence-v2")
        self.assertEqual(json.loads(p["value"]), run(sample()))
        self.assertEqual(result["specVersion"], "1.6")

    def test_plan_is_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "inventory.csv"
            p.write_text(TEMPLATE, encoding="utf-8")
            session = PlanningSession()
            previous = session.analyze(p, (60, 120), "lab", authorized=True)
            args = dict(as_of=ASOF, max_age_seconds=60)
            with self.assertRaises(PermissionError):
                session.review_tls(sample(), **args)
            reviewed = session.review_tls(sample() + [claim("negotiation", CL, asset="unmapped")],
                                         authorized=True, **args)
            self.assertEqual([v["asset"] for v in reviewed["linked_contexts"]], ["gateway"])
            self.assertEqual([v["asset"] for v in reviewed["unlinked_contexts"]], ["unmapped"])
            self.assertEqual(reviewed["linked_contexts"][0]["inventory_dependencies"], ["ca"])
            self.assertEqual(reviewed["inventory_sha256"], previous["source_sha256"])
            self.assertEqual(previous, session._report)
