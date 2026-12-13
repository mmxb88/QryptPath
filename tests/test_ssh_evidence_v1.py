import json
import tempfile
import unittest
from pathlib import Path
from qryptpath.ssh_evidence_v1 import METHODS, VERSION, review
from qryptpath.offline_cbom import build_cbom
from qryptpath.offline_observation_register import ObservationRegister
from qryptpath.offline_planner import PlanningSession, TEMPLATE

HY = "mlkem768x25519-sha256"
CL = "curve25519-sha256"
AT = "2026-12-13T07:00:00Z"
ASOF = "2026-12-13T07:01:00Z"

def row(source, names, **changes):
    extract = {"capability": "\n".join(names), "configuration": "kexalgorithms " + ",".join(names),
               "negotiation": "debug1: kex: algorithm: " + names[0]}[source]
    return dict(schema=VERSION, tenant="lab", asset="gateway", context="session-01",
                collector="fixture", observed_at=AT, source=source, method=METHODS[source], extract=extract) | changes

def records():
    return [row("capability", [CL, HY]), row("configuration", [HY, CL]), row("negotiation", [HY])]

def result(rows):
    return review("lab", rows, as_of=ASOF, max_age_seconds=60)

class SSHEvidence(unittest.TestCase):
    def test_context(self):
        r = result(records())
        self.assertEqual(r["contexts"][0]["status"], "consistent-reported")
        self.assertEqual(r["contexts"][0]["negotiated_kex_reported"], HY)
        self.assertFalse(r["migration_authorized"])
        self.assertEqual({a["classification"] for e in r["evidence"] for a in e["algorithms"]},
                         {"classical-kex-reported", "hybrid-pqc-reported"})

    def test_capability_not_negotiation(self):
        r = result(records()[:1])["contexts"][0]
        self.assertEqual(r["status"], "insufficient")
        self.assertIsNone(r["negotiated_kex_reported"])

    def test_cross_source_contradiction(self):
        r = result(records()[:1] + [row("configuration", [CL]), row("negotiation", [HY])])["contexts"][0]
        self.assertIn("negotiation-outside-configuration", r["flags"])
        self.assertIsNone(r["negotiated_kex_reported"])

    def test_negotiation_conflict_and_contexts(self):
        r = result(records() + [row("negotiation", [CL]), row("negotiation", [CL], context="session-02")])
        self.assertIn("contradictory-negotiation", r["contexts"][0]["flags"])
        self.assertNotIn("contradictory-negotiation", r["contexts"][1]["flags"])

    def test_unknown_not_pq_by_name(self):
        remaining = [row(s, ["pure-quantum-kex@vendor"]) for s in METHODS]
        r = result(remaining)
        self.assertEqual(r["contexts"][0]["status"], "insufficient")
        self.assertEqual(r["evidence"][0]["algorithms"][0]["classification"], "unknown-review-required")
        plain = [row(s, ["ML-KEM-768"]) for s in METHODS]
        self.assertIn("unclassified-algorithm", result(plain)["contexts"][0]["flags"])

    def test_stale_and_future(self):
        old = row("negotiation", [CL], observed_at="2026-12-13T06:59:59Z")
        final = result(records() + [old])["contexts"][0]
        self.assertIn("stale-negotiation", final["flags"])
        self.assertNotIn("contradictory-negotiation", final["flags"])
        self.assertEqual(result([old])["contexts"][0]["status"], "insufficient")
        with self.assertRaises(ValueError):
            result([row("negotiation", [CL], observed_at="2026-12-13T07:01:01Z")])

    def test_closed_schema(self):
        for overrides in ({"version": 2}, {"schema": "v2"}, {"tenant": "other"},
                          {"collector": "user@example.test"}, {"method": "guessed"},
                          {"observed_at": "2026-12-13T07:00:00+00:00"}):
            with self.subTest(fields=list(overrides)), self.assertRaises(ValueError):
                result([row("capability", [CL], **overrides)])

    def test_trace_stable_and_no_raw_extract(self):
        r = result(records())
        self.assertEqual(r, result(list(reversed(records())) + records()))
        self.assertEqual(len({x["sha256"] for x in r["evidence"]}), 3)
        self.assertNotIn('"extract"', json.dumps(r))

    def test_cbom_property_and_planner_associate_exact_asset(self):
        cbom = build_cbom(ObservationRegister("lab"), ssh_records=records(),
                          ssh_as_of=ASOF, ssh_max_age_seconds=60)
        self.assertEqual(cbom["specVersion"], "1.6")
        self.assertEqual(cbom["components"], [])
        prop = next(x for x in cbom["metadata"]["properties"] if x["name"] == "qryptpath:ssh-evidence-v1")
        self.assertEqual(json.loads(prop["value"]), result(records()))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.csv"
            path.write_text(TEMPLATE)
            session = PlanningSession()
            baseline = session.analyze(path, (60, 120), "lab", authorized=True)
            obj = session.review_ssh(records() + [row("negotiation", [CL], asset="unknown")],
                                     as_of=ASOF, max_age_seconds=60, authorized=True)
            self.assertEqual(obj["inventory_sha256"], baseline["source_sha256"])
            self.assertEqual([x["asset"] for x in obj["linked_contexts"]], ["gateway"])
            self.assertEqual([x["asset"] for x in obj["unlinked_contexts"]], ["unknown"])
            self.assertEqual(session._report, baseline)
            with self.assertRaises(PermissionError):
                session.review_ssh(records(), as_of=ASOF, max_age_seconds=60)

    def test_explicit_ssh_export(self):
        from qryptpath.offline_cbom import export_cbom
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "test.cdx.json"
            opt = dict(ssh_records=records(), ssh_as_of=ASOF, ssh_max_age_seconds=60)
            with self.assertRaises(PermissionError):
                export_cbom(ObservationRegister("lab"), output, **opt)
            self.assertFalse(output.exists())
            export_cbom(ObservationRegister("lab"), output, plaintext_confirmed=True, **opt)
            obj = json.loads(output.read_bytes())
            self.assertEqual(json.loads(obj["metadata"]["properties"][-1]["value"]), result(records()))
