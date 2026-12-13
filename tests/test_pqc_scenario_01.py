"""Directional offline scenario comparison; makes no network or inventory writes."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from qryptpath.offline_planner import PlanningSession, TEMPLATE
from test_pqc_migration_01 import WHEN, est
from test_ssh_evidence_v1 import records as ssh_records


class Comparison(unittest.TestCase):
    def setUp(self):
        with tempfile.TemporaryDirectory() as folder:
            inventory = Path(folder) / "synthetic.csv"
            inventory.write_text(TEMPLATE, encoding="utf8")
            self.session = PlanningSession()
            self.review = self.session.analyze(inventory, (1, 5), "lab", authorized=True)
        self.a = dict(tenant="lab", inventory_sha256=self.review["source_sha256"], estimates={})
        self.b = deepcopy(self.a)
        self.options = dict(as_of=WHEN, authorized=True)

    def compare(self):
        return self.session.compare_pqc_migration(self.a, self.b, **self.options)

    def test_identical_scenarios_reproducible_and_read_only(self):
        original = self.session._report
        result = self.compare()
        self.assertEqual(result["changed_assets"], [])
        self.assertGreater(result["assets_reviewed"], 0)
        self.assertIs(self.session._report, original)
        self.assertEqual(self.session._report, self.review)
        self.assertFalse(result["migration_authorized"])
        self.assertFalse(result["budget_or_capacity_assessed"])
        self.assertEqual(result["automatic_actions"], [])
        export = self.session.export_pqc_migration_comparison
        first = export(self.a, self.b, **self.options)
        self.assertEqual(first, export(self.b, self.a, **self.options))
        self.assertEqual(json.loads(first), result)
        document = result["evidence"]
        self.assertEqual(result["evidence_context_sha256"],
                         sha256((json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n")
                                .encode("ascii")).hexdigest())

    def test_scopes_and_consent_rejected_before_review(self):
        with patch.object(self.session, "review_ssh") as review:
            self.b["tenant"] = "other"
            with self.assertRaises(ValueError):
                self.compare()
            self.b["tenant"] = "lab"
            self.b["inventory_sha256"] = "a" * 64
            with self.assertRaises(ValueError):
                self.compare()
            self.options["authorized"] = "yes"
            with self.assertRaises(PermissionError):
                self.compare()
        review.assert_not_called()

    def test_both_compare_once_with_same_evidence(self):
        r = ssh_records()
        self.options["ssh"] = tuple(r)
        with patch.object(self.session, "review_ssh", wraps=self.session.review_ssh) as review:
            output = self.compare()
        review.assert_called_once()
        self.assertTrue(output["evidence"]["provenance_by_asset"]["gateway"])

    def test_reject_inventory_replacement_during_evidence_read(self):
        def replace(*args, **kwargs):
            self.session._report = deepcopy(self.review)
            return dict(linked_contexts=[], unlinked_contexts=[])
        with patch.object(self.session, "review_ssh", side_effect=replace):
            with self.assertRaisesRegex(ValueError, "analysis changed"):
                self.compare()

    def test_declared_deltas_only_when_both_values_comparable(self):
        self.a["estimates"] = {"ca": est(cost_minor=0, currency="CAD", effort_hours=2),
                                "gateway": est(cost_minor=40, currency="USD"),
                                "storage": est(effort_hours=0)}
        self.b["estimates"] = {"ca": est(cost_minor=150, currency="CAD", effort_hours=0),
                                "gateway": est(cost_minor=50, currency="CAD"),
                                "storage": est(cost_minor=0, currency="CAD")}
        result = {r["asset"]: r for r in self.compare()["changed_assets"]}
        self.assertEqual(result["ca"]["candidate_minus_baseline"],
                         dict(declared_cost_minor=150, currency="CAD",
                              declared_effort_hours=-2, effective_deadline_seconds=None))
        for key in ("gateway", "storage"):
            self.assertIsNone(result[key]["candidate_minus_baseline"]["declared_cost_minor"])
            self.assertIsNone(result[key]["candidate_minus_baseline"]["declared_effort_hours"])
        self.assertEqual(result["storage"]["changes"]["cost_minor"], {"baseline": None, "candidate": 0})
        swapped = self.session.compare_pqc_migration(self.b, self.a, **self.options)
        r = next(x for x in swapped["changed_assets"] if x["asset"] == "ca")
        self.assertEqual(r["candidate_minus_baseline"]["declared_cost_minor"], -150)

    def test_inherited_deadline_delta_does_not_change_dependency_waves(self):
        self.a["estimates"]["legacy-vpn"] = est(deadline_utc="2026-12-14T07:01:00Z")
        self.b["estimates"]["legacy-vpn"] = est(deadline_utc=WHEN)
        result = self.compare()["changed_assets"]
        rows = {r["asset"]: r for r in result}
        self.assertEqual([rows[k]["review_wave"] for k in ("ca", "gateway", "legacy-vpn")], [0, 1, 2])
        for k in ("ca", "gateway", "legacy-vpn"):
            self.assertEqual(rows[k]["candidate_minus_baseline"]["effective_deadline_seconds"], -86400)
            self.assertEqual(rows[k]["changes"]["deadline_status"]["candidate"], "due")

    def test_declared_compatibility_changes_lab_only_decision(self):
        self.options["ssh"] = [item | {"asset": "ca"} for item in ssh_records()]
        self.b["estimates"]["ca"] = est(target="candidate-ca", compatibility="reported-compatible",
                                        cost_minor=0, currency="CAD", effort_hours=1)
        result = next(x for x in self.compare()["changed_assets"] if x["asset"] == "ca")
        self.assertEqual(result["changes"]["decision"]["candidate"], "lab-evaluation-only")
        self.assertIn("production-interop-not-verified", result["residual_risks"])
