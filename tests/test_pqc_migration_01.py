"""Native-Python offline cross-evidence migration planning tests."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from qryptpath.offline_planner import PlanningSession, TEMPLATE
from test_adcs_evidence_01 import T1
from test_pki_evidence_01 import cert, FP
from test_ssh_evidence_v1 import records as ssh_records
from test_tls_evidence_v2 import sample as tls_records


WHEN = "2026-12-13T07:01:00Z"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def est(**options):
    return dict(target=None, compatibility="unknown", deadline_utc=None, effort_hours=None,
                cost_minor=None, currency=None) | options


def rows(result):
    return {r["asset"]: r for wave in result["waves"] for r in wave}


class Migration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "fictional.csv"
        self.path.write_text(TEMPLATE, encoding="utf8")
        self.session = PlanningSession()
        self.plan = self.session.analyze(self.path, (1, 5), "lab", authorized=True)
        self.assumptions = dict(tenant="lab", inventory_sha256=self.plan["source_sha256"], estimates={})

    def review(self, **options):
        return self.session.plan_pqc_migration(self.assumptions,
                    **(dict(as_of=WHEN, max_age_seconds=60, authorized=True) | options))

    def pki(self):
        raw = json.dumps(dict(schema="qryptpath-windows-pki-1", location="CurrentUser", store="Root",
                              rows=[cert(FP[0], until="2026-12-01T00:00:00Z", ca=True)], total=1)).encode()
        scope = dict(tenant="lab", inventory_sha256=self.plan["source_sha256"],
                     snapshot_sha256=digest(raw),
                     bindings=[dict(asset="ca", sha256=FP[0], issuer_asset=None)])
        return raw, scope

    def adcs(self):
        raw = json.dumps(dict(schema="qryptpath-adcs-1", tenant="lab", forest="forest-lab",
                              templates=[T1], authorities=[dict(id="ca1", kind="enterprise",
                                                                 templates=[T1])])).encode()
        scope = dict(tenant="lab", forest="forest-lab", inventory_sha256=self.plan["source_sha256"],
                     publications_sha256=digest(raw), policies_sha256=None, source="fixture",
                     observed_at="2026-12-13T07:00:00Z", authorities={"ca1": "ca"},
                     templates={T1: "gateway"})
        return raw, None, scope

    def test_four_scoped_families_and_no_plan_mutation(self):
        result = self.review(tls=tls_records(), ssh=ssh_records(), pki=self.pki(), adcs=self.adcs())
        mapping = rows(result)
        self.assertEqual({p["source"] for p in mapping["gateway"]["provenance"]},
                         {"tls-group", "ssh-kex", "adcs-publications"})
        self.assertIn("pki-metadata", {p["source"] for p in mapping["ca"]["provenance"]})
        self.assertIn("inspect-certificate-validity", mapping["ca"]["next_checks"])
        self.assertIn("ca", mapping["gateway"]["dependency_blockers"])
        self.assertEqual(mapping["gateway"]["depends_on"], ["ca"])
        self.assertEqual(self.session._report, self.plan)
        self.assertFalse(result["migration_authorized"])
        self.assertEqual(result["automatic_actions"], [])
        self.assertNotIn('"extract"', json.dumps(result))

    def test_deadline_inheritance_and_dependency_first(self):
        self.assumptions["estimates"]["legacy-vpn"] = est(deadline_utc=WHEN)
        result = self.review()
        order = [[r["asset"] for r in w] for w in result["waves"]]
        self.assertEqual(order[0][0], "ca")
        self.assertEqual(order[1], ["gateway"])
        self.assertEqual(order[2], ["legacy-vpn"])
        self.assertEqual(rows(result)["ca"]["earliest_own_or_dependent_deadline_utc"], WHEN)
        self.assertEqual(rows(result)["ca"]["deadline_status"], "due")
        self.assertIsNone(rows(result)["ca"]["deadline_utc"])

    def test_cost_unknown_not_zero_and_incompatible_is_held(self):
        self.assumptions["estimates"]["ca"] = est(target="lab-ca", compatibility="known-incompatible",
                                                 currency="CAD", cost_minor=0, effort_hours=0)
        result = rows(self.review())
        self.assertEqual((result["ca"]["cost_minor"], result["ca"]["effort_hours"]), (0, 0))
        self.assertIsNone(result["storage"]["cost_minor"])
        self.assertIn("resolve-reported-incompatibility", result["ca"]["next_checks"])
        self.assertEqual(result["ca"]["decision"], "held-for-review")
        self.assertFalse(result["ca"]["compatibility_verified"])

    def test_coherent_estimate_can_only_recommend_lab(self):
        self.assumptions["estimates"]["ca"] = est(target="lab-target", compatibility="reported-compatible",
                                                 currency="CAD", cost_minor=16000, effort_hours=3)
        rows_on_ca = [r | {"asset": "ca"} for r in ssh_records()]
        candidate = rows(self.review(ssh=rows_on_ca))["ca"]
        self.assertEqual(candidate["decision"], "lab-evaluation-only")
        self.assertFalse(candidate["compatibility_verified"])
        self.assertIn("production-interop-not-verified", candidate["residual_risks"])

    def test_conflicting_or_stale_report_is_not_ready(self):
        tls = tls_records()
        tls.append(dict(tls[-1], extract="X25519"))
        self.assertIn("resolve-incomplete-or-conflicting-evidence",
                      rows(self.review(tls=tls))["gateway"]["next_checks"])
        old = [r | {"observed_at": "2026-12-11T07:00:00Z"} for r in ssh_records()]
        self.assertIn("resolve-incomplete-or-conflicting-evidence",
                      rows(self.review(ssh=old))["gateway"]["next_checks"])

    def test_cross_tenant_evidence_and_scope_rejected(self):
        with self.assertRaises(ValueError):
            self.review(tls=[tls_records()[0] | {"tenant": "other"}])
        self.assumptions["inventory_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "scope mismatch"):
            self.review()

    def test_adcs_mismatch_does_not_rewrite_precedence(self):
        pubs, policies, scope = self.adcs()
        scope = scope | {"authorities": {"ca1": "gateway"}, "templates": {T1: "ca"}}
        result = rows(self.review(adcs=(pubs, policies, scope)))
        self.assertIn("resolve-incomplete-or-conflicting-evidence", result["ca"]["next_checks"])
        self.assertEqual(result["ca"]["depends_on"], [])
        self.assertEqual(result["gateway"]["depends_on"], ["ca"])

    def test_unlinked_claims_not_used(self):
        self.assertEqual(self.review(ssh=[ssh_records()[0] | {"asset": "outside"}])["coverage"]["ssh"],
                         {"linked_contexts": 0, "unlinked_contexts": 1})

    def test_invalid_estimates_refused(self):
        for opts in ({"cost_minor": 20}, {"cost_minor": True, "currency": "CAD"},
                     {"effort_hours": -1}, {"compatibility": "reported-compatible"},
                     {"deadline_utc": "2027-01-01"}):
            self.assumptions["estimates"]["ca"] = est(**opts)
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                self.review()

    def test_deterministic_scoped_output(self):
        a = self.review(tls=tls_records(), ssh=ssh_records())
        b = self.review(tls=tls_records()[::-1], ssh=ssh_records()[::-1])
        self.assertEqual(a, b)

    def test_explicit_consent_and_fresh_session(self):
        with self.assertRaises(PermissionError):
            self.review(authorized=False)
        self.session.clear()
        with self.assertRaises(ValueError):
            self.review()
