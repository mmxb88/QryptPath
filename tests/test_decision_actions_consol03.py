"""Scoped recommendation and action behavior; no attestation or production data."""
import unittest

from qryptpath.decision_actions_consol03 import PlanSession, Target, observation_actions
from qryptpath.desktop_review_04 import Grant

STAMP = "2026-12-13T20:00:00Z"
LATER = "2026-12-13T20:00:10Z"
EXP = "2026-12-13T20:01:00Z"
DIGEST = "a"*64

class FollowUpTests(unittest.TestCase):
    def setUp(self):
        self.grant = Grant("test-org", "admin", "scope-a")
        self.target = Target("test-fleet", "test-node", "service", "front")
        self.plan = PlanSession(lambda: self.grant)

    def register(self, recommendation="VERIFY_SERVICE", sources=(DIGEST,)):
        return self.plan.ensure(self.target, recommendation, "Reported only", 2, sources)

    def edit(self, row, *, deps=(), confirmed=True):
        return self.plan.update(row.id, owner="Operations", due="2026-12-20",
            priority=1, rationale="Investigate reported usage", depends_on=deps, confirmed=confirmed)

    def test_explicit_change_and_stable_scope(self):
        row = self.register()
        self.assertEqual(self.register().id, row.id)
        self.assertNotEqual(self.plan.ensure(Target("test-fleet", "test-node", "service", "back"),
                                            "VERIFY_SERVICE", "Reported only", 2).id, row.id)
        with self.assertRaises(PermissionError):
            self.edit(row, confirmed=False)
        edited = self.edit(row)
        self.assertEqual(edited.owner, "Operations")
        self.assertEqual(edited.due, "2026-12-20")
        self.assertEqual(self.register(), edited)
        self.assertEqual(self.plan.state(row.id, as_of=STAMP), "planned")
        self.plan.declare(row.id, at=STAMP, confirmed=True)
        self.assertEqual(self.plan.state(row.id, as_of=STAMP), "declared")
        with self.assertRaises(PermissionError):
            self.plan.verify(row.id, DIGEST, as_of=STAMP, confirmed=True)

    def test_changed_source_reopens_action(self):
        row = self.register()
        self.plan.declare(row.id, at=STAMP, confirmed=True)
        self.assertEqual(self.register(sources=("b"*64,)).id, row.id)
        self.assertEqual(self.plan.state(row.id, as_of=STAMP), "planned")

    def test_declared_dependent_is_not_verified_and_cycle_refused(self):
        a, b = self.register(), self.register("RECHECK")
        self.edit(a, deps=(b.id,))
        with self.assertRaises(ValueError):
            self.edit(b, deps=(a.id,))
        with self.assertRaises(ValueError):
            self.edit(b, deps=("b"*64,))
        self.plan.declare(a.id, at=STAMP, confirmed=True)
        self.assertEqual(self.plan.state(a.id, as_of=STAMP), "declared")

    def test_verifier_binding_and_expiry(self):
        def check(scope, row, digest, now):
            return dict(tenant=scope.tenant, action_id=row.id, revision=row.payload_hash(),
                        digest=digest, verified_at=STAMP, valid_until=EXP)
        self.plan = PlanSession(lambda: self.grant, verifier=check)
        a = self.register()
        self.plan.declare(a.id, at=STAMP, confirmed=True)
        self.plan.verify(a.id, DIGEST, as_of=LATER, confirmed=True)
        self.assertEqual(self.plan.state(a.id, as_of=LATER), "verified")
        self.assertEqual(self.plan.state(a.id, as_of=EXP), "declared")
        self.edit(a)
        self.assertEqual(self.plan.state(a.id, as_of=LATER), "planned")
        self.plan.declare(a.id, at=STAMP, confirmed=True)
        self.plan._verifier = lambda s,r,d,n: {**check(s,r,d,n), "tenant":"other"}
        with self.assertRaises(ValueError):
            self.plan.verify(a.id, DIGEST, as_of=LATER, confirmed=True)

    def test_auth_generation_change_hides_rows(self):
        row = self.register()
        previous = self.grant
        self.grant = Grant("test-org", "admin", "scope-b")
        with self.assertRaises(PermissionError):
            self.plan.get(row.id)
        self.grant = previous
        with self.assertRaises(PermissionError):
            self.plan.get(row.id)

    def test_reader_cannot_declare_or_edit(self):
        self.grant = Grant("test-org", "reviewer", "scope-a")
        self.plan = PlanSession(lambda: self.grant)
        row = self.register()
        with self.assertRaises(PermissionError):
            self.edit(row)
        with self.assertRaises(PermissionError):
            self.plan.declare(row.id, at=STAMP, confirmed=True)

    def test_targets_preserve_reported_basis(self):
        base=dict(fleet="test-fleet",machine="test-node")
        r=lambda kind,identity: [(x.kind,x.identity,code) for x,code,_ in
            observation_actions(dict(base,kind=kind,identity=identity))]
        self.assertEqual(r("component","package:name:x64"),[("machine","test-node","VERIFY_MACHINE")])
        self.assertEqual(r("tls-lab-report","front")[-1],("service","front","VERIFY_SERVICE"))
        self.assertEqual(r("mapping","daemon:ssl")[1:],[
            ("application","daemon","VERIFY_APPLICATION"),("dependency","daemon:ssl","VERIFY_DEPENDENCY")])


class EncryptedProjectionTests(unittest.TestCase):
    def test_select_through_production_backend_without_index_writes(self):
        try:
            from sqlcipher3 import dbapi2
        except ImportError:
            self.skipTest("native SQLCipher fixture unavailable")
        from qryptpath.decision_actions_consol03 import load_selected
        from qryptpath.desktop_cipher_backend_04 import CipherReviewBackend
        from qryptpath.desktop_review_04 import ReviewModel
        from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex
        from qryptpath.quality_index_03 import SCHEMA

        # In-memory fixture under the native engine; no claim about on-disk
        # encryption, Windows DPAPI, or genuine application attestation.
        index = object.__new__(EncryptedQualityIndex)
        index.tenant = "test-org"
        index.db = dbapi2.connect(":memory:")
        self.addCleanup(index.close)
        index.cipher_version = index.db.execute("PRAGMA cipher_version").fetchone()[0]
        self.assertTrue(index.cipher_version.startswith("4."))
        index.db.executescript(SCHEMA)
        with index.db:
            index._ingest("test-fleet","node-a",b"fixture-a",
                          [dict(kind="mapping", identity="daemon:ssl", detail={})])
            index._ingest("test-fleet","node-b",b"fixture-b",
                          [dict(kind="mapping", identity="daemon:ssl", detail={})])
        scope = Grant("test-org","admin","scope-a")
        backend = CipherReviewBackend(index,lambda:scope)
        review = ReviewModel(backend,backend.scope)
        plan = PlanSession(review._guard)
        hits = review.search("daemon:ssl", "mapping")
        self.assertEqual(len(hits),2)
        changes = index.db.total_changes
        first = load_selected(backend,scope,hits[0]["oid"],plan,"fr")
        second = load_selected(backend,scope,hits[1]["oid"],plan,"en")
        self.assertEqual({x.target.machine for x in first},{"node-a"})
        self.assertEqual({x.target.machine for x in second},{"node-b"})
        self.assertFalse({x.id for x in first}&{x.id for x in second})
        self.assertEqual([x.target.kind for x in first],["machine","application","dependency"])
        self.assertEqual(len(first[2].source_refs),1)
        self.assertNotEqual(first[2].source_refs,second[2].source_refs)
        self.assertEqual(load_selected(backend,scope,hits[0]["oid"],plan,"en"),first)
        plan.declare(first[2].id,at=STAMP,confirmed=True)
        self.assertEqual(index.db.total_changes,changes)
        self.assertEqual(plan.state(first[2].id,as_of=LATER),"declared")

if __name__ == "__main__":
    unittest.main()
