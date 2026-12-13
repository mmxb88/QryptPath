"""Transaction/coverage tests using an in-memory SQLite double.

Production access goes solely through WindowsRevocableReview. This is not
native encryption, NTFS, DPAPI or real authentication qualification.
"""
from dataclasses import dataclass
import sqlite3
from types import SimpleNamespace
import unittest

from qryptpath.scan_history_ux04 import SCHEMA, ScanSummaryReview, _BASE, _ALL


@dataclass(frozen=True)
class Grant:
    tenant: str = "organization"
    revision: int = 1
    role: str = "admin"


class Boundary(ScanSummaryReview):
    def __init__(self):
        self.grant = Grant()
        self.check_count = 0
        self.revoke_at = None
        self.storage_checked = False
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE meta (name TEXT PRIMARY KEY, value TEXT)")
        db.execute("INSERT INTO meta VALUES ('tenant','organization')")
        db.commit()
        self.index = SimpleNamespace(db=db, attest_storage=self.attest)

    def attest(self):
        self.storage_checked = True
        return True

    def _check(self, grant):
        self.check_count += 1
        if self.check_count == self.revoke_at or grant != self.grant:
            raise PermissionError("grant closed")


def scan(count=2, *, extended=True):
    return {"schema": SCHEMA, "observations": [{"raw": "SECRET_NOT_FOR_STORAGE"}],
            "coverage": [dict(kind=kind, scope=scope, status="observed", count=count)
                         for kind, scope in sorted(_ALL if extended else _BASE)]}


class ScanSummaryContracts(unittest.TestCase):
    def setUp(self):
        self.review = Boundary()
        self.grant = self.review.grant
        self.db = self.review.index.db

    def tearDown(self):
        self.db.close()

    def init(self):
        self.review.initialize_scan_history(self.grant, consent=True)

    def save(self, inventory=None):
        return self.review.save_scan_summary(self.grant, inventory or scan(), consent=True)

    def history(self):
        return self.review.scan_summary_history(self.grant)

    def test_requires_separate_explicit_activation_even_when_history_read(self):
        self.assertEqual(self.history(), {"snapshots": [], "changes": []})
        with self.assertRaises(PermissionError):
            self.review.initialize_scan_history(self.grant, consent=1)
        with self.assertRaises(PermissionError):
            self.review.save_scan_summary(self.grant, scan(), consent=False)
        with self.assertRaises(PermissionError):
            self.save()
        self.assertEqual(self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall(), [('meta',)])
        self.init()
        self.init()
        self.assertEqual(self.history()["snapshots"], [])

    def test_database_contains_fixed_coverage_not_raw_input(self):
        self.init()
        obj = scan()
        obj["unused"] = object()
        result = self.save(obj)
        self.assertTrue(self.review.storage_checked)
        self.assertEqual(len(result["snapshots"]), 1)
        self.assertEqual(len(result["snapshots"][0]["coverage"]), 6)
        self.assertNotIn("SECRET_NOT_FOR_STORAGE", "\n".join(self.db.iterdump()))
        self.assertNotIn("observations", "\n".join(self.db.iterdump()))

    def test_retention_and_direction(self):
        self.init()
        for value in (3, 1, 2):
            self.save(scan(value))
        self.assertEqual(self.db.execute(
            "SELECT sequence FROM ux04_scan_summary_v1 ORDER BY sequence").fetchall(), [(2,), (3,)])
        value = self.history()
        self.assertEqual([s["sequence"] for s in value["snapshots"]], [3, 2])
        self.assertTrue(all(c["status"] == "increased" and c["before"] == 1 and c["after"] == 2
                            for c in value["changes"]))

    def test_coverage_drop_and_partial_data_never_mean_loss(self):
        self.init()
        self.save(scan(3))
        obj = scan(0, extended=False)
        first, second, _ = obj["coverage"]
        first.update(status="refused", count=0)
        second.update(status="unknown", count=1)
        value = self.save(obj)
        prior_missing_or_failed = set(_ALL - _BASE) | {
            (first["kind"],first["scope"]), (second["kind"],second["scope"])}
        for row in value["changes"]:
            if (row["kind"], row["scope"]) in prior_missing_or_failed:
                self.assertEqual((row["status"], row["before"], row["after"]),
                                 ("unknown", None, None))
            else:
                self.assertEqual((row["status"], row["before"], row["after"]),
                                 ("decreased", 3, 0))

    def test_refuses_unknown_scope_duplicate_bool_and_unbounded_count(self):
        self.init()
        for mutation in (dict(scope="data-leak"), dict(count=True), dict(count=65537),
                         dict(count=None), dict(identifier="data-leak")):
            obj = scan()
            obj["coverage"][0].update(mutation)
            with self.assertRaises(ValueError):
                self.save(obj)
        obj = scan()
        obj["coverage"][0] = obj["coverage"][1]
        with self.assertRaises(ValueError):
            self.save(obj)
        self.assertEqual(self.history()["snapshots"], [])

    def test_checks_grant_and_tenant_before_mutation_or_output(self):
        self.init()
        with self.assertRaises(PermissionError):
            self.review.save_scan_summary(Grant("other"), scan(), consent=True)
        self.db.execute("UPDATE meta SET value='other'")
        self.db.commit()
        with self.assertRaises(PermissionError):
            self.save()
        with self.assertRaises(PermissionError):
            self.history()
        self.assertEqual(self.db.execute("SELECT count(*) FROM ux04_scan_summary_v1").fetchone(), (0,))

    def test_revocation_before_commit_rolls_back_insert_and_prune(self):
        self.init()
        self.save(scan(1))
        self.save(scan(2))
        self.review.revoke_at = self.review.check_count + 6
        with self.assertRaises(PermissionError):
            self.save(scan(3))
        self.assertEqual([s["sequence"] for s in self.history()["snapshots"]], [2, 1])
        self.assertFalse(self.db.in_transaction)

    def test_revocation_after_commit_suppresses_result_not_commit(self):
        self.init()
        self.review.revoke_at = self.review.check_count + 7
        with self.assertRaises(PermissionError):
            self.save()
        self.assertEqual(self.db.execute("SELECT count(*) FROM ux04_scan_summary_v1").fetchone(), (1,))

    def test_reviewer_can_read_but_cannot_create_or_save(self):
        reviewer = Grant(role="reviewer")
        self.review.grant = reviewer
        with self.assertRaises(PermissionError):
            self.review.initialize_scan_history(reviewer, consent=True)
        self.assertEqual(self.review.scan_summary_history(reviewer)["snapshots"], [])
        self.review.grant = self.grant
        self.init()
        self.save()
        self.review.grant = reviewer
        with self.assertRaises(PermissionError):
            self.review.save_scan_summary(reviewer, scan(), consent=True)
        self.assertEqual(len(self.review.scan_summary_history(reviewer)["snapshots"]), 1)

    def test_incompatible_schema_and_noncanonical_payload_fail_closed(self):
        self.db.execute("CREATE TABLE ux04_scan_summary_v1 (value TEXT)")
        with self.assertRaises(ValueError):
            self.history()
        with self.assertRaises(ValueError):
            self.init()
        self.db.execute("DROP TABLE ux04_scan_summary_v1")
        self.init()
        self.save()
        self.db.execute("UPDATE ux04_scan_summary_v1 SET coverage=' '||coverage")
        self.db.commit()
        with self.assertRaises(ValueError):
            self.history()


if __name__ == "__main__":
    unittest.main()
