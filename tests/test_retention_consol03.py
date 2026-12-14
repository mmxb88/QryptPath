from dataclasses import dataclass,replace
from pathlib import Path
import secrets
import tempfile
from types import SimpleNamespace
import unittest
from sqlcipher3 import dbapi2
from qryptpath.scan_history_ux04 import ScanSummaryReview, _ALL, SCHEMA

@dataclass(frozen=True)
class Grant:
    tenant:str="organization"
    role:str="admin"

class Review(ScanSummaryReview):
    def __init__(self,db):
        self.reader=SimpleNamespace()
        self.index=SimpleNamespace(db=db,attest_storage=lambda:True)
        self.grant=Grant()
        self.checks=0
        self.revoke=None
    def _check(self,grant):
        self.checks+=1
        if grant!=self.grant or self.checks==self.revoke:
            raise PermissionError("denied")

def inventory(count,unknown=False):
    return {"schema":SCHEMA,"coverage":[{"kind":k,"scope":s,"count":None if unknown else count,
                                         "status":"unknown" if unknown else "observed"} for k,s in sorted(_ALL)],
            "private":"MUST_NOT_BE_STORED"}

class RetentionNative(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.path=Path(td.name)/"summary.qpi"
        self.db=dbapi2.connect(str(self.path))
        self.addCleanup(self.db.close)
        self.db.execute('PRAGMA key="x\''+secrets.token_hex(32)+'\'"')
        self.db.execute("CREATE TABLE meta (name TEXT PRIMARY KEY,value TEXT NOT NULL)")
        self.db.execute("INSERT INTO meta VALUES ('tenant','organization')")
        self.db.commit()
        self.r=Review(self.db);self.g=self.r.grant
        self.r.initialize_scan_history(self.g,consent=True)
    def save(self,n,unknown=False):
        return self.r.save_scan_summary(self.g,inventory(n,unknown),consent=True)
    def test_default_two_and_explicit_expansion(self):
        for n in range(3): self.save(n)
        self.assertEqual([3,2],[x["sequence"] for x in self.r.scan_summary_history(self.g)["snapshots"]])
        self.r.set_scan_history_retention(self.g,5,consent=True)
        for n in range(6): z=self.save(n)
        self.assertEqual([9,8,7,6,5],[x["sequence"] for x in z["snapshots"]])
        self.assertTrue(all(row["status"]=="increased" for row in z["changes"]))
        self.assertNotIn(b"SQLite format 3",self.path.read_bytes()[:32])
        self.assertTrue(all("MUST_NOT_BE_STORED" not in row[0] for row in self.db.execute("SELECT coverage FROM ux04_scan_summary_v1")))
    def test_unknown_remains_unknown_and_no_deduction_by_asset(self):
        self.r.set_scan_history_retention(self.g,8,consent=True)
        self.save(3);self.save(4)
        result=self.save(5,True)
        self.assertEqual(3,len(result["snapshots"]))
        self.assertTrue(all(row["status"]=="unknown" and row["before"] is None and row["after"] is None
                            for row in result["changes"]))
    def test_downgrade_is_explicit_and_writer_only(self):
        self.r.set_scan_history_retention(self.g,4,consent=True)
        for i in range(5):self.save(i)
        with self.assertRaises(PermissionError):self.r.set_scan_history_retention(self.g,2,consent=False)
        self.r.grant=replace(self.g, role="reader")
        with self.assertRaises(PermissionError):self.r.set_scan_history_retention(self.r.grant,2,consent=True)
        self.r.grant=self.g
        self.assertEqual(4,self.r.scan_history_retention(self.g))
        self.r.set_scan_history_retention(self.g,2,consent=True)
        self.assertEqual([5,4],[x["sequence"] for x in self.r.scan_summary_history(self.g)["snapshots"]])
    def test_revocation_rolls_back_policy_and_pruning(self):
        self.r.set_scan_history_retention(self.g,4,consent=True)
        for i in range(5):self.save(i)
        self.r.revoke=self.r.checks+5
        with self.assertRaises(PermissionError):self.r.set_scan_history_retention(self.g,2,consent=True)
        self.assertEqual(4,self.r.scan_history_retention(self.g))
        self.assertEqual(4,len(self.r.scan_summary_history(self.g)["snapshots"]))
    def test_bounds_and_corruption(self):
        for n in (True,1,25):
            with self.assertRaises(ValueError):self.r.set_scan_history_retention(self.g,n,consent=True)
        self.db.execute("CREATE TABLE ux04_retention_v1 (fake TEXT)")
        self.db.commit()
        with self.assertRaises(ValueError):self.r.scan_summary_history(self.g)

if __name__=="__main__":unittest.main()
