from pathlib import Path
import secrets
import tempfile
from types import SimpleNamespace
import unittest
from sqlcipher3 import dbapi2
from qryptpath.asset_history_consol04 import AssetHistoryReview
from qryptpath.scan_history_ux04 import ScanSummaryReview
from qryptpath.desktop_review_04 import Grant
from qryptpath.quality_index_03 import SCHEMA

class Review(AssetHistoryReview,ScanSummaryReview):
    def __init__(self,db,g):
        self.g=g
        self.index=SimpleNamespace(db=db,attest_storage=lambda: True)
        self.revoked=False
        self.mutate_guard=False
    def _check(self,grant):
        if self.revoked or grant!=self.g:
            raise PermissionError("revoked")
        if self.mutate_guard and self.index.db.execute(
            "SELECT 1 FROM sqlite_schema WHERE name='consol04_asset_snapshots'").fetchone():
            raise PermissionError("revoked-before-commit")

class EncryptedAssetHistory(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.p=Path(td.name)/"fixture.qpi"
        self.db=dbapi2.connect(str(self.p))
        self.addCleanup(self.db.close)
        self.db.execute('PRAGMA key="x\''+secrets.token_hex(32)+'\'"')
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT INTO meta VALUES ('tenant','org')")
        self.db.commit()
        self.g=Grant("org","admin","fresh")
        self.r=Review(self.db,self.g)
        self.r.initialize_scan_history(self.g,consent=True)
    def add(self,oid=1,machine="machine",ref="a",fact="fixture-only"):
        evidence=ref*64
        self.db.execute("INSERT OR IGNORE INTO source VALUES (?,x'01',1)",(evidence,))
        self.db.execute("INSERT INTO observation VALUES (?,'fleet',?,'component','fake-shared',NULL,NULL,?)",
                        (oid,machine,fact))
        self.db.execute("INSERT INTO provenance VALUES (?,?)",(oid,evidence))
        self.db.commit()
    def snap(self,m="machine"):
        return self.r.save_asset_snapshot(self.g,"fleet",m,consent=True)
    def read(self,m="machine"):
        return self.r.read_asset_history(self.g,"fleet",m)
    def test_encrypted_path_exact_scope_and_new_observation(self):
        self.snap()
        self.add()
        x=self.snap()
        self.assertEqual("newly_observed",x["changes"][0]["state"])
        self.add(2,"other","b")
        self.snap("other")
        self.db.execute("UPDATE observation SET detail='new-fact' WHERE oid=2")
        self.db.commit()
        y=self.snap("other")
        self.assertNotEqual(x["changes"][0]["asset_id"],y["changes"][0]["asset_id"])
        self.assertEqual("confirmed_change",y["changes"][0]["state"])
        self.assertFalse(self.p.read_bytes().startswith(b"SQLite format 3"))
        self.assertNotIn(b"fixture-only",self.p.read_bytes())
    def test_absence_is_unknown_not_a_confirmed_deletion(self):
        self.add()
        self.snap()
        self.db.execute("DELETE FROM provenance")
        self.db.execute("DELETE FROM observation")
        self.db.commit()
        x=self.snap()["changes"][0]
        self.assertEqual(("unknown",[]),(x["state"],x["after_evidence"]))
    def test_distinguishes_changed_facts_and_provenance(self):
        self.add();self.snap()
        self.db.execute("UPDATE observation SET detail='new-fact' WHERE oid=1")
        self.db.commit()
        a=self.snap()["changes"][0]
        self.db.execute("INSERT INTO source VALUES (?,x'02',1)",("b"*64,))
        self.db.execute("UPDATE provenance SET digest=? WHERE oid=1",("b"*64,))
        self.db.commit()
        b=self.snap()["changes"][0]
        self.assertEqual((a["state"],b["state"]),("confirmed_change","provenance_changed"))
        self.assertEqual(a["asset_id"],b["asset_id"])
    def test_retention_applies_to_all_asset_scopes(self):
        self.r.set_scan_history_retention(self.g,5,consent=True)
        for _ in range(6):self.snap();self.snap("other")
        self.assertEqual(5,len(self.read()["snapshots"]))
        self.r.set_scan_history_retention(self.g,2,consent=True)
        self.assertEqual([6,5],[v["sequence"] for v in self.read("other")["snapshots"]])
        self.assertEqual(2,len(self.read()["snapshots"]))
    def test_revocation_rolls_back_pending_write_and_reader_cannot_save(self):
        with self.assertRaises(PermissionError):
            self.r.save_asset_snapshot(self.g,"fleet","machine",consent=False)
        self.r.mutate_guard=True
        with self.assertRaises(PermissionError):self.snap()
        self.r.mutate_guard=False
        self.assertFalse(self.read()["snapshots"])
        self.r.g=self.g=Grant("org","reviewer","fresh")
        with self.assertRaises(PermissionError):self.snap()
        self.assertFalse(self.read()["snapshots"])
    def test_out_of_bound_is_not_a_truncated_success(self):
        evidence="a"*64
        self.db.execute("INSERT INTO source VALUES (?,x'01',1)",(evidence,))
        self.db.executemany("INSERT INTO observation VALUES (?,'fleet','machine','component',?,NULL,NULL,'{}')",
                            ((i,f"fixed-fixture-{i}") for i in range(1,514)))
        self.db.executemany("INSERT INTO provenance VALUES (?,?)",((i,evidence) for i in range(1,514)))
        self.db.commit()
        with self.assertRaises(ValueError):self.snap()
        self.assertFalse(self.read()["snapshots"])

if __name__=="__main__": unittest.main()
