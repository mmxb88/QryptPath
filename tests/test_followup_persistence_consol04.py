import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qryptpath.decision_actions_consol03 import load_selected
from qryptpath.desktop_cipher_backend_04 import CipherReviewBackend
from qryptpath.desktop_review_04 import Grant,ReviewModel
from qryptpath.followup_persistence_consol04 import EncryptedPlanSession,TABLE
from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex

TIME="2026-12-01T00:00:00Z"

class NativeFollowup(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"index.qpi"
        self.key=bytes(range(32))
        self.grant=Grant("test-org","admin","first")
        self.index=self.open_index(True)
        self.index._ingest("test-fleet","node-a",b"fixture",
                           [dict(kind="mapping",identity="daemon:ssl",detail={})])
        self.index.db.commit()
        self.bind()
    def open_index(self,create=False):
        x=EncryptedQualityIndex(self.path,"test-org",key=self.key,create=create,authorized=True)
        self.addCleanup(x.close)
        return x
    def bind(self):
        self.backend=CipherReviewBackend(self.index,lambda:self.grant)
        self.review=ReviewModel(self.backend,self.backend.scope)
    def plan(self):
        return EncryptedPlanSession(self.backend,self.review._guard)
    def choose(self,plan):
        row=self.review.search("daemon:ssl","mapping")[0]
        return load_selected(self.backend,self.grant,row["oid"],plan,"fr")
    def edit(self,plan,row,dep):
        return plan.update(row.id,owner="SYNTHETIC_OP",due="2027-01-01",priority=1,
                           rationale="fixture rationale",depends_on=(dep.id,),confirmed=True)
    def test_native_reopen_and_no_plaintext(self):
        p=self.plan()
        rows=self.choose(p)
        self.assertIsNone(p._read(self.index.db,self.grant.tenant))
        self.edit(p,rows[-1],rows[0])
        p.declare(rows[-1].id,at=TIME,confirmed=True)
        self.index.close()
        self.assertNotIn(b"SYNTHETIC_OP",self.path.read_bytes())
        with sqlite3.connect(self.path) as plain:
            with self.assertRaises(sqlite3.DatabaseError):
                plain.execute("SELECT name FROM sqlite_master").fetchall()
        self.index=self.open_index()
        self.grant=Grant("test-org","admin","after-restart")
        self.bind()
        p=self.plan()
        latest=p.get(rows[-1].id)
        self.assertEqual((latest.owner,latest.due,latest.priority,latest.rationale,latest.depends_on,latest.source_refs),
            ("SYNTHETIC_OP","2027-01-01",1,"fixture rationale",(rows[0].id,),rows[-1].source_refs))
        self.assertEqual(p.state(latest.id,as_of=TIME),"declared")
        with self.assertRaises(PermissionError):
            p.verify(latest.id,"1"*64,as_of=TIME,confirmed=True)
    def test_stale_second_session_cannot_clobber(self):
        p,q=self.plan(),self.plan()
        r,s=self.choose(p),self.choose(q)
        self.edit(p,r[-1],r[0])
        with self.assertRaises(ValueError):
            q.declare(s[-1].id,at=TIME,confirmed=True)
        self.assertIsNone(q.get(s[-1].id).declared_at)
        self.assertEqual(self.plan().get(r[-1].id).owner,"SYNTHETIC_OP")
    def test_revocation_before_commit_rolls_back(self):
        p=self.plan()
        rows=self.choose(p)
        bound=p._bound
        calls=0
        def simulated(admin=False):
            nonlocal calls
            calls+=1
            if calls==2:self.grant=Grant("test-org","admin","revoked")
            return bound(admin)
        with patch.object(p,"_bound",side_effect=simulated):
            with self.assertRaises(PermissionError):self.edit(p,rows[-1],rows[0])
        self.assertFalse(self.index.db.in_transaction)
        self.assertIsNone(self.index.db.execute("SELECT 1 FROM sqlite_master WHERE name=?",(TABLE,)).fetchone())
    def test_wrong_tenant_and_reviewer_refused(self):
        self.grant=Grant("test-org","reviewer","review")
        self.bind()
        p=self.plan()
        rows=self.choose(p)
        with self.assertRaises(PermissionError):self.edit(p,rows[-1],rows[0])
        self.grant=Grant("other-org","admin","new")
        with self.assertRaises(PermissionError):self.plan()

