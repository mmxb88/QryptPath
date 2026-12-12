import concurrent.futures
from contextlib import closing
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from cryptography.exceptions import InvalidTag
from qryptpath.offline_inventory_ledger_r3 import Ledger,StaleCollection

S="a"*64
K=b"k"*32
F="b"*64


def snap(*,complete=True,scope=S,fingerprint=F):
    return {"scope_id":scope,"evidence":{"complete":complete,"rows":[
        {"sha256":fingerprint,"status":"parsed" if complete else "unparsed"}]}}


class R3(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.p=Path(t.name)/"lab.sqlite"
        self.x=Ledger(self.p,K,authorized=True)
        self.x.initialize()

    def add(self,**kwargs):
        return self.x.publish(self.x.begin(kwargs.get("scope",S)),snap(**kwargs))

    def test_sql_metadata_and_fingerprints_not_plaintext(self):
        self.add()
        self.add(complete=False)
        raw=self.p.read_bytes()
        for needle in (F,S,"observed_utc","not_reobserved","issued"):
            self.assertNotIn(needle.encode(),raw)
        self.assertEqual(len(self.x.observe()["history"]),2)

    def test_old_late_and_partial_preserve_last_complete(self):
        self.add()
        a,b=self.x.begin(S),self.x.begin(S)
        self.x.publish(b,snap(complete=False))
        with self.assertRaises(StaleCollection):self.x.publish(a,snap(fingerprint="e"*64))
        self.assertEqual(self.x.observe()["heads"][S],1)

    def test_parallel_publish_same_ticket_only_one(self):
        t=self.x.begin(S)
        def launch(_):
            try:return self.x.publish(t,snap())["sequence"]
            except StaleCollection:return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as p:
            self.assertCountEqual(list(p.map(launch,range(2))),[1,None])

    def test_wrong_key_full_and_partial(self):
        t=self.x.begin(S)
        bad=Ledger(self.p,b"Z"*32,authorized=True)
        for full in (False,True):
            with self.assertRaises(InvalidTag):bad.publish(t,snap(complete=full))
        self.assertEqual(self.x.publish(t,snap())["sequence"],1)

    def test_locked_does_not_publish(self):
        self.add()
        t=self.x.begin(S)
        with closing(sqlite3.connect(self.p)) as con:
            con.execute("BEGIN IMMEDIATE")
            with self.assertRaises(sqlite3.OperationalError):
                Ledger(self.p,K,authorized=True,timeout=.05).publish(t,snap())
            con.rollback()
        self.assertEqual(self.x.observe()["heads"][S],1)

    def test_sql_invalid_and_cipher_mutation_refused(self):
        self.add()
        t=self.x.begin(S)
        with closing(sqlite3.connect(self.p)) as c,c:
            original=c.execute("SELECT payload FROM sealed").fetchone()[0]
            c.execute("UPDATE sealed SET payload=?",(original[:-1]+bytes([original[-1]^1]),))
        with self.assertRaises(InvalidTag):self.x.publish(t,snap(complete=False))
        other=self.p.with_name("invalid.sqlite")
        other.write_bytes(b"not SQLite"*100)
        with self.assertRaises(sqlite3.DatabaseError):
            Ledger(other,K,authorized=True).observe()

    def test_kill_actual_publish_before_seal_then_reopen(self):
        self.add()
        t=self.x.begin(S)
        line=("import os,sys;from qryptpath.offline_inventory_ledger_r3 import Ledger;"
              "x=Ledger(sys.argv[1],b'k'*32,authorized=True);"
              "x._seal=lambda s:os._exit(53);"
              "x.publish(sys.argv[2],{'scope_id':'a'*64,'evidence':{'complete':False,'rows':[]}})")
        r=subprocess.run([sys.executable,"-B","-c",line,str(self.p),t],timeout=12)
        self.assertEqual(r.returncode,53)
        self.assertEqual(Ledger(self.p,K,authorized=True).observe()["heads"][S],1)
        self.assertEqual(self.x.publish(t,snap())["sequence"],2)

    def test_sql_before_commit_process_exit(self):
        self.add()
        line=("import os,sqlite3,sys;c=sqlite3.connect(sys.argv[1]);"
              "c.execute('BEGIN IMMEDIATE');c.execute('UPDATE sealed SET payload=zeroblob(1500)');os._exit(54)")
        r=subprocess.run([sys.executable,"-B","-c",line,str(self.p)],timeout=12)
        self.assertEqual(r.returncode,54)
        self.assertEqual(self.x.observe()["heads"][S],1)

    def test_wrong_scope_refused_and_valid_new_scope_separate(self):
        self.add()
        t=self.x.begin(S)
        with self.assertRaises(StaleCollection):self.x.publish(t,snap(scope="c"*64))
        result=self.add(scope="c"*64)
        self.assertIsNone(result["not_reobserved"])
        self.assertEqual(len(self.x.observe()["heads"]),2)

    def test_restart_preserves_order_but_trusted_old_backup_is_a_limit(self):
        self.add()
        saved=self.p.with_name("old.sqlite")
        shutil.copyfile(self.p,saved)
        self.add()
        self.assertEqual(Ledger(self.p,K,authorized=True).observe()["issued"],2)
        shutil.copyfile(saved,self.p)
        # Deliberately characterize absence of an independent anti-rollback witness.
        self.assertEqual(Ledger(self.p,K,authorized=True).observe()["issued"],1)

    def test_many_abandoned_attempts_bounded_and_new_inventory_succeeds(self):
        early=self.x.begin(S)
        for _ in range(34):self.x.begin(S)
        with self.assertRaises(StaleCollection):self.x.publish(early,snap())
        self.assertEqual(self.add()["sequence"],36)


if __name__=="__main__":unittest.main()
