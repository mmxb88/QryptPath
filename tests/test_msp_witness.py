import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from qryptpath.msp_restore import inspect_snapshot, qualify_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from qryptpath.msp_witness import Witness
from test_msp_portfolio import document


class WitnessTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.old=self.path.with_name('old.db'); self.wpath=self.path.with_name('witness.db')
        self.key=secrets.token_bytes(32); self.clock=lambda:10**12
        self.p,keys,_=SealedPortfolio.initialize(self.path,[('a','a','editor')],self.key,self.clock)
        self.token=self.p.login(keys['a']); self.p.put(self.token,'a',document('a'),0)
        shutil.copyfile(self.path,self.old)
        self.w=Witness.initialize(self.wpath,self.old,self.key); self.anchor=self.w.read()
        self.p.put(self.token,'a',document('a','ML-DSA-65'),1)

    def test_advance_and_reopen(self):
        new=self.w.advance(self.path,self.key,self.anchor)
        self.assertEqual(new,inspect_snapshot(self.path,self.key))
        self.assertEqual(Witness(self.wpath).read(),new)
        self.assertEqual(self.w.advance(self.path,self.key,new),new)
        self.assertTrue(qualify_snapshot(self.path,self.key,new)['snapshot_integrity_verified'])

    def test_rollback_and_fork(self):
        branch=SealedPortfolio(self.old,self.key,self.clock)
        branch.read(self.token,'a'); branch.read(self.token,'a')
        new=self.w.advance(self.path,self.key,self.anchor)
        self.assertGreater(inspect_snapshot(self.old,self.key)['sequence'],new['sequence'])
        with self.assertRaisesRegex(ValueError,'not descended'): self.w.advance(self.old,self.key,new)
        self.assertEqual(self.w.read(),new)

    def test_stale_and_wrong_key(self):
        new=self.w.advance(self.path,self.key,self.anchor)
        with self.assertRaisesRegex(ValueError,'revision conflict'): self.w.advance(self.path,self.key,self.anchor)
        with self.assertRaises(ValueError): self.w.advance(self.path,secrets.token_bytes(32),new)
        with self.assertRaisesRegex(ValueError,'not descended'): self.w.advance(self.old,self.key,new)
        self.assertEqual(self.w.read(),new)

    def test_concurrent_cas(self):
        def attempt(_):
            try: Witness(self.wpath).advance(self.path,self.key,self.anchor); return True
            except ValueError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1)
        self.assertEqual(self.w.read(),inspect_snapshot(self.path,self.key))

    def test_missing_and_invalid(self):
        missing=self.path.with_name('missing.db')
        with self.assertRaises(sqlite3.OperationalError): Witness(missing)
        self.assertFalse(missing.exists())
        with self.assertRaises(FileExistsError): Witness.initialize(self.wpath,self.path,self.key)
        with self.assertRaises(ValueError): self.w.advance(self.path,self.key,dict(self.anchor,sequence=True))
        with self.assertRaisesRegex(ValueError,'snapshot is witness'): self.w.advance(self.wpath,self.key,self.anchor)
        self.assertEqual(self.w.read(),self.anchor)

    def test_interrupted_transaction(self):
        code="import sqlite3,sys,os; d=sqlite3.connect(sys.argv[1]); d.execute('BEGIN IMMEDIATE'); d.execute(\"UPDATE checkpoint SET payload='{}'\"); os._exit(73)"
        p=subprocess.run([sys.executable,'-c',code,str(self.wpath)],timeout=10)
        self.assertEqual(p.returncode,73)
        self.assertEqual(Witness(self.wpath).read(),self.anchor)
        self.assertEqual(self.w.advance(self.path,self.key,self.anchor),inspect_snapshot(self.path,self.key))
