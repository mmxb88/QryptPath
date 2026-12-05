import secrets
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from qryptpath.msp_restore import inspect_snapshot, qualify_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from qryptpath.msp_audit import AuditedPortfolio
from test_msp_portfolio import document


class RestoreTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'live.db'; self.old=Path(tmp.name)/'old.db'
        self.key=secrets.token_bytes(32); self.clock=lambda:10**12
        self.p,keys,self.admin=SealedPortfolio.initialize(self.path,[('a','a','editor')],self.key,self.clock)
        self.token=self.p.login(keys['a']); self.p.put(self.token,'a',document('a'),0)
        shutil.copyfile(self.path,self.old)
        self.p.put(self.token,'a',document('a','ML-DSA-65'),1)
        self.expected=inspect_snapshot(self.path,self.key)

    def test_exact_snapshot_read_only(self):
        before=self.path.read_bytes()
        result=qualify_snapshot(self.path,self.key,self.expected)
        self.assertTrue(result['snapshot_integrity_verified'])
        self.assertFalse(result['restore_executed']); self.assertFalse(result['production_ready'])
        self.assertEqual(self.path.read_bytes(),before)

    def test_valid_old_snapshot_rejected(self):
        old=inspect_snapshot(self.old,self.key)
        self.assertLess(old['sequence'],self.expected['sequence'])
        with self.assertRaisesRegex(ValueError,'external checkpoint mismatch'):
            qualify_snapshot(self.old,self.key,self.expected)

    def test_tamper(self):
        with closing(sqlite3.connect(self.path)) as db:
            with db: db.execute("UPDATE grants SET role='viewer'")
        with self.assertRaisesRegex(ValueError,'integrity mismatch'):
            qualify_snapshot(self.path,self.key,self.expected)

    def test_wrong_key_and_instance(self):
        with self.assertRaises(ValueError): inspect_snapshot(self.path,secrets.token_bytes(32))
        other=self.path.with_name('other.db')
        SealedPortfolio.initialize(other,[('a','a','editor')],self.key,self.clock)
        with self.assertRaisesRegex(ValueError,'checkpoint mismatch'):
            qualify_snapshot(other,self.key,self.expected)

    def test_malformed_checkpoint(self):
        for expected in (None,{},dict(self.expected,sequence=True),dict(self.expected,extra=0)):
            with self.assertRaisesRegex(ValueError,'invalid external checkpoint'):
                qualify_snapshot(self.path,self.key,expected)

    def test_no_creation_or_legacy(self):
        missing=self.path.with_name('missing.db')
        with self.assertRaises(sqlite3.OperationalError): inspect_snapshot(missing,self.key)
        self.assertFalse(missing.exists())
        legacy=self.path.with_name('legacy.db')
        AuditedPortfolio.initialize(legacy,[('a','a','editor')],self.key,self.clock)
        with self.assertRaisesRegex(ValueError,'unsupported snapshot schema'):
            inspect_snapshot(legacy,self.key)
