"""Actual native SWTPM and ML-DSA-65; disposable lab, no hardware."""
import shutil
import sqlite3
import unittest
from unittest.mock import patch
import tpm_recoverable_nv_lab as fixture
from anchored_freshness import AnchoredReader
from external_freshness import Checkpoint
from persistent_freshness import Authority
from pq_freshness import Challenge, respond, _run

I,A,B=fixture.I,fixture.A,fixture.B
C='5'*64

class Lab(unittest.TestCase):
    start=fixture.Lab.start
    stop=fixture.Lab.stop
    command=fixture.Lab.command

    def setUp(self):
        fixture.Lab.setUp(self)
        self.old=Checkpoint(I,0,A)
        self.new=Checkpoint(I,1,B)
        self.store=Authority.provision(self.base/'authority.db',self.old)
        self.reader=AnchoredReader(self.store,self.anchor)
        self.private=self.base/'freshness.pem'
        _run('genpkey','-algorithm','ML-DSA-65','-out',str(self.private))
        self.pub=_run('pkey','-in',str(self.private),'-pubout','-outform','DER')

    def commit(self):
        # Separate trusted lab steps, not an atomic cross-store transaction.
        self.anchor.advance(I,(0,A),B)
        self.store.advance(self.old,self.new)

    def answer(self,c):
        return respond(self.private,self.pub,c.nonce,I,self.reader.read_latest)

    def test_signed_match_no_nv_write(self):
        self.commit()
        head=self.nv.read()
        c=Challenge(self.pub,self.new)
        with patch.object(self.nv,'extend',side_effect=AssertionError('read must never extend')):
            self.assertEqual(c.verify(self.answer(c)),self.new)
        self.assertEqual(self.nv.read(),head)

    def test_local_rollback(self):
        self.commit()
        c=Challenge(self.pub,self.old)
        with self.assertRaises(PermissionError): c.verify(self.answer(c))

    def test_sqlite_rollback(self):
        saved=self.base/'saved.db'
        shutil.copyfile(self.store.path,saved)
        self.commit()
        shutil.copyfile(saved,self.store.path)
        c=Challenge(self.pub,self.old)
        with self.assertRaises(PermissionError): self.answer(c)

    def test_same_head_modified_history(self):
        self.commit()
        with sqlite3.connect(self.store.path) as db:
            db.execute('UPDATE history SET digest=? WHERE sequence=0',(C,))
        c=Challenge(self.pub,self.new)
        with self.assertRaises(PermissionError): self.answer(c)

    def test_history_rollback(self):
        saved=self.anchor.path.read_bytes()
        self.commit()
        self.anchor.path.write_bytes(saved)
        c=Challenge(self.pub,self.old)
        with self.assertRaises(PermissionError): self.answer(c)

    def test_nv_ahead(self):
        self.anchor.advance(I,(0,A),B)
        with self.assertRaises(PermissionError): self.answer(Challenge(self.pub,self.old))

    def test_sqlite_ahead(self):
        self.store.advance(self.old,self.new)
        with self.assertRaises(PermissionError): self.answer(Challenge(self.pub,self.new))

    def test_pending_intent(self):
        with patch.object(self.anchor,'write',side_effect=OSError('injected interruption')):
            with self.assertRaises(OSError): self.anchor.advance(I,(0,A),B)
        self.assertTrue(self.anchor.intent.exists())
        with self.assertRaises(PermissionError): self.answer(Challenge(self.pub,self.old))

    def test_restart(self):
        self.commit()
        self.stop(); self.start()
        reopened=Authority(self.store.path,I)
        self.reader=AnchoredReader(reopened,self.anchor)
        c=Challenge(self.pub,self.new)
        self.assertEqual(c.verify(self.answer(c)),self.new)

    def test_wrong_identity(self):
        with self.assertRaises(PermissionError): self.reader.read_latest(C)

    def test_missing_database(self):
        self.store.path.unlink()
        with self.assertRaises(PermissionError): self.answer(Challenge(self.pub,self.old))
        self.assertFalse(self.store.path.exists())

    def test_simulator_unavailable(self):
        self.stop()
        with self.assertRaises((PermissionError,OSError)): self.answer(Challenge(self.pub,self.old))

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==12
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=12 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
