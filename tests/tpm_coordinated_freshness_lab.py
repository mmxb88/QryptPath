"""Actual native SWTPM; fault injection, not physical power loss."""
import secrets
import sqlite3
import unittest
from unittest.mock import patch
import tpm_anchored_freshness_lab as fixture
from coordinated_freshness import CoordinatedAuthority
from external_freshness import Checkpoint
from pq_freshness import Challenge

I,A,B=fixture.I,fixture.A,fixture.B
C='5'*64

class Lab(unittest.TestCase):
    start=fixture.Lab.start
    stop=fixture.Lab.stop
    command=fixture.Lab.command

    def setUp(self):
        fixture.Lab.setUp(self)
        self.key=secrets.token_bytes(32)
        self.reader=CoordinatedAuthority(self.store,self.anchor,journal_key=self.key)

    def recover(self,expected=None):
        with patch.object(self.nv,'extend',side_effect=AssertionError('recovery cannot extend')):
            return self.reader.recover(expected=expected or self.old)

    def interrupt(self,object_,method):
        with patch.object(object_,method,side_effect=OSError('injected interruption')):
            with self.assertRaises(OSError): self.reader.advance(self.old,self.new)
        self.assertTrue(self.reader.intent.exists())
        with self.assertRaises(PermissionError): self.reader.read_latest(I)

    def test_success(self):
        self.assertEqual(self.reader.advance(self.old,self.new),self.new)
        self.assertEqual(self.reader.read_latest(I),self.new)
        c=Challenge(self.pub,self.new)
        self.assertEqual(c.verify(fixture.Lab.answer(self,c)),self.new)

    def test_before_inner_prepare(self):
        self.interrupt(self.anchor,'advance')
        self.assertEqual(self.recover(),('not_committed',self.old))

    def test_before_extend(self):
        self.interrupt(self.nv,'extend')
        self.assertEqual(self.recover(),('not_committed',self.old))

    def test_after_extend(self):
        self.interrupt(self.anchor,'write')
        self.stop(); self.start()
        self.assertEqual(self.recover(),('committed',self.new))

    def test_after_inner_commit(self):
        self.interrupt(self.reader,'_insert')
        self.assertEqual(self.recover(),('committed',self.new))

    def test_after_sql_commit(self):
        self.interrupt(self.reader,'_clear')
        self.assertEqual(self.recover(),('committed',self.new))

    def test_wrong_predecessor(self):
        self.interrupt(self.anchor,'advance')
        with self.assertRaises(PermissionError): self.recover(Checkpoint(I,0,C))
        self.assertTrue(self.reader.intent.exists())

    def test_tampered_intent(self):
        self.interrupt(self.anchor,'advance')
        p=self.reader.intent
        p.write_bytes(p.read_bytes().replace(B.encode(),C.encode()))
        with self.assertRaises(PermissionError): self.recover()
        self.assertTrue(p.exists())

    def test_sqlite_ahead(self):
        self.interrupt(self.nv,'extend')
        self.store.advance(self.old,self.new)
        with self.assertRaises(PermissionError): self.recover()
        self.assertTrue(self.anchor.intent.exists())

    def test_recovery_interrupted(self):
        self.interrupt(self.anchor,'write')
        with patch.object(self.reader,'_insert',side_effect=OSError('recovery interrupted')):
            with self.assertRaises(OSError): self.recover()
        self.assertEqual(self.recover(),('committed',self.new))

    def test_missing_intent(self):
        self.interrupt(self.reader,'_insert')
        self.reader.intent.unlink()
        with self.assertRaises(OSError): self.recover()
        with self.assertRaises(PermissionError): self.reader.read_latest(I)

    def test_stale_writer(self):
        self.reader.advance(self.old,self.new)
        with self.assertRaises(PermissionError): self.reader.advance(self.old,Checkpoint(I,1,C))
        self.assertEqual(self.reader.read_latest(I),self.new)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==12
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=12 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
