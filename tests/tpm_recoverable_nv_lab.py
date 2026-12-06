"""Real SWTPM operations; injected failures, not physical power loss."""
import secrets
import unittest
from unittest.mock import patch
import tpm_protected_nv_lab as fixture
from tpm_native_nv import NativeNV
from tpm_recoverable_nv import RecoverableAnchor

I,A,B=fixture.I,fixture.A,fixture.B
C='5'*64

class Lab(unittest.TestCase):
    start=fixture.Lab.start
    stop=fixture.Lab.stop
    command=fixture.Lab.command

    def setUp(self):
        fixture.Lab.setUp(self)
        self.key=secrets.token_bytes(32)
        self.nv=NativeNV(self.sock,self.index)
        self.anchor=RecoverableAnchor(self.base/'recover.json',I,self.nv,journal_key=self.key)
        self.anchor.initialize(A,owner_secret=self.owner)

    def reopen(self,key=None):
        self.stop(); self.start()
        return RecoverableAnchor(self.anchor.path,I,NativeNV(self.sock,self.index),
                                 journal_key=self.key if key is None else key)

    def interrupt(self,stage='write'):
        with patch.object(self.anchor if stage!='extend' else self.nv,stage,
                          side_effect=OSError('injected interruption')):
            with self.assertRaises(OSError): self.anchor.advance(I,(0,A),B)
        self.assertTrue(self.anchor.intent.exists())

    def recover(self,a):
        with patch.object(a.nv,'extend',side_effect=AssertionError('recovery must never extend')):
            return a.recover(I,expected=(0,A))

    def test_success(self):
        self.assertEqual(self.anchor.advance(I,(0,A),B),(1,B))
        self.assertFalse(self.anchor.intent.exists())
        self.assertEqual(self.reopen().read(I),(1,B))

    def test_before_extend(self):
        head=self.nv.read(); self.interrupt('extend')
        a=self.reopen()
        with self.assertRaises(PermissionError): a.read(I)
        with self.assertRaises(PermissionError): a.advance(I,(0,A),C)
        self.assertEqual(self.recover(a),('not_committed',(0,A)))
        self.assertEqual(a.nv.read(),head)
        self.assertEqual(a.read(I),(0,A))

    def test_after_actual_extend(self):
        head=self.nv.read(); self.interrupt()
        self.assertNotEqual(self.nv.read(),head)
        a=self.reopen(); committed=a.nv.read()
        self.assertEqual(self.recover(a),('committed',(1,B)))
        self.assertEqual(a.nv.read(),committed)
        self.assertEqual(a.read(I),(1,B))

    def test_after_history_before_clear(self):
        self.interrupt('_clear')
        a=self.reopen(); head=a.nv.read()
        self.assertEqual(self.recover(a),('committed',(1,B)))
        self.assertEqual(a.nv.read(),head)
        self.assertEqual(a.read(I),(1,B))

    def test_acknowledgment_loss(self):
        original=self.nv.extend
        def lose(data):
            original(data)
            raise OSError('injected lost acknowledgment')
        with patch.object(self.nv,'extend',side_effect=lose):
            with self.assertRaises(OSError): self.anchor.advance(I,(0,A),B)
        a=self.reopen()
        self.assertEqual(self.recover(a),('committed',(1,B)))

    def test_wrong_key(self):
        self.interrupt()
        a=self.reopen(b'Z'*32)
        with self.assertRaises(PermissionError): self.recover(a)
        self.assertTrue(a.intent.exists())

    def test_wrong_expected(self):
        self.interrupt()
        a=self.reopen()
        with self.assertRaises(PermissionError): a.recover(I,expected=(0,C))
        self.assertTrue(a.intent.exists())

    def test_tampered_intent(self):
        self.interrupt()
        p=self.anchor.intent
        raw=p.read_bytes().replace(B.encode(),C.encode())
        p.write_bytes(raw)
        a=self.reopen()
        with self.assertRaises(PermissionError): self.recover(a)
        self.assertEqual(p.read_bytes(),raw)

    def test_unexpected_nv(self):
        self.interrupt()
        self.nv.extend(b'X'*32)
        a=self.reopen()
        with self.assertRaises(PermissionError): self.recover(a)
        self.assertTrue(a.intent.exists())

    def test_unexpected_history(self):
        self.interrupt()
        self.anchor.path.write_bytes(b'[]')
        a=self.reopen()
        with self.assertRaises(PermissionError): self.recover(a)
        self.assertEqual(a.path.read_bytes(),b'[]')

    def test_replayed_intent_after_later_commit(self):
        self.interrupt()
        raw=self.anchor.intent.read_bytes()
        self.recover(self.anchor)
        self.anchor.advance(I,(1,B),C)
        self.anchor.intent.write_bytes(raw); self.anchor.intent.chmod(0o600)
        a=self.reopen()
        with self.assertRaises(PermissionError): self.recover(a)
        self.assertTrue(a.intent.exists())

    def test_missing_intent_after_extend(self):
        self.interrupt()
        self.anchor.intent.unlink()
        a=self.reopen()
        with self.assertRaises(OSError): self.recover(a)
        with self.assertRaises(PermissionError): a.read(I)

    def test_symlink_intent_refused(self):
        self.interrupt()
        p=self.anchor.intent; saved=p.with_suffix('.saved')
        p.rename(saved); p.symlink_to(saved)
        a=self.reopen()
        with self.assertRaises(OSError): self.recover(a)
        self.assertTrue(p.is_symlink())

    def test_recovery_write_failure_remains_pending(self):
        self.interrupt()
        a=self.reopen(); head=a.nv.read()
        with patch.object(a,'write',side_effect=OSError('recovery interrupted')):
            with self.assertRaises(OSError): self.recover(a)
        self.assertTrue(a.intent.exists())
        self.assertEqual(self.recover(a),('committed',(1,B)))
        self.assertEqual(a.nv.read(),head)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==14
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=14 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
