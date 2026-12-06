"""Actual SQLite and SWTPM, synthetic interruption injection."""
import secrets
import unittest
from unittest.mock import patch
import tpm_protected_nv_lab as fixture
from tpm_native_nv import NativeNV
from tpm_recoverable_nv import RecoverableAnchor
from tpm_recoverable_witness import RecoverableWitness
from qryptpath.msp_witness_authority_ipc import WitnessStore
from qryptpath.msp_authority_state_anchor import fresh_commitment

I,A,B=fixture.I,fixture.A,fixture.B
S,T,C='2'*64,'6'*64,'5'*64

class Lab(unittest.TestCase):
    start=fixture.Lab.start
    stop=fixture.Lab.stop
    command=fixture.Lab.command

    def setUp(self):
        fixture.Lab.setUp(self)
        self.keys=[secrets.token_bytes(32) for _ in range(3)]
        self.store=WitnessStore.provision(self.base/'witness.db',self.keys[0],{S:A,T:C})
        self.prior=fresh_commitment(self.store,I)
        self.anchor=RecoverableAnchor(self.base/'witness-history.json',I,NativeNV(self.sock,self.index),
                                      journal_key=self.keys[1])
        self.anchor.initialize(self.prior[1],owner_secret=self.owner)
        self.w=RecoverableWitness(self.store,self.anchor,journal_key=self.keys[2])

    def reopen(self,key=None):
        self.stop(); self.start()
        store=WitnessStore(self.store.path,self.keys[0],{S,T})
        anchor=RecoverableAnchor(self.anchor.path,I,NativeNV(self.sock,self.index),journal_key=self.keys[1])
        return RecoverableWitness(store,anchor,journal_key=self.keys[2] if key is None else key)

    def interrupt(self,obj,method):
        with patch.object(obj,method,side_effect=OSError('injected interruption')):
            with self.assertRaises(OSError): self.w.advance(S,(0,A),B)
        self.assertTrue(self.w.intent.exists())

    def recover(self,w,expected=None):
        before=w.anchor.nv.read()
        with patch.object(w.anchor.nv,'extend',side_effect=AssertionError('no NV write during recovery')):
            result=w.recover(expected=self.prior if expected is None else expected)
        self.assertEqual(w.anchor.nv.read(),before)
        return result

    def check(self,w,receipt):
        self.assertEqual(w.read(S),receipt)
        self.assertEqual(w.read(T),(0,C))
        self.assertFalse(w.intent.exists())
        self.assertFalse(w.anchor.intent.exists())

    def test_success(self):
        self.assertEqual(self.w.advance(S,(0,A),B),(1,B))
        self.check(self.reopen(),(1,B))

    def test_before_inner_prepare(self):
        self.interrupt(self.anchor,'advance')
        w=self.reopen()
        with self.assertRaises(PermissionError): w.read(S)
        with self.assertRaises(PermissionError): w.advance(T,(0,C),B)
        self.assertEqual(self.recover(w),('not_committed',(0,A)))
        self.check(w,(0,A))

    def test_before_nv_extend(self):
        self.interrupt(self.anchor.nv,'extend')
        w=self.reopen()
        self.assertEqual(self.recover(w),('not_committed',(0,A)))
        self.check(w,(0,A))

    def test_after_nv_extend(self):
        self.interrupt(self.anchor,'write')
        w=self.reopen()
        self.assertEqual(self.recover(w),('committed',(1,B)))
        self.check(w,(1,B))

    def test_after_inner_clear(self):
        self.interrupt(self.w,'_update')
        w=self.reopen()
        self.assertFalse(w.anchor.intent.exists())
        self.assertEqual(self.recover(w),('committed',(1,B)))
        self.check(w,(1,B))

    def test_after_sqlite_commit(self):
        self.interrupt(self.w,'_clear')
        w=self.reopen()
        self.assertEqual(w.local.read(S),(1,B))
        self.assertEqual(self.recover(w),('committed',(1,B)))
        self.check(w,(1,B))

    def test_recovery_interrupted_again(self):
        self.interrupt(self.anchor,'write')
        w=self.reopen()
        with patch.object(w,'_update',side_effect=OSError('second interruption')):
            with self.assertRaises(OSError): self.recover(w)
        self.assertTrue(w.intent.exists())
        self.assertFalse(w.anchor.intent.exists())
        w=self.reopen()
        self.assertEqual(self.recover(w),('committed',(1,B)))
        self.check(w,(1,B))

    def test_bad_outer_key(self):
        self.interrupt(self.anchor,'write')
        w=self.reopen(b'Z'*32)
        with self.assertRaises(PermissionError): self.recover(w)
        self.assertTrue(w.anchor.intent.exists())

    def test_wrong_operator_receipt(self):
        self.interrupt(self.anchor,'write')
        w=self.reopen()
        with self.assertRaises(PermissionError): self.recover(w,(0,C))
        self.assertTrue(w.anchor.intent.exists())

    def test_modified_outer_intent(self):
        self.interrupt(self.anchor,'write')
        p=self.w.intent; raw=p.read_bytes().replace(B.encode(),C.encode()); p.write_bytes(raw)
        w=self.reopen()
        with self.assertRaises(PermissionError): self.recover(w)
        self.assertEqual(p.read_bytes(),raw)
        self.assertTrue(w.anchor.intent.exists())

    def test_unrelated_sqlite_state(self):
        self.interrupt(self.anchor,'write')
        self.store.advance(T,(0,C),B) # explicit negative-control fixture only
        w=self.reopen()
        with self.assertRaises(PermissionError): self.recover(w)
        self.assertTrue(w.anchor.intent.exists())
        self.assertEqual(w.local.read(T),(1,B))

    def test_inner_outer_disagree(self):
        self.interrupt(self.anchor,'advance')
        with patch.object(self.anchor,'write',side_effect=OSError('unrelated inner intent')):
            with self.assertRaises(OSError): self.anchor.advance(I,self.prior,C)
        w=self.reopen()
        with self.assertRaises(PermissionError): self.recover(w)
        self.assertTrue(w.anchor.intent.exists())
        self.assertEqual(w.local.read(S),(0,A))

    def test_sqlite_ahead_of_nv(self):
        self.interrupt(self.anchor.nv,'extend')
        self.store.advance(S,(0,A),B) # deliberate contradictory state
        w=self.reopen()
        with self.assertRaises(PermissionError): self.recover(w)
        self.assertTrue(w.anchor.intent.exists())

    def test_stale_outer_journal(self):
        self.interrupt(self.w,'_clear')
        stale=self.w.intent.read_bytes()
        self.recover(self.w)
        self.w.advance(T,(0,C),B)
        self.w.intent.write_bytes(stale); self.w.intent.chmod(0o600)
        w=self.reopen()
        with self.assertRaises(PermissionError): self.recover(w)
        self.assertTrue(w.intent.exists())

    def test_missing_outer_journal(self):
        self.interrupt(self.w,'_update')
        self.w.intent.unlink()
        w=self.reopen()
        with self.assertRaises(OSError): self.recover(w)
        with self.assertRaises(PermissionError): w.read(S)

    def test_symlink_outer_journal(self):
        self.interrupt(self.anchor,'advance')
        p=self.w.intent; saved=p.with_suffix('.saved')
        p.rename(saved); p.symlink_to(saved)
        w=self.reopen()
        with self.assertRaises(OSError): self.recover(w)
        self.assertTrue(p.is_symlink())

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==16
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=16 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
