"""Synthetic ML-DSA CA, actual SWTPM and SQLite; no physical hardware."""
import secrets
import unittest
from unittest.mock import patch
import tpm_protected_nv_lab as sim
import pqc_crl_rollback_lab as pki
import crl_registry as reg
from tpm_native_nv import NativeNV
from tpm_recoverable_nv import RecoverableAnchor
from tpm_recoverable_witness import RecoverableWitness
from tpm_recoverable_crl import RecoverableCRL
from qryptpath.msp_witness_authority_ipc import WitnessStore
from qryptpath.msp_authority_state_anchor import fresh_commitment

I=sim.I

class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        pki.RollbackLab.setUpClass.__func__(cls)
    start=sim.Lab.start
    stop=sim.Lab.stop
    command=sim.Lab.command

    def setUp(self):
        sim.Lab.setUp(self)
        self.ca=self.certs/'ca.crt'
        self.old=self.certs/'good.crl'
        self.new=self.certs/'client-revoked.crl'
        self.keys=[secrets.token_bytes(32) for _ in range(3)]
        self.local=WitnessStore.provision(self.base/'registry.db',self.keys[0],reg.prepare_initial(self.ca,self.old))
        self.prior=fresh_commitment(self.local,I)
        self.anchor=RecoverableAnchor(self.base/'registry-history.json',I,NativeNV(self.sock,self.index),journal_key=self.keys[1])
        self.anchor.initialize(self.prior[1],owner_secret=self.owner)
        self.w=RecoverableWitness(self.local,self.anchor,journal_key=self.keys[2])
        self.directory=self.base/'lists'; self.directory.mkdir(mode=0o700)
        self.registry=RecoverableCRL(self.w,ca_file=self.ca,directory=self.directory)
        self.initial=self.registry.stage(self.old)
        self.target=reg._digest(self.new.read_bytes())

    def reopen(self):
        self.stop(); self.start()
        w=RecoverableWitness(WitnessStore(self.local.path,self.keys[0],self.local.scopes),
            RecoverableAnchor(self.anchor.path,I,NativeNV(self.sock,self.index),journal_key=self.keys[1]),
            journal_key=self.keys[2])
        return RecoverableCRL(w,ca_file=self.ca,directory=self.directory)

    def check(self,r,source):
        with r.guard() as (raw,digest):
            self.assertEqual(raw,source.read_bytes())
            self.assertEqual(digest.hex(),reg._digest(raw))

    def interrupt(self,obj,method):
        with patch.object(obj,method,side_effect=OSError('injected interruption')):
            with self.assertRaises(OSError): self.registry.rotate(self.new)
        self.assertTrue(self.w.intent.exists())

    def recover(self,r):
        before=r.witness.anchor.nv.read()
        with patch.object(r.witness.anchor.nv,'extend',side_effect=AssertionError('no NV write')):
            result=r.recover(expected=self.prior)
        self.assertEqual(r.witness.anchor.nv.read(),before)
        return result

    def test_stage_does_not_admit(self):
        self.registry.stage(self.new)
        self.check(self.registry,self.old)

    def test_rotation(self):
        self.assertEqual(self.registry.rotate(self.new),(1,self.target))
        self.check(self.reopen(),self.new)

    def test_before_nv_extend(self):
        self.interrupt(self.anchor.nv,'extend')
        r=self.reopen()
        with self.assertRaises(PermissionError):
            with r.guard(): self.fail('pending state admitted')
        self.assertEqual(self.recover(r),('not_committed',(0,self.initial)))
        self.check(r,self.old)

    def test_after_nv_extend(self):
        self.interrupt(self.anchor,'write')
        r=self.reopen()
        self.assertEqual(self.recover(r),('committed',(1,self.target)))
        self.check(r,self.new)

    def test_after_sqlite_commit(self):
        self.interrupt(self.w,'_clear')
        r=self.reopen()
        self.assertEqual(self.recover(r),('committed',(1,self.target)))
        self.check(r,self.new)

    def test_missing_successor(self):
        self.interrupt(self.anchor,'write')
        p=self.directory/(self.target+'.crl'); p.unlink()
        r=self.reopen(); before=r.witness.anchor.nv.read()
        with self.assertRaises(OSError): self.recover(r)
        self.assertTrue(r.witness.anchor.intent.exists())
        self.assertEqual(r.witness.anchor.nv.read(),before)
        r.stage(self.new)
        self.assertEqual(self.recover(r),('committed',(1,self.target)))

    def test_tampered_successor(self):
        self.interrupt(self.anchor,'write')
        p=self.directory/(self.target+'.crl'); p.write_bytes(self.old.read_bytes())
        r=self.reopen()
        with self.assertRaises(PermissionError): self.recover(r)
        self.assertTrue(r.witness.anchor.intent.exists())

    def test_missing_active_no_fallback(self):
        self.registry.rotate(self.new)
        (self.directory/(self.target+'.crl')).unlink()
        with self.assertRaises(OSError):
            with self.registry.guard(): self.fail('old CRL fallback')

    def test_invalid_lists(self):
        before=self.anchor.nv.read()
        for name in ('tampered','malformed','expired','future','same-number'):
            with self.subTest(name=name), self.assertRaises(PermissionError):
                self.registry.rotate(self.certs/(name+'.crl'))
        self.assertEqual(self.anchor.nv.read(),before)
        self.check(self.registry,self.old)

    def test_lower_number_denied(self):
        self.registry.rotate(self.new); before=self.anchor.nv.read()
        with self.assertRaises(PermissionError): self.registry.rotate(self.old)
        self.assertEqual(self.anchor.nv.read(),before)

    def test_symlink_active_denied(self):
        p=self.directory/(self.initial+'.crl')
        p.unlink(); p.symlink_to(self.old)
        with self.assertRaises(OSError):
            with self.registry.guard(): self.fail('symlink admitted')

    def test_local_registry_and_history_replay(self):
        saved=[(p,p.read_bytes()) for p in (self.local.path,self.anchor.path)]
        self.registry.rotate(self.new)
        for p,raw in saved: p.write_bytes(raw)
        r=self.reopen()
        with self.assertRaises(PermissionError):
            with r.guard(): self.fail('stale CRL admitted')

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==12
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=12 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
