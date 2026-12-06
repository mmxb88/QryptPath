"""R10.5c real SQLCipher and native SWTPM, same trusted UID only."""
import secrets
import unittest
from unittest.mock import patch
import tpm_protected_nv_lab as tpm
import sqlcipher_anchored_portfolio_lab as portfolio
from qryptpath.msp_anchored_portfolio import AnchoredPortfolio
from qryptpath.msp_root_replay_witness import WitnessedMutationAnchor, _scope, _digest
from test_msp_portfolio import document
from tpm_native_nv import NativeNV
from tpm_recoverable_nv import RecoverableAnchor
from persistent_freshness import Authority
from coordinated_freshness import CoordinatedAuthority
from external_freshness import Checkpoint
from pq_freshness import _run
from coordinated_portfolio_witness import CoordinatedPortfolioWitness

class Lab(unittest.TestCase):
    start=tpm.Lab.start
    stop=tpm.Lab.stop
    command=tpm.Lab.command

    def setUp(self):
        tpm.Lab.setUp(self)
        f=portfolio.MutationLab('test_write_read_and_reopen')
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f=f
        self.scope=_scope('portfolio',f.anchor.identity,f.anchor.client)
        with f.anchor._transaction() as db:
            digest=_digest(self.scope,f.anchor._read(db))
        self.genesis=Checkpoint(self.scope,0,digest)
        self.nv=NativeNV(self.sock,self.index)
        self.anchor=RecoverableAnchor(self.base/'fresh.json',self.scope,self.nv,journal_key=secrets.token_bytes(32))
        self.anchor.initialize(digest,owner_secret=self.owner)
        self.store=Authority.provision(self.base/'authority.db',self.genesis)
        self.coord=CoordinatedAuthority(self.store,self.anchor,journal_key=secrets.token_bytes(32))
        self.private=self.base/'freshness.pem'
        _run('genpkey','-algorithm','ML-DSA-65','-out',str(self.private))
        self.pub=_run('pkey','-in',str(self.private),'-pubout','-outform','DER')
        self.witness=CoordinatedPortfolioWitness(self.coord,self.private,self.pub)
        self.root=WitnessedMutationAnchor(f.root,f.identity,f.client,f.key,witness=self.witness)
        self.p=self.reopen()

    def reopen(self):
        f=self.f
        return AnchoredPortfolio(f.f.path,f.f.a,f.f.s,f.f.clock,anchor=self.root,context=f.context)

    def mutate(self):
        self.assertEqual(self.p.put(self.f.f.token,'a',document('a'),1),2)

    def test_real_mutation(self):
        self.mutate()
        self.assertEqual(self.witness.read(self.scope)[0],2)
        self.reopen()

    def test_restart(self):
        self.mutate()
        self.stop(); self.start()
        self.reopen()
        self.assertEqual(self.witness.read(self.scope)[0],2)

    def test_portfolio_and_root_rollback(self):
        files=[(p,p.read_bytes()) for p in (self.f.root,self.f.f.path)]
        self.mutate()
        for p,raw in files: p.write_bytes(raw)
        with self.assertRaises(PermissionError): self.reopen()
        self.assertEqual(self.witness.read(self.scope)[0],2)

    def test_authority_missing(self):
        before=self.f.f.checkpoint()
        self.store.path.unlink()
        with self.assertRaises(PermissionError): self.mutate()
        self.assertEqual(self.f.f.checkpoint(),before)
        self.assertFalse(self.store.path.exists())

    def test_tpm_unavailable(self):
        before=self.f.f.checkpoint()
        self.stop()
        with self.assertRaises((PermissionError,OSError)): self.mutate()
        self.assertEqual(self.f.f.checkpoint(),before)

    def test_wrong_signing_key(self):
        before=self.f.f.checkpoint()
        other=self.base/'other.pem'
        _run('genpkey','-algorithm','ML-DSA-65','-out',str(other))
        self.witness.private_path=other
        with self.assertRaises(PermissionError): self.mutate()
        self.assertEqual(self.f.f.checkpoint(),before)
        self.assertEqual(self.coord.read_latest(self.scope),self.genesis)

    def test_pre_extend_recovery(self):
        before=self.f.f.checkpoint()
        with patch.object(self.nv,'extend',side_effect=OSError('injected before extension')):
            with self.assertRaises(OSError): self.mutate()
        self.assertEqual(self.f.f.checkpoint(),before)
        with self.assertRaises(PermissionError): self.reopen()
        with patch.object(self.nv,'extend',side_effect=AssertionError('recovery cannot extend')):
            self.assertEqual(self.coord.recover(expected=self.genesis),('not_committed',self.genesis))
        self.reopen()
        self.mutate()

    def test_post_extend_recovery_denies_application_replay(self):
        before=self.f.f.checkpoint()
        with patch.object(self.anchor,'write',side_effect=OSError('injected after extension')):
            with self.assertRaises(OSError): self.mutate()
        self.assertEqual(self.f.f.checkpoint(),before)
        with patch.object(self.nv,'extend',side_effect=AssertionError('recovery cannot extend')):
            outcome,receipt=self.coord.recover(expected=self.genesis)
        self.assertEqual((outcome,receipt.sequence),('committed',1))
        with self.assertRaises(PermissionError): self.reopen()

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==8
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=8 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
