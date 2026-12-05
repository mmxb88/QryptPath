"""Actual isolated SWTPM and strict PQ TLS; no physical TPM claims."""
import hashlib
import unittest
from unittest.mock import patch
import shutil
import tpm_sim_authority_lab as sim
import pqc_crl_rollback_lab as fixture
import pqc_tpm_crl_anchor as pq
import crl_registry as reg
from tpm_crl_registry import TPMCRLRegistry
from tpm_sim_anchor import SimAnchor,SimNV
from qryptpath.msp_witness_authority_ipc import WitnessStore
from qryptpath.msp_authority_state_anchor import fresh_commitment

I,A,B,C=fixture.I,fixture.A,fixture.B,fixture.C

class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.RollbackLab.setUpClass.__func__(cls)

    setUp=fixture.RollbackLab.setUp
    cert=fixture.RollbackLab.cert
    key=fixture.RollbackLab.key
    pin=fixture.RollbackLab.pin
    serve=fixture.RollbackLab.serve
    set_crl=fixture.RollbackLab.set_crl
    deny=fixture.RollbackLab.deny
    rotate=fixture.RollbackLab.rotate

    def make_server(self,store):
        self.server_crl=self.base/'server-check.crl'
        self.client_crl=self.base/'client-check.crl'
        self.set_crl(self.server_crl,'good')
        self.set_crl(self.client_crl,'good')
        entries=reg.prepare_initial(self.cert('ca'),self.server_crl)
        self.registries=[]
        self.simulators=[]
        for role in ('server','client'):
            directory=self.base/(role+'-registry'); directory.mkdir(mode=0o700)
            db=WitnessStore.provision(directory/'registry.db',role.encode().ljust(32,b'!'),entries)
            worker=sim.Lab()
            self.addCleanup(worker.doCleanups)
            worker.setUp()
            self.simulators.append(worker)
            identity=hashlib.sha256(('qryptpath-crl-sim:'+role).encode()).hexdigest()
            anchor=SimAnchor(directory/'history.json',identity,worker.nv)
            anchor.initialize(fresh_commitment(db,identity)[1])
            self.registries.append(TPMCRLRegistry(db,ca_file=self.cert('ca'),anchor=anchor))
        self.sreg,self.creg=self.registries
        return self.reopen_server(store)

    def reopen_server(self,store):
        return pq.TPMCRLAnchorServer(store,I,ca_file=self.cert('ca'),
            cert_file=self.cert('server'),key_file=self.key('server'),
            client_pin=self.pin('client'),crl_file=self.server_crl,registry=self.sreg)

    def client(self):
        return pq.TPMCRLAuthorityAnchor(I,'127.0.0.1',self.port,'localhost',
            ca_file=self.cert('ca'),cert_file=self.cert('client'),key_file=self.key('client'),
            server_pin=self.pin('server'),crl_file=self.client_crl,registry=self.creg)

    def saved(self,registry,path):
        return [(p,p.read_bytes()) for p in
                (registry.local.path,registry.store.anchor.path,path)]

    @staticmethod
    def restore(saved):
        for path,raw in saved: path.write_bytes(raw)

    def test_initial_read_cas(self):
        c=self.client()
        with self.serve(3,[True]*3):
            self.assertEqual(c.read(I),(0,A))
            self.assertEqual(c.advance(I,(0,A),B),(1,B))
            self.assertEqual(c.read(I),(1,B))

    def test_server_all_local_replay_after_sim_restart(self):
        c=self.client()
        with self.serve(expected=[True]):
            self.assertEqual(c.advance(I,(0,A),B),(1,B))
        saved=self.saved(self.sreg,self.server_crl)
        self.rotate(self.sreg,'client-revoked')
        self.set_crl(self.server_crl,'client-revoked')
        self.deny(c,(1,B))
        worker=self.simulators[0]
        head=worker.nv.read()
        worker.stop(); worker.start()
        self.assertEqual(worker.nv.read(),head)
        self.restore(saved)
        self.deny(c,(1,B))
        old=self.sreg.local
        anchor=self.sreg.store.anchor
        with self.assertRaises(PermissionError):
            TPMCRLRegistry(WitnessStore(old.path,old.key,old.scopes),
                ca_file=self.cert('ca'),anchor=SimAnchor(anchor.path,anchor.identity,SimNV(worker.sock)))

    def test_client_all_local_replay(self):
        c=self.client()
        saved=self.saved(self.creg,self.client_crl)
        self.rotate(self.creg,'server-revoked')
        self.set_crl(self.client_crl,'server-revoked')
        self.deny(c,(0,A))
        self.restore(saved)
        self.deny(c,(0,A))

    def test_registry_only_replay(self):
        c=self.client()
        old=self.sreg.local.path.read_bytes()
        self.rotate(self.sreg,'client-revoked')
        self.sreg.local.path.write_bytes(old)
        self.deny(c,(0,A))

    def test_interrupted_rotation_blocks_rpc(self):
        c=self.client()
        anchor=self.sreg.store.anchor
        before=self.sreg.local.path.read_bytes()
        head=anchor.nv.read()
        with patch.object(anchor,'write',side_effect=OSError('simulated history failure')):
            with self.assertRaises(OSError): self.rotate(self.sreg,'client-revoked')
        self.assertNotEqual(anchor.nv.read(),head)
        self.assertEqual(self.sreg.local.path.read_bytes(),before)
        self.deny(c,(0,A))

    def test_unavailable_simulator_denies_rpc(self):
        c=self.client()
        self.simulators[0].stop()
        self.deny(c,(0,A))

    def test_simulator_state_replay_negative_control(self):
        # Explicit limitation: privileged replay of the simulator itself
        # defeats this software-only experiment. No physical claim.
        c=self.client()
        worker=self.simulators[0]
        saved=self.saved(self.sreg,self.server_crl)
        worker.stop()
        copy=worker.base/'saved-state'
        shutil.copytree(worker.state,copy)
        worker.start()
        self.rotate(self.sreg,'client-revoked')
        self.set_crl(self.server_crl,'client-revoked')
        self.deny(c,(0,A))
        worker.stop()
        shutil.rmtree(worker.state)
        shutil.copytree(copy,worker.state)
        self.restore(saved)
        worker.start()
        with self.serve(expected=[True]):
            self.assertEqual(c.advance(I,(0,A),B),(1,B))
        print('NEGATIVE_CONTROL: simultaneous simulator and local replay permits stale credential',flush=True)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==7
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=7 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
