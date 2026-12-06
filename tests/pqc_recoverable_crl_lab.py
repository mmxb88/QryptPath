"""Synthetic PKI and two independent simulator registries; loopback only."""
import hashlib
import secrets
import unittest
from unittest.mock import patch
import pqc_crl_rollback_lab as fixture
import tpm_protected_nv_lab as sim
import crl_registry as reg
import pqc_recoverable_crl_anchor as pq
from tpm_native_nv import NativeNV
from tpm_recoverable_nv import RecoverableAnchor
from tpm_recoverable_witness import RecoverableWitness
from tpm_recoverable_crl import RecoverableCRL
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
    deny=fixture.RollbackLab.deny

    def make_server(self,store):
        self.registries=[]; self.workers=[]; self.priors=[]
        for role in ('server','client'):
            worker=sim.Lab()
            self.addCleanup(worker.doCleanups); worker.setUp()
            self.workers.append(worker)
            keys=[secrets.token_bytes(32) for _ in range(3)]
            local=WitnessStore.provision(worker.base/'registry.db',keys[0],
                reg.prepare_initial(self.cert('ca'),self.certs/'good.crl'))
            identity=hashlib.sha256(('qp-r94d:'+role).encode()).hexdigest()
            prior=fresh_commitment(local,identity); self.priors.append(prior)
            anchor=RecoverableAnchor(worker.base/'registry-history.json',identity,
                NativeNV(worker.sock,worker.index),journal_key=keys[1])
            anchor.initialize(prior[1],owner_secret=worker.owner)
            witness=RecoverableWitness(local,anchor,journal_key=keys[2])
            directory=worker.base/'lists'; directory.mkdir(mode=0o700)
            registry=RecoverableCRL(witness,ca_file=self.cert('ca'),directory=directory)
            registry.stage(self.certs/'good.crl')
            self.registries.append(registry)
        self.sreg,self.creg=self.registries
        return self.reopen_server(store)

    def reopen_server(self,store):
        return pq.RecoverableCRLAnchorServer(store,I,ca_file=self.cert('ca'),
            cert_file=self.cert('server'),key_file=self.key('server'),
            client_pin=self.pin('client'),registry=self.sreg)

    def client(self):
        return pq.RecoverableCRLAuthorityAnchor(I,'127.0.0.1',self.port,'localhost',
            ca_file=self.cert('ca'),cert_file=self.cert('client'),
            key_file=self.key('client'),server_pin=self.pin('server'),registry=self.creg)

    def rotate(self,r,name):
        return r.rotate(self.certs/(name+'.crl'))

    def interrupt(self,r,where,name):
        anchor=r.witness.anchor
        obj,method={'before':(anchor.nv,'extend'),'after':(anchor,'write'),
                    'sqlite':(r.witness,'_clear')}[where]
        with patch.object(obj,method,side_effect=OSError('injected interruption')):
            with self.assertRaises(OSError): self.rotate(r,name)
        self.assertTrue(r.witness.intent.exists())

    def recover(self,index,committed):
        r=self.registries[index]
        worker=self.workers[index]
        w=r.witness; a=w.anchor
        worker.stop(); worker.start()
        local=WitnessStore(w.local.path,w.local.key,w.local.scopes)
        opened=RecoverableAnchor(a.path,a.identity,NativeNV(worker.sock,worker.index),
            journal_key=a._journal_key)
        r=RecoverableCRL(RecoverableWitness(local,opened,journal_key=w._key),
            ca_file=r.ca,directory=r.directory)
        before=opened.nv.read()
        with patch.object(opened.nv,'extend',side_effect=AssertionError('recovery NV write')):
            outcome,receipt=r.recover(expected=self.priors[index])
        self.assertEqual(opened.nv.read(),before)
        self.assertEqual(outcome,'committed' if committed else 'not_committed')
        self.assertEqual(receipt[0],int(committed))
        self.registries[index]=r
        self.sreg,self.creg=self.registries
        self.server=self.reopen_server(self.store)

    def test_initial_read_cas(self):
        c=self.client()
        with self.serve(3,[True]*3):
            self.assertEqual(c.read(I),(0,A))
            self.assertEqual(c.advance(I,(0,A),B),(1,B))
            self.assertEqual(c.read(I),(1,B))

    def test_server_pre_extend_recovery(self):
        self.interrupt(self.sreg,'before','client-revoked')
        self.deny(self.client(),(0,A))
        self.recover(0,False)
        with self.serve(expected=[True]):
            self.assertEqual(self.client().advance(I,(0,A),B),(1,B))

    def test_server_post_extend_recovery(self):
        self.interrupt(self.sreg,'after','client-revoked')
        self.deny(self.client(),(0,A))
        self.recover(0,True)
        self.deny(self.client(),(0,A))

    def test_client_post_extend_recovery(self):
        self.interrupt(self.creg,'after','server-revoked')
        self.deny(self.client(),(0,A))
        self.recover(1,True)
        self.deny(self.client(),(0,A))

    def test_after_sqlite_commit(self):
        self.interrupt(self.sreg,'sqlite','client-revoked')
        self.deny(self.client(),(0,A))
        self.recover(0,True)
        self.deny(self.client(),(0,A))

    def test_staged_not_admitted(self):
        self.sreg.stage(self.certs/'client-revoked.crl')
        with self.serve(expected=[True]):
            self.assertEqual(self.client().advance(I,(0,A),B),(1,B))

    def test_missing_active_no_fallback(self):
        _,digest=self.rotate(self.sreg,'client-revoked')
        (self.sreg.directory/(digest+'.crl')).unlink()
        self.deny(self.client(),(0,A))

    def test_tampered_active_no_fallback(self):
        _,digest=self.rotate(self.creg,'server-revoked')
        (self.creg.directory/(digest+'.crl')).write_bytes((self.certs/'good.crl').read_bytes())
        self.deny(self.client(),(0,A))

    def test_local_replay_after_recovery(self):
        w=self.sreg.witness
        saved=[(p,p.read_bytes()) for p in (w.local.path,w.anchor.path)]
        self.interrupt(self.sreg,'after','client-revoked')
        self.recover(0,True)
        for p,raw in saved: p.write_bytes(raw)
        self.deny(self.client(),(0,A))

    def test_guarded_snapshot_not_reopened(self):
        # Deliberate file replacement after admitted snapshot. Native TLS
        # must consume exact previously verified bytes, never reopen CRL.
        original=self.sreg._read
        def change(digest,*,fresh):
            raw,n=original(digest,fresh=fresh)
            (self.sreg.directory/(digest+'.crl')).write_bytes((self.certs/'client-revoked.crl').read_bytes())
            return raw,n
        with patch.object(self.sreg,'_read',side_effect=change):
            with self.serve(expected=[True]):
                self.assertEqual(self.client().read(I),(0,A))
        self.deny(self.client(),(0,A))

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==10
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.testsRun!=10 or result.skipped or result.expectedFailures:
        raise SystemExit(1)
