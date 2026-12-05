"""R7.4b: exact signed CRL rotation and replay refusal over actual authority RPC."""
import unittest
from unittest.mock import patch
import pqc_crl_authority_lab as fixture
import pqc_pinned_crl_anchor as pq
import crl_registry as reg
from qryptpath.msp_witness_authority_ipc import WitnessStore

I,A,B,C=fixture.I,fixture.A,fixture.B,fixture.C

class RollbackLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.CRLAuthorityLab.setUpClass.__func__(cls)
        # A separately signed list with the same number but different content.
        (cls.certs/'crlnumber').write_text('1000\n')
        cls.run_openssl('ca','-config','ca.cnf','-gencrl','-batch','-out','same-number.crl')
        assert (cls.certs/'same-number.crl').read_bytes()!=(cls.certs/'good.crl').read_bytes()

    setUp=fixture.CRLAuthorityLab.setUp
    cert=fixture.CRLAuthorityLab.cert
    key=fixture.CRLAuthorityLab.key
    pin=fixture.CRLAuthorityLab.pin
    serve=fixture.CRLAuthorityLab.serve
    set_crl=fixture.CRLAuthorityLab.set_crl
    deny=fixture.CRLAuthorityLab.deny

    def make_server(self,store):
        self.server_crl=self.base/'server-check.crl'
        self.client_crl=self.base/'client-check.crl'
        self.set_crl(self.server_crl,'good')
        self.set_crl(self.client_crl,'good')
        entries=reg.prepare_initial(self.cert('ca'),self.server_crl)
        self.registries=[]
        for role in ('server','client'):
            directory=self.base/(role+'-registry'); directory.mkdir(mode=0o700)
            db=WitnessStore.provision(directory/'registry.db',role.encode().ljust(32,b'!'),entries)
            self.registries.append(reg.CRLRegistry(db,ca_file=self.cert('ca')))
        self.sreg,self.creg=self.registries
        return self.reopen_server(store)

    def reopen_server(self,store):
        return pq.PinnedCRLAnchorServer(store,I,ca_file=self.cert('ca'),
            cert_file=self.cert('server'),key_file=self.key('server'),
            client_pin=self.pin('client'),crl_file=self.server_crl,registry=self.sreg)

    def client(self):
        return pq.PinnedCRLAuthorityAnchor(I,'127.0.0.1',self.port,'localhost',
            ca_file=self.cert('ca'),cert_file=self.cert('client'),key_file=self.key('client'),
            server_pin=self.pin('server'),crl_file=self.client_crl,registry=self.creg)

    def rotate(self,registry,new):
        return registry.rotate(self.certs/'good.crl',self.certs/(new+'.crl'))

    def test_initial_read_cas(self):
        c=self.client()
        with self.serve(3,[True]*3):
            self.assertEqual(c.read(I),(0,A))
            self.assertEqual(c.advance(I,(0,A),B),(1,B))
            self.assertEqual(c.read(I),(1,B))

    def test_revoked_client_old_list_replay_after_restart(self):
        c=self.client()
        with self.serve(expected=[True]):
            self.assertEqual(c.advance(I,(0,A),B),(1,B))
        self.assertEqual(self.rotate(self.sreg,'client-revoked')[0],1)
        self.set_crl(self.server_crl,'client-revoked')
        self.deny(c,(1,B))
        # Reopen the durable authenticated registry, not an in-memory counter.
        old=self.sreg.store
        self.sreg=reg.CRLRegistry(WitnessStore(old.path,old.key,old.scopes),ca_file=self.cert('ca'))
        self.server=self.reopen_server(self.store)
        self.set_crl(self.server_crl,'good')
        self.deny(c,(1,B))
        self.assertEqual(self.sreg.store.read(self.sreg.scope)[0],1)

    def test_revoked_server_old_list_replay(self):
        c=self.client()
        self.rotate(self.creg,'server-revoked')
        self.set_crl(self.client_crl,'server-revoked')
        self.deny(c,(0,A))
        self.set_crl(self.client_crl,'good')
        self.deny(c,(0,A))

    def test_same_number_signed_conflict_denied(self):
        before=self.sreg.store.path.read_bytes()
        with self.assertRaises(PermissionError): self.rotate(self.sreg,'same-number')
        self.assertEqual(self.sreg.store.path.read_bytes(),before)
        self.set_crl(self.server_crl,'same-number')
        self.deny(self.client(),(0,A))

    def test_lower_signed_number_denied(self):
        self.rotate(self.sreg,'client-revoked')
        before=self.sreg.store.path.read_bytes()
        with self.assertRaises(PermissionError):
            self.sreg.rotate(self.certs/'client-revoked.crl',self.certs/'good.crl')
        self.assertEqual(self.sreg.store.path.read_bytes(),before)

    def test_higher_unapproved_list_denied(self):
        self.set_crl(self.server_crl,'client-revoked')
        self.deny(self.client(),(0,A))
        self.assertEqual(self.sreg.store.read(self.sreg.scope)[0],0)

    def test_invalid_rotation_denied(self):
        before=self.sreg.store.path.read_bytes()
        for name in ('tampered','malformed','expired','future'):
            with self.subTest(name=name), self.assertRaises(PermissionError):
                self.rotate(self.sreg,name)
        self.assertEqual(self.sreg.store.path.read_bytes(),before)

    def test_missing_registry_denied(self):
        self.sreg.store.path.unlink()
        self.deny(self.client(),(0,A))

    def test_guarded_snapshot_not_reopened(self):
        # File changed after Python reads the approved snapshot; native TLS must
        # consume only that snapshot. The next connection rejects the new file.
        original=reg._snapshot
        def change(path):
            raw=original(path)
            if str(path)==str(self.server_crl):
                self.set_crl(self.server_crl,'client-revoked')
            return raw
        with patch.object(reg,'_snapshot',side_effect=change):
            with self.serve(expected=[True]):
                self.assertEqual(self.client().read(I),(0,A))
        self.deny(self.client(),(0,A))

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(RollbackLab)
    if suite.countTestCases()!=9: raise RuntimeError('unexpected inventory')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.testsRun!=9 or result.skipped or result.expectedFailures:
        raise SystemExit(1)
