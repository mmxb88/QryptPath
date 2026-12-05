"""R7.4 mandatory local CRLs with synthetic direct-root PKI only."""
import os
from pathlib import Path
import subprocess
import ssl
import unittest
from unittest.mock import patch

import test_remote_authority_anchor as legacy
import pqc_authority_transport_lab as fixture
import pqc_crl_anchor as pq
from qryptpath.msp_witness_authority_ipc import WitnessStore

I,A,B,C=legacy.I,legacy.A,legacy.B,legacy.C

class CRLAuthorityLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.PQAuthorityLab.setUpClass.__func__(cls)
        d=cls.certs
        (d/'index.txt').write_text('')
        (d/'crlnumber').write_text('1000\n')
        (d/'serial').write_text('1000\n')
        (d/'issued').mkdir()
        (d/'ca.cnf').write_text(
            '[ca]\ndefault_ca=issuer\n[issuer]\n'
            'database=index.txt\nnew_certs_dir=issued\nserial=serial\n'
            'crlnumber=crlnumber\ncertificate=ca.crt\nprivate_key=ca.key\n'
            'default_md=default\ndefault_crl_days=1\ndefault_days=2\n'
            'policy=names\n[names]\ncommonName=supplied\n')
        def run(*args):
            p=subprocess.run(['openssl',*args],cwd=d,capture_output=True,timeout=30,
                env=dict(os.environ,OPENSSL_CONF=os.devnull))
            if p.returncode:
                raise RuntimeError(p.stderr.decode(errors='replace')[-4000:])
            return p.stdout
        cls.run_openssl=staticmethod(run)
        def issue(name,*extra):
            run('ca','-config','ca.cnf','-gencrl','-batch','-out',name+'.crl',*extra)
            result=run('crl','-in',name+'.crl','-noout','-text').decode()
            if 'ML-DSA-65'.lower() not in result.lower() and 'mldsa65' not in result.lower():
                raise AssertionError('unexpected CRL signature algorithm')
        issue('good')
        issue('expired','-crl_lastupdate','20200101000000Z','-crl_nextupdate','20200102000000Z')
        issue('future','-crl_lastupdate','20990101000000Z','-crl_nextupdate','20990102000000Z')
        run('ca','-config','ca.cnf','-revoke','client.crt','-batch')
        issue('client-revoked')
        (d/'index.txt').write_text('')
        run('ca','-config','ca.cnf','-revoke','server.crt','-batch')
        issue('server-revoked')
        raw=bytearray(run('crl','-in','good.crl','-outform','DER'))
        raw[-1]^=1
        (d/'tampered.der').write_bytes(raw)
        run('crl','-inform','DER','-in','tampered.der','-out','tampered.crl')
        (d/'malformed.crl').write_bytes(b'not a CRL\n')
        print('CRL_FIXTURES',ssl.OPENSSL_VERSION,flush=True)

    setUp=legacy.RemoteLab.setUp
    cert=legacy.RemoteLab.cert
    key=legacy.RemoteLab.key
    pin=legacy.RemoteLab.pin
    serve=legacy.RemoteLab.serve

    def make_server(self,store):
        self.server_crl=self.base/'server-check.crl'
        self.client_crl=self.base/'client-check.crl'
        self.set_crl(self.server_crl,'good')
        self.set_crl(self.client_crl,'good')
        return pq.CRLAnchorServer(store,I,ca_file=self.cert('ca'),cert_file=self.cert('server'),
            key_file=self.key('server'),client_pin=self.pin('client'),crl_file=self.server_crl)

    def set_crl(self,destination,name):
        destination.write_bytes((self.certs/(name+'.crl')).read_bytes())

    def client(self,**changes):
        args=dict(ca_file=self.cert('ca'),cert_file=self.cert('client'),key_file=self.key('client'),
            server_pin=self.pin('server'),server_name='localhost',crl_file=self.client_crl)
        args.update(changes)
        return pq.CRLAuthorityAnchor(I,'127.0.0.1',self.port,**args)

    def deny(self,c,expected):
        before=self.path.read_bytes()
        with patch.object(self.server,'_dispatch',side_effect=AssertionError('unexpected dispatch')):
            with self.serve(expected=[False]):
                with self.assertRaises((OSError,EOFError)):
                    c.advance(I,expected,B if expected[1]!=B else C)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.store.read(I),expected)

    def verify_refusal(self,crl,role,reason):
        p=subprocess.run(['openssl','verify','-no-CApath','-no-CAstore',
            '-CAfile',self.cert('ca'),'-CRLfile',str(self.certs/(crl+'.crl')),
            '-crl_check_all','-purpose','ssl'+role,self.cert(role)],
            capture_output=True,text=True,timeout=10,env=dict(os.environ,OPENSSL_CONF=os.devnull))
        self.assertNotEqual(p.returncode,0)
        self.assertIn(reason,(p.stdout+p.stderr).lower())
        print('CRL_CLI_REFUSAL',crl,role,(p.stdout+p.stderr).strip(),flush=True)

    def test_valid_crl_read_and_cas(self):
        c=self.client()
        with self.serve(3,[True]*3):
            self.assertEqual(c.read(I),(0,A))
            self.assertEqual(c.advance(I,(0,A),B),(1,B))
            self.assertEqual(c.read(I),(1,B))

    def test_client_revocation_after_success(self):
        c=self.client()
        with self.serve(expected=[True]):
            self.assertEqual(c.advance(I,(0,A),B),(1,B))
        self.set_crl(self.server_crl,'client-revoked')
        self.verify_refusal('client-revoked','client','certificate revoked')
        self.deny(c,(1,B))

    def test_server_revoked(self):
        self.set_crl(self.client_crl,'server-revoked')
        self.verify_refusal('server-revoked','server','certificate revoked')
        self.deny(self.client(),(0,A))

    def test_expired_crl(self):
        self.set_crl(self.server_crl,'expired')
        self.verify_refusal('expired','client','crl has expired')
        self.deny(self.client(),(0,A))

    def test_future_crl(self):
        self.set_crl(self.client_crl,'future')
        self.verify_refusal('future','server','crl is not yet valid')
        self.deny(self.client(),(0,A))

    def test_tampered_crl(self):
        self.set_crl(self.server_crl,'tampered')
        self.verify_refusal('tampered','client','crl signature failure')
        self.deny(self.client(),(0,A))

    def test_malformed_crl(self):
        self.set_crl(self.server_crl,'malformed')
        self.deny(self.client(),(0,A))

    def test_missing_crl_after_configuration(self):
        c=self.client()
        self.client_crl.unlink()
        self.deny(c,(0,A))

    def test_missing_server_crl(self):
        self.server_crl.unlink()
        self.deny(self.client(),(0,A))

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(CRLAuthorityLab)
    if suite.countTestCases()!=9:
        raise RuntimeError('unexpected CRL test inventory')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful() or result.testsRun!=9 or result.skipped or result.expectedFailures:
        raise SystemExit(1)
