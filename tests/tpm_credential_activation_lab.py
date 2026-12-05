"""Dedicated synthetic simulators; no hardware device or manufacturer trust."""
import hashlib
import subprocess
import unittest
from unittest.mock import patch
from datetime import datetime,timedelta,timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,load_pem_public_key
from cryptography.x509.oid import NameOID
import tpm_sim_authority_lab as sim
from tpm_ek_evidence import EK,ATTRS
from tpm_credential_challenge import Challenge,ak_name

class Device:
    def __init__(self,cleanup):
        self.worker=sim.Lab()
        cleanup(self.worker.doCleanups)
        self.worker.setUp()
        self.p=self.worker.base
        self.run('createek','-c','0x81010001','-G','rsa','-u','ek.pub')
        self.run('flushcontext','-t')
        self.run('readpublic','-c','0x81010001','-f','pem','-o','ek.pem')
        self.key=load_pem_public_key((self.p/'ek.pem').read_bytes())
        self.spki=self.key.public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
        for i,handle in ((1,'0x81010002'),(2,'0x81010003')):
            self.run('createak','-C','0x81010001','-c',f'ak{i}.ctx','-G','rsa','-g','sha256',
                '-s','rsassa','-u',f'ak{i}.pub','-n',f'ak{i}.name')
            self.run('evictcontrol','-C','o','-c',f'ak{i}.ctx',handle)
            self.run('flushcontext','-t')
        self.public=(self.p/'ak1.pub').read_bytes()
        assert ak_name(self.public)==(self.p/'ak1.name').read_bytes()

    def run(self,tool,*args,ok=True):
        p=subprocess.run(['tpm2_'+tool,'-T','swtpm:path='+str(self.worker.sock),*args],
            cwd=self.p,capture_output=True,timeout=10)
        if ok and p.returncode:
            raise AssertionError(tool+': '+p.stderr.decode(errors='replace')[-1200:])
        return p.returncode

    def activate(self,blob,handle='0x81010002',ok=True):
        (self.p/'challenge').write_bytes(blob)
        out=self.p/'response'
        out.unlink(missing_ok=True)
        self.run('startauthsession','--policy-session','-S','session.ctx')
        try:
            self.run('policysecret','-S','session.ctx','-c','e')
            status=self.run('activatecredential','-c',handle,'-C','0x81010001',
                '-i','challenge','-o','response','-P','session:session.ctx',ok=ok)
            if ok:
                return out.read_bytes()
            if status==0 or out.exists():
                raise AssertionError('unexpected activation')
        finally:
            self.run('flushcontext','session.ctx',ok=False)
            out.unlink(missing_ok=True)

class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dev=Device(cls.addClassCleanup)
        cls.other=Device(cls.addClassCleanup)
        ca=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=datetime.now(timezone.utc)
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Synthetic EK root')])
        def builder(key,subject):
            return (x509.CertificateBuilder().subject_name(subject).issuer_name(name)
                .public_key(key).serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)))
        cls.root=(builder(ca.public_key(),name).add_extension(x509.BasicConstraints(True,None),True)
            .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True)
            .sign(ca,hashes.SHA256()).public_bytes(Encoding.DER))
        cls.pin=hashlib.sha256(cls.root).hexdigest()
        attrs=[x509.NameAttribute(o,'synthetic') for o in sorted(ATTRS,key=lambda o:o.dotted_string)]
        cls.leaf=(builder(cls.dev.key,x509.Name([])).add_extension(x509.BasicConstraints(False,None),True)
            .add_extension(x509.KeyUsage(False,False,True,False,False,False,False,False,False),True)
            .add_extension(x509.ExtendedKeyUsage([EK]),False)
            .add_extension(x509.SubjectAlternativeName([x509.DirectoryName(x509.Name(attrs))]),True)
            .sign(ca,hashes.SHA256()).public_bytes(Encoding.DER))

    def setUp(self):
        self.c=Challenge()
        self.args=(self.leaf,self.root,self.pin,self.dev.spki,self.dev.public)

    def finish(self,token,response,*,pub=None,spki=None,expected=False):
        r=self.c.complete(token,self.dev.public if pub is None else pub,
            self.dev.spki if spki is None else spki,response)
        self.assertIs(r['activation_verified'],expected)
        for k in ('hardware_verified','provisioning_authorized','runtime_authorized'):
            self.assertIs(r[k],False)

    def test_activation_and_replay(self):
        token,blob=self.c.issue(*self.args)
        secret=self.dev.activate(blob)
        self.finish(token,secret,expected=True)
        self.finish(token,secret)

    def test_wrong_ak_on_same_tpm(self):
        token,blob=self.c.issue(*self.args)
        self.dev.activate(blob,'0x81010003',ok=False)
        self.finish(token,b'')

    def test_wrong_ek_with_other_tpm_ak(self):
        # Target the other TPM's valid AK Name but encrypt to first TPM's EK.
        token,blob=self.c.issue(*self.args[:4],self.other.public)
        self.other.activate(blob,ok=False)
        self.finish(token,b'',pub=self.other.public)

    def test_wrong_response_consumes(self):
        token,blob=self.c.issue(*self.args)
        response=self.dev.activate(blob)
        self.finish(token,b'\0'*32)
        self.finish(token,response)

    def test_wrong_token_consumes(self):
        token,blob=self.c.issue(*self.args)
        response=self.dev.activate(blob)
        self.finish('bad',response)
        self.finish(token,response)

    def test_expired(self):
        token,blob=self.c.issue(*self.args)
        response=self.dev.activate(blob)
        with patch('tpm_credential_challenge.time.monotonic',return_value=float('inf')):
            self.finish(token,response)

    def test_fresh_challenge(self):
        token,blob=self.c.issue(*self.args)
        response=self.dev.activate(blob)
        self.finish(token,response,expected=True)
        token2,blob2=self.c.issue(*self.args)
        self.assertNotEqual(token,token2)
        self.assertNotEqual(blob,blob2)
        response2=self.dev.activate(blob2)
        self.assertNotEqual(response,response2)
        self.finish(token2,response)

    def test_wrong_bound_public(self):
        token,blob=self.c.issue(*self.args)
        response=self.dev.activate(blob)
        self.finish(token,response,pub=(self.dev.p/'ak2.pub').read_bytes())

    def test_bad_ek_evidence(self):
        with self.assertRaises(PermissionError):
            self.c.issue(self.leaf,self.root,'0'*64,self.dev.spki,self.dev.public)

    def test_pending_and_bad_template(self):
        with self.assertRaises(ValueError): self.c.issue(*self.args[:4],self.dev.public+b'\0')
        token,blob=self.c.issue(*self.args)
        with self.assertRaises(PermissionError): self.c.issue(*self.args)
        self.finish(token,self.dev.activate(blob),expected=True)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==10
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=10 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
