"""Offline synthetic PKI, OpenSSL-issued ML-DSA chain, independent SUN PKIX."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE=Path(__file__).with_name('IndependentMLDSAPKI.java').resolve()
ENV=dict(os.environ,LC_ALL='C',OPENSSL_CONF=os.devnull)

class IndependentPKI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory(prefix='qp-pki-')
        cls.addClassCleanup(tmp.cleanup)
        cls.d=Path(tmp.name)
        def cmd(*args):
            return subprocess.run(args,cwd=cls.d,env=ENV,capture_output=True,check=True,timeout=30)
        cmd('javac','-d',str(cls.d),str(SOURCE))
        print('PKI_ENV',json.dumps(dict(openssl=cmd('openssl','version').stdout.decode().strip(),
            java=cmd('java','-version').stderr.decode().strip())),flush=True)
        for ca in ('root','other'):
            cmd('openssl','req','-x509','-newkey','ML-DSA-65','-nodes','-keyout',ca+'.key','-out',ca+'.pem',
                '-subj','/CN=QryptPath fictional '+ca,'-days','2',
                '-addext','basicConstraints=critical,CA:TRUE,pathlen:1',
                '-addext','keyUsage=critical,keyCertSign,cRLSign',
                '-addext','subjectKeyIdentifier=hash')
        for name,parent,serial,subject,extension in (
            ('inter','root','2','QryptPath fictional intermediate','basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'),
            ('leaf','inter','3','qryptpath.local','basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:qryptpath.local\n')):
            cmd('openssl','req','-new','-newkey','ML-DSA-65','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+subject)
            (cls.d/(name+'.ext')).write_text(extension+'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
            cmd('openssl','x509','-req','-in',name+'.csr','-CA',parent+'.pem','-CAkey',parent+'.key',
                '-set_serial',serial,'-days','1','-extfile',name+'.ext','-out',name+'.pem')
        for name in ('root','inter','leaf','other'):
            cmd('openssl','x509','-in',name+'.pem','-outform','DER','-out',name+'.der')
        damaged=bytearray((cls.d/'leaf.der').read_bytes())
        damaged[-1]^=1
        (cls.d/'bad.der').write_bytes(damaged)
        cmd('openssl','x509','-inform','DER','-in','bad.der','-out','bad.pem')
        print('PKI_CERT_DIGESTS',json.dumps({name:hashlib.sha256((cls.d/(name+'.der')).read_bytes()).hexdigest()
            for name in ('root','inter','leaf','other','bad')}),flush=True)

    def verify(self,engine,expected,root='root',inter='inter',leaf='leaf',host='qryptpath.local'):
        if engine=='java':
            args=['java','-cp',str(self.d),'IndependentMLDSAPKI',root+'.der',inter+'.der' if inter else '-',leaf+'.der',host]
        else:
            args=['openssl','verify','-x509_strict','-check_ss_sig','-purpose','sslserver','-verify_hostname',host,
                  '-no-CApath','-no-CAstore','-CAfile',root+'.pem']
            if inter: args+=['-untrusted',inter+'.pem']
            args+=[leaf+'.pem']
        r=subprocess.run(args,cwd=self.d,env=ENV,capture_output=True,text=True,timeout=30)
        if engine=='java':
            self.assertEqual(r.returncode,0 if expected else 1,r.stdout+r.stderr)
            self.assertIn('SUN_PKIX_MLDSA65 '+('ACCEPT' if expected else 'REJECT'),r.stdout)
        elif expected:
            self.assertEqual(r.returncode,0,r.stdout+r.stderr)
            self.assertIn(leaf+'.pem: OK',r.stdout)
        else:
            self.assertEqual(r.returncode,2,r.stdout+r.stderr)
            self.assertIn('verification failed',r.stderr)
        print('PKI_CASE',json.dumps(dict(engine=engine,expected=expected,root=root,inter=inter,
              leaf=leaf,host=host,exit=r.returncode,diagnostic=(r.stdout+r.stderr).strip())),flush=True)
    def test_java_valid(self): self.verify('java',True)
    def test_openssl_valid(self): self.verify('openssl',True)
    def test_java_unknown_root(self): self.verify('java',False,root='other')
    def test_openssl_unknown_root(self): self.verify('openssl',False,root='other')
    def test_java_missing_intermediate(self): self.verify('java',False,inter=None)
    def test_openssl_missing_intermediate(self): self.verify('openssl',False,inter=None)
    def test_java_wrong_hostname(self): self.verify('java',False,host='wrong.local')
    def test_openssl_wrong_hostname(self): self.verify('openssl',False,host='wrong.local')
    def test_java_corrupt_signature(self): self.verify('java',False,leaf='bad')
    def test_openssl_corrupt_signature(self): self.verify('openssl',False,leaf='bad')

if __name__=='__main__': unittest.main(verbosity=2)
