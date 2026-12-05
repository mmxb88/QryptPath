"""Independent OpenSSL/OpenJDK SUN ML-DSA-65 signatures, not TLS."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).with_name('IndependentMLDSA.java').resolve()

class IndependentSignatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory(prefix='qp-signature-')
        cls.addClassCleanup(tmp.cleanup)
        cls.d=Path(tmp.name)
        def command(*args):
            return subprocess.run(args,cwd=cls.d,check=True,capture_output=True,timeout=30)
        print('SIG_ENV',json.dumps(dict(openssl=command('openssl','version').stdout.decode().strip(),
              java=command('java','-version').stderr.decode().strip())),flush=True)
        command('javac','-d',str(cls.d),str(SOURCE))
        (cls.d/'message').write_bytes(b'QryptPath fictional ML-DSA-65 laboratory message\x00\xff')
        (cls.d/'changed').write_bytes((cls.d/'message').read_bytes()+b'!')
        for name in ('openssl','other'):
            command('openssl','genpkey','-algorithm','ML-DSA-65','-out',name+'.key')
            command('openssl','pkey','-in',name+'.key','-pubout','-outform','DER','-out',name+'.der')
        command('openssl','pkeyutl','-sign','-rawin','-inkey','openssl.key','-in','message','-out','openssl.sig')
        command('java','-cp',str(cls.d),'IndependentMLDSA','sign','message','java.der','java.sig')
        for name in ('java','openssl'):
            signature=(cls.d/(name+'.sig')).read_bytes()
            if len(signature)!=3309: raise AssertionError('unexpected signature length')
            corrupt=bytearray(signature)
            corrupt[0]^=1
            (cls.d/(name+'.bad')).write_bytes(corrupt)
        print('SIG_PUBLIC_EVIDENCE',json.dumps({n:hashlib.sha256((cls.d/n).read_bytes()).hexdigest()
                  for n in ('message','openssl.der','openssl.sig','java.der','java.sig')}),flush=True)

    def verify(self,engine,message,key,signature,expected):
        if engine=='java':
            cmd=['java','-cp',str(self.d),'IndependentMLDSA','verify',message,key,signature]
        else:
            cmd=['openssl','pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',key,
                 '-in',message,'-sigfile',signature]
        r=subprocess.run(cmd,cwd=self.d,capture_output=True,text=True,timeout=30)
        if engine=='java':
            self.assertIn('SUN_MLDSA65_VERIFY '+str(expected).lower(),r.stdout)
        else:
            self.assertIn('Signature Verified Successfully' if expected else 'Signature Verification Failure',
                          r.stdout+r.stderr)
        self.assertEqual(r.returncode,0 if expected else 1,r.stdout+r.stderr)
        print('SIG_CASE',json.dumps(dict(engine=engine,message=message,key=key,signature=signature,
                expected=expected,exit=r.returncode)),flush=True)

    def test_openssl_to_java(self):
        self.verify('java','message','openssl.der','openssl.sig',True)
    def test_java_to_openssl(self):
        self.verify('openssl','message','java.der','java.sig',True)
    def test_java_rejects_wrong_message(self):
        self.verify('java','changed','openssl.der','openssl.sig',False)
    def test_openssl_rejects_wrong_message(self):
        self.verify('openssl','changed','java.der','java.sig',False)
    def test_java_rejects_wrong_key(self):
        self.verify('java','message','other.der','openssl.sig',False)
    def test_openssl_rejects_wrong_key(self):
        self.verify('openssl','message','other.der','java.sig',False)
    def test_java_rejects_corrupt_signature(self):
        self.verify('java','message','openssl.der','openssl.bad',False)
    def test_openssl_rejects_corrupt_signature(self):
        self.verify('openssl','message','java.der','java.bad',False)

if __name__=='__main__': unittest.main(verbosity=2)
