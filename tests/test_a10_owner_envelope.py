import json
import sys
import unittest
from pathlib import Path
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'packaging/windows'))
import seal_a10_owner_review as s

class OwnerEnvelopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.other=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.data=b'fictional installer, not executable'
        cls.receipt=s.canonical(dict(schema='qryptpath-a10-installed-evidence-1',source='a'*40,files=166,
            installer_sha256=s.sha(cls.data),executable_sha256='b'*64,
            existing_destination_refused=True,extended_diagnostics_verified=True,
            external_data_preserved=True,untracked_data_preserved=True,
            service_installed=False,redistribution_authorized=False))
    def setUp(self):
        self.sealed=s.seal_bytes(self.data,self.receipt,self.key.public_key())
    def test_exact_roundtrip(self):
        self.assertEqual(s.open_bytes(self.sealed,self.receipt,self.key,s.sha(self.sealed)),self.data)
    def test_wrong_recipient(self):
        with self.assertRaises(ValueError):s.open_bytes(self.sealed,self.receipt,self.other,s.sha(self.sealed))
    def test_tampered_ciphertext(self):
        changed=self.sealed[:-1]+bytes([self.sealed[-1]^1])
        with self.assertRaises(ValueError):s.open_bytes(changed,self.receipt,self.key,s.sha(self.sealed))
        with self.assertRaises(InvalidTag):s.open_bytes(changed,self.receipt,self.key,s.sha(changed))
    def test_wrong_receipt(self):
        r=json.loads(self.receipt);r['source']='c'*40
        with self.assertRaises(ValueError):s.open_bytes(self.sealed,s.canonical(r),self.key,s.sha(self.sealed))
    def test_wrong_installer(self):
        with self.assertRaises(ValueError):s.seal_bytes(self.data+b'!',self.receipt,self.key.public_key())
    def test_incomplete_qualification(self):
        r=json.loads(self.receipt);r['extended_diagnostics_verified']=False
        with self.assertRaises(ValueError):s.seal_bytes(self.data,s.canonical(r),self.key.public_key())
    def test_refuse_publication_scope(self):
        r=json.loads(self.receipt);r['redistribution_authorized']=True
        with self.assertRaises(ValueError):s.seal_bytes(self.data,s.canonical(r),self.key.public_key())

if __name__=='__main__':unittest.main()
