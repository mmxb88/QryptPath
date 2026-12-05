import hashlib
import unittest
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID, ObjectIdentifier
from tpm_ek_evidence import verify, EK, ATTRS

NOW = datetime.now(timezone.utc)

class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ek = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Synthetic root')])
        cls.root = cls.root_cert()
        cls.pin = hashlib.sha256(cls.root).hexdigest()
        cls.spki = cls.ek.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)

    @staticmethod
    def ku(ca=False, sign=False):
        return x509.KeyUsage(sign,False,not ca,False,False,ca,ca,False,False)

    @classmethod
    def builder(cls,key,subject,days=1):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(cls.name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(NOW-timedelta(days=2)).not_valid_after(NOW+timedelta(days=days)))

    @classmethod
    def root_cert(cls,ca=True):
        return (cls.builder(cls.ca,cls.name).add_extension(x509.BasicConstraints(ca,None),True)
                .add_extension(cls.ku(ca),True).sign(cls.ca,hashes.SHA256()).public_bytes(Encoding.DER))

    def leaf(self,*,signer=None,days=1,eku=EK,sign=False,missing=False,extra=False):
        attrs=[x509.NameAttribute(o,'synthetic') for o in sorted(ATTRS,key=lambda o:o.dotted_string)]
        if missing: attrs.pop()
        b=(self.builder(self.ek,x509.Name([]),days).add_extension(x509.BasicConstraints(False,None),True)
           .add_extension(self.ku(sign=sign),True).add_extension(x509.ExtendedKeyUsage([eku]),False)
           .add_extension(x509.SubjectAlternativeName([x509.DirectoryName(x509.Name(attrs))]),True))
        if extra: b=b.add_extension(x509.UnrecognizedExtension(ObjectIdentifier('1.2.3.4'),b'\x05\x00'),True)
        return b.sign(signer or self.ca,hashes.SHA256()).public_bytes(Encoding.DER)

    def check(self,expected=False,**changes):
        args=dict(leaf_der=self.leaf(),root_der=self.root,root_pin=self.pin,observed_spki=self.spki,now=NOW)
        args.update(changes); result=verify(**args)
        self.assertIs(result['evidence_verified'],expected)
        for field in ('possession_verified','hardware_verified','provisioning_authorized','runtime_authorized'):
            self.assertIs(result[field],False)

    def test_valid(self): self.check(True)
    def test_wrong_pin(self): self.check(root_pin='0'*64)
    def test_wrong_signature(self): self.check(leaf_der=self.leaf(signer=self.other))
    def test_expired(self): self.check(leaf_der=self.leaf(days=-1))
    def test_wrong_purpose(self): self.check(leaf_der=self.leaf(eku=ObjectIdentifier('1.3.6.1.5.5.7.3.1')))
    def test_signing_ek(self): self.check(leaf_der=self.leaf(sign=True))
    def test_missing_metadata(self): self.check(leaf_der=self.leaf(missing=True))
    def test_unknown_extension(self): self.check(leaf_der=self.leaf(extra=True))
    def test_wrong_public_key(self): self.check(observed_spki=self.other.public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo))
    def test_not_ca(self):
        root=self.root_cert(False); self.check(root_der=root,root_pin=hashlib.sha256(root).hexdigest())
    def test_malformed(self): self.check(leaf_der=b'bad')
    def test_trailing_data(self): self.check(leaf_der=self.leaf()+b'\0')

if __name__=='__main__': unittest.main(verbosity=2)
