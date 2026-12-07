"""Known synthetic envelope compatibility with the previous cryptography release."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.backends.openssl.backend import backend
import cryptography
from qryptpath.msp_backup_crypto import encrypt,decrypt

class SecurityRefresh(unittest.TestCase):
    def test_runtime_identity(self):
        self.assertEqual(cryptography.__version__,"51.0.1")
        version=backend.openssl_version_text()
        self.assertTrue(version.startswith("OpenSSL "))
        print("SECURITY_REFRESH_RUNTIME",cryptography.__version__,version,flush=True)
    def test_roundtrip_and_authentication(self):
        key=bytes(range(32))
        context=b"QryptPath/security-refresh/synthetic"
        value=b"fictional backup bytes"
        with patch("qryptpath.msp_backup_crypto.secrets.token_bytes",return_value=bytes(range(12))):
            envelope=encrypt(value,key,context)
        self.assertEqual(decrypt(envelope,key,context),value)
        with self.assertRaises(PermissionError):decrypt(envelope,bytes(reversed(key)),context)
        with self.assertRaises(PermissionError):decrypt(envelope,key,context+b"x")
        with self.assertRaises(PermissionError):decrypt(envelope[:-1]+bytes([envelope[-1]^1]),key,context)
        print("SECURITY_REFRESH_AEAD_OK envelope="+envelope.hex(),flush=True)

if __name__=="__main__":unittest.main(verbosity=2)
