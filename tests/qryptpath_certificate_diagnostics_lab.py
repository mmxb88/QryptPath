import base64
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from qryptpath.offline_certificate_diagnostics import comparison, inspect_bundle


class CertificateDiagnosticsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab only")])
        now = datetime.now(timezone.utc)
        cls.der = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(42)
                   .not_valid_before(now - timedelta(days=1))
                   .not_valid_after(now + timedelta(days=1)).sign(key, None)
                   .public_bytes(serialization.Encoding.DER))

    def inspect(self, *blocks, extra=b"", authorized=True):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "roots.pem"
            p.write_bytes(b"".join(b"-----BEGIN CERTIFICATE-----\n" +
                                    base64.b64encode(b) +
                                    b"\n-----END CERTIFICATE-----\n" for b in blocks) + extra)
            return inspect_bundle(p, authorized=authorized)

    def test_valid_duplicates_are_deduplicated(self):
        result = self.inspect(self.der, self.der)
        self.assertTrue(result["complete"])
        self.assertEqual(len(result["rows"]), 1)
        self.assertEqual(result["rows"][0]["serial_status"], "positive")

    def test_interrupted_file_does_not_become_empty_baseline(self):
        with self.assertRaises(ValueError):
            self.inspect(self.der, extra=b"-----BEGIN CERTIFICATE-----\n")

    def test_one_rejected_certificate_remains_observed(self):
        # Synthetic DER only; the fixture's edited signature is not trusted.
        self.assertEqual(self.der.count(b"\x02\x01\x2a"), 1)
        negative = self.der.replace(b"\x02\x01\x2a", b"\x02\x01\xff", 1)
        zero = self.der.replace(b"\x02\x01\x2a", b"\x02\x01\x00", 1)
        real = x509.load_der_x509_certificate
        def reject(der):
            if der in (negative, zero):
                raise ValueError("future decoder rejection")
            return real(der)
        with mock.patch.object(x509, "load_der_x509_certificate", side_effect=reject):
            result = self.inspect(self.der, negative, zero)
        self.assertFalse(result["complete"])
        self.assertFalse(result["deletion_verified"])
        self.assertEqual(len(result["rows"]), 3)
        self.assertEqual({r["serial_status"] for r in result["rows"] if r["status"] == "unparsed"},
                         {"negative", "zero"})

    def test_incomplete_is_not_mass_removal(self):
        baseline = self.inspect(self.der)
        with mock.patch.object(x509, "load_der_x509_certificate", side_effect=ValueError):
            failed = self.inspect(b"\x30\x01\x00")
        with self.assertRaises(ValueError):
            comparison(baseline, failed)
        result = comparison(baseline, failed, same_scope=True)
        self.assertIsNone(result["not_reobserved"])
        self.assertIsNone(result["added"])
        self.assertFalse(result["deletion_verified"])


    def test_requires_authorization(self):
        with self.assertRaises(PermissionError):
            self.inspect(self.der, authorized=False)


if __name__ == "__main__":
    unittest.main()

