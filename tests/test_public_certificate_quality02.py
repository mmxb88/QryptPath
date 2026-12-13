"""Regression tests for fingerprint-only legacy evidence, not trust validation."""
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from qryptpath.offline_cbom import build_cbom
from qryptpath.offline_observation_register import ObservationRegister, encode
from qryptpath.offline_observation_review import review
from qryptpath.offline_public_certificates import (
    PublicCertificateAcquisition, collect_file, parse_snapshot, SCHEMA, STATUS_SCHEMA, LEGACY_SERIAL,
)
from qryptpath.pki_native_chain_02 import _tlv


def generate():
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Quality 02 lab")])
    cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(42).not_valid_before(datetime(2026,1,1,tzinfo=timezone.utc)).not_valid_after(datetime(2028,1,1,tzinfo=timezone.utc)).sign(key,hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER),key

def replace_serial(der, octet):
    outer,end=_tlv(der,0,len(der),0x30)
    tbs,end=_tlv(der,outer,end,0x30)
    _,version_end=_tlv(der,tbs,end,0xA0)
    first,last=_tlv(der,version_end,end,0x02)
    assert last-first==1 and der[first]==42
    # Fixture now has a nonpositive serial and invalid signature; no verification claimed.
    return der[:first]+bytes([octet])+der[last:]

def pem(der):
    return b"-----BEGIN CERTIFICATE-----\n"+base64.encodebytes(der)+b"-----END CERTIFICATE-----\n"

class LegacyPublicCertificateTests(unittest.TestCase):
    def setUp(self):
        self.valid,self.key=generate()
        self.negative=replace_serial(self.valid,0xff)
        self.zero=replace_serial(self.valid,0x00)
        self.where=tempfile.TemporaryDirectory()
        self.addCleanup(self.where.cleanup)
        self.p=Path(self.where.name)/"public.pem"

    def run_collect(self, raw):
        self.p.write_bytes(raw)
        return collect_file(self.p,authorized=True)

    def test_ordinary_snapshots_keep_v1(self):
        d=self.run_collect(pem(self.valid))
        self.assertEqual(d["schema"],SCHEMA)
        self.assertEqual(d["total"],1)
        self.assertEqual(len(parse_snapshot(encode(d))["rows"][0]["algorithms"]),2)

    def test_legacy_does_not_call_strict_parser_and_never_becomes_trusted(self):
        with patch("cryptography.x509.load_der_x509_certificate", side_effect=AssertionError("parser must not be called")):
            d=self.run_collect(pem(self.negative)+pem(self.zero)+pem(self.negative))
        self.assertEqual(d["schema"],STATUS_SCHEMA)
        self.assertEqual(d["total"],2)
        self.assertEqual({x["sha256"] for x in d["rows"]},{hashlib.sha256(x).hexdigest() for x in (self.negative,self.zero)})
        v=parse_snapshot(encode(d))
        self.assertEqual(v["metadata_coverage"],dict(metadata_read=0,metadata_unknown=2))
        self.assertTrue(all(r["status"]==LEGACY_SERIAL and not r["algorithms"] for r in v["rows"]))
        self.assertFalse(v["chain_verified"])
        self.assertFalse(v["migration_authorized"])
        self.assertFalse(v["evidence_verified"])

    def test_legacy_cbom_binds_fingerprint_without_fabricated_signature(self):
        d=self.run_collect(pem(self.negative)+pem(self.valid))
        reg=ObservationRegister("a")
        self.assertTrue(reg.add("linux",encode(d),authorized=True))
        fp=hashlib.sha256(self.negative).hexdigest()
        original=parse_snapshot(encode(d))
        self.assertEqual(original["metadata_coverage"],dict(metadata_read=1,metadata_unknown=1))
        decision=review(reg,datetime.now(timezone.utc))
        self.assertEqual(decision["risk_counts"]["unknown-review"],1)
        observed=next(x for x in build_cbom(reg)["components"] if x.get("hashes",[{}])[0].get("content")==fp)
        self.assertNotIn("signatureAlgorithmRef",observed["cryptoProperties"]["certificateProperties"])
        self.assertTrue(any(x["value"]==LEGACY_SERIAL for x in observed["properties"]))
        model=PublicCertificateAcquisition()
        model.load(self.p,authorized=True)
        with self.assertRaisesRegex(ValueError,"algorithm observation unavailable"):
            model.draft(fp,"signature")

    def test_conflicting_import_does_not_enrich_legacy_cbom(self):
        legacy=self.run_collect(pem(self.negative))
        legacy_fp=legacy["rows"][0]["sha256"]
        normal=self.run_collect(pem(self.valid))
        normal["rows"][0]["sha256"]=legacy_fp
        reg=ObservationRegister("a")
        for d in (legacy,normal):
            reg.add("lab",encode(d),authorized=True)
        observed=next(x for x in build_cbom(reg)["components"] if x.get("hashes",[{}])[0].get("content")==legacy_fp)
        self.assertNotIn("signatureAlgorithmRef",observed["cryptoProperties"]["certificateProperties"])
        self.assertTrue(any(x["value"]==LEGACY_SERIAL for x in observed["properties"]))

    def test_no_general_parser_fallback(self):
        with patch("cryptography.x509.load_der_x509_certificate",side_effect=ValueError("strict parser refuses")):
            with self.assertRaisesRegex(ValueError,"strict parser refuses"):
                self.run_collect(pem(self.valid))

    def test_invalid_der_and_private_key_refused(self):
        key=self.key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        malformed=(self.negative[:-1], self.negative+b"\x00", key,
                   bytes.fromhex("300c30030201ff30020600030100"))
        for der in malformed:
            with self.subTest(size=len(der)), self.assertRaises(ValueError):
                self.run_collect(pem(der))
        with self.assertRaises(ValueError):
            self.run_collect(pem(self.valid)+b"-----BEGIN PRIVATE KEY-----\nZGF0YQ==\n-----END PRIVATE KEY-----\n")

    def test_v2_disallows_unknown_status_and_legacy_metadata(self):
        d=self.run_collect(pem(self.negative))
        d["rows"][0]["public_key_oid"]="1.2.3"
        with self.assertRaises(ValueError):
            parse_snapshot(encode(d))
        d["rows"][0]["public_key_oid"]=None
        d["rows"][0]["status"]="invalid-status"
        with self.assertRaises(ValueError):
            parse_snapshot(encode(d))

    def test_consent_gate(self):
        self.p.write_bytes(pem(self.negative))
        with self.assertRaises(PermissionError):
            collect_file(self.p)

if __name__=="__main__":
    unittest.main()
