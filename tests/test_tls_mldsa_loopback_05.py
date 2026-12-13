"""Debian native TLS05: separate CertificateVerify from certificate issuer signature."""
import json
from pathlib import Path
import ssl
import sys
import tempfile
import unittest

from qryptpath.offline_planner import PlanningSession, TEMPLATE
from qryptpath.tls_openssl_loopback_04 import _certificate_verify, observe_openssl
from test_tls_loopback_03 import anchor, command
from test_tls_openssl_loopback_04 import server

EC_OID = "1.2.840.10045.4.3.2"
ML44_OID = "2.16.840.1.101.3.4.3.17"
ML44 = 0x0904
EC = 0x0403
HYBRID = "X25519MLKEM768"


def key_arguments(key):
    return ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1") if key == "ec" else ("-newkey", "ML-DSA-44")


def make_ca(where, stem, key):
    command(where, "req", "-x509", *key_arguments(key), "-nodes", "-days", "1",
            "-subj", "/CN=TLS05 ephemeral " + stem, "-out", stem+".pem", "-keyout", stem+".key",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    return get_anchor(where, stem)


def get_anchor(where, stem):
    from hashlib import sha256
    pem = (where / (stem + ".pem")).read_text(encoding="ascii")
    return pem, sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def issue_leaf(where, stem, issuer, key, ip="127.0.0.1"):
    (where / (stem+".ext")).write_text(
        "subjectAltName=IP:" + ip + "\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n", encoding="ascii")
    command(where, "req", "-new", *key_arguments(key), "-nodes", "-subj", "/CN=TLS05 ephemeral leaf",
            "-keyout", stem+".key", "-out", stem+".csr")
    command(where, "x509", "-req", "-in", stem+".csr", "-CA", issuer+".pem",
            "-CAkey", issuer+".key", "-days", "1", "-set_serial",
            {"ml-leaf": "11", "ec-leaf": "22", "wrong": "33"}[stem],
            "-extfile", stem+".ext", "-out", stem+".pem")


class TLS05(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="qp-tls05-")
        cls.addClassCleanup(temp.cleanup)
        cls.where = Path(temp.name)
        cls.ec_ca = make_ca(cls.where, "ec-ca", "ec")
        cls.ml_ca = make_ca(cls.where, "ml-ca", "ml")
        issue_leaf(cls.where, "ml-leaf", "ec-ca", "ml")
        issue_leaf(cls.where, "ec-leaf", "ml-ca", "ec")
        issue_leaf(cls.where, "wrong", "ec-ca", "ml", "127.0.0.2")

    def test_hybrid_with_mldsa44_certificate_verify_not_issuer_signature(self):
        source = self.where / "inventory.csv"
        source.write_text(TEMPLATE, encoding="utf-8")
        session = PlanningSession()
        plan = session.analyze(source, (60, 120), "lab05", authorized=True)
        for stem, ca, expected_id, expected_name, expected_class, oid in (
            ("ml-leaf", self.ec_ca, ML44, "mldsa44", "post-quantum-signature-observed", EC_OID),
            ("ec-leaf", self.ml_ca, EC, "ecdsa_secp256r1_sha256", "classical-signature-observed", ML44_OID),
        ):
            with self.subTest(stem=stem):
                with server(self.where, HYBRID, stem) as (port, p):
                    result = session.observe_tls_lab("gateway", stem, "127.0.0.1", port, *ca,
                                                     authorized=True, provider="openssl-3.5.6")
                    output, _ = p.communicate(timeout=3)
                self.assertEqual(p.returncode, 0)
                self.assertIn(b"1 server accepts that finished", output)
                self.assertEqual((result["group"], result["group_id"]), (HYBRID, 4588))
                self.assertEqual(result["handshake_signature_id"], expected_id)
                self.assertEqual(result["handshake_signature"], expected_name)
                self.assertEqual(result["handshake_signature_classification"], expected_class)
                self.assertEqual(result["leaf_certificate_signature_oid"], oid)
                self.assertFalse(result["pqc_assurance"])
                self.assertFalse(result["migration_authorized"])
                output = self.where / (stem+".json")
                session.export_tls_lab(output, plaintext_confirmed=True)
                props = {v["name"]: v["value"] for v in json.loads(output.read_bytes())["metadata"]["properties"]}
                self.assertEqual(json.loads(props["qryptpath:tls-local-runtime-observation-04"]), result)
                link = json.loads(props["qryptpath:tls-inventory-review-03"])["linked_contexts"][0]
                self.assertEqual((link["asset"], link["inventory_dependencies"]), ("gateway", ["ca"]))
                self.assertEqual(session._report, plan)
                print(json.dumps({k: result[k] for k in ("protocol", "cipher_suite", "group", "group_id",
                    "handshake_signature", "handshake_signature_id", "handshake_signature_classification",
                    "leaf_certificate_signature_oid")}), flush=True)

    def test_mldsa_key_does_not_bypass_trust_or_peer_ip(self):
        for stem, ca in (("ml-leaf", self.ml_ca), ("wrong", self.ec_ca)):
            with self.subTest(stem=stem), server(self.where, HYBRID, stem) as (port, _):
                with self.assertRaisesRegex(ValueError, "provider refused"):
                    observe_openssl("lab05", "gateway", stem, "127.0.0.1", port, *ca,
                                    authorized=True)

    def test_closed_classification_of_unknown_scheme(self):
        small = b"\xff\xfe\x00\x01\x00"
        detail = _certificate_verify(small)
        self.assertEqual(detail["handshake_signature_id"], 65534)
        self.assertIsNone(detail["handshake_signature"])
        self.assertEqual(detail["handshake_signature_classification"], "unknown")
        with self.assertRaises(ValueError):
            _certificate_verify(b"\x09\x04\x00\x01\x00")


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(stream=sys.stdout, verbosity=2))
