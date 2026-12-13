"""TLS06: new native ML-DSA-65 coverage and separate per-session evidence."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest

from qryptpath.offline_planner import PlanningSession, TEMPLATE
from qryptpath.tls_session_comparison_06 import compare
from test_tls_loopback_03 import command
from test_tls_mldsa_loopback_05 import make_ca, issue_leaf
from test_tls_openssl_loopback_04 import server

STAMP = "%Y-%m-%dT%H:%M:%SZ"


class TLS06(unittest.TestCase):
    def test_native_distinct_classical_and_hybrid_mldsa65_captures(self):
        with tempfile.TemporaryDirectory(prefix="qp-tls06-") as area:
            where = Path(area)
            ca = make_ca(where, "ec-ca", "ec")
            issue_leaf(where, "ec-leaf", "ec-ca", "ec")
            (where / "mldsa65.ext").write_text(
                "subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n"
                "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n", encoding="ascii")
            command(where, "req", "-new", "-newkey", "ML-DSA-65", "-nodes",
                    "-subj", "/CN=TLS06 synthetic leaf", "-keyout", "mldsa65.key", "-out", "mldsa65.csr")
            command(where, "x509", "-req", "-in", "mldsa65.csr", "-CA", "ec-ca.pem",
                    "-CAkey", "ec-ca.key", "-days", "1", "-set_serial", "61",
                    "-extfile", "mldsa65.ext", "-out", "mldsa65.pem")
            source = where / "inventory.csv"
            source.write_text(TEMPLATE, encoding="utf-8")
            session = PlanningSession()
            original = session.analyze(source, (60, 120), "lab06", authorized=True)
            observations = []
            for group, leaf_name, context, expected_sig in (
                ("X25519", "ec-leaf", "classical", "ecdsa_secp256r1_sha256"),
                ("X25519MLKEM768", "mldsa65", "hybrid-pq-signature", "mldsa65"),
            ):
                with server(where, group, leaf_name) as (port, proc):
                    r = session.observe_tls_lab("gateway", context, "127.0.0.1", port, *ca,
                                                authorized=True, provider="openssl-3.5.6")
                    output, _ = proc.communicate(timeout=3)
                self.assertEqual(proc.returncode, 0)
                self.assertIn(b"1 server accepts that finished", output)
                self.assertEqual((r["group"], r["handshake_signature"]), (group, expected_sig))
                self.assertEqual(r["leaf_certificate_signature_oid"], "1.2.840.10045.4.3.2")
                self.assertEqual(r["peer_presented_certificate_sha256"], [r["leaf_sha256"]])
                self.assertIsNone(r["verified_chain_sha256"])
                self.assertEqual(r["witness_coverage"]["certificate_issuer_identity"], "not-exported-by-provider")
                self.assertFalse(r["pqc_assurance"])
                annex = where / (context + ".json")
                session.export_tls_lab(annex, plaintext_confirmed=True)
                props = {x["name"]: x["value"] for x in json.loads(annex.read_bytes())["metadata"]["properties"]}
                self.assertEqual(json.loads(props["qryptpath:tls-local-runtime-observation-04"]), r)
                self.assertEqual(session._report, original)
                observations.append(r)
                print(json.dumps({k: r[k] for k in ("protocol", "cipher_suite", "group", "group_id",
                      "handshake_signature", "handshake_signature_id", "handshake_signature_classification",
                      "leaf_certificate_signature_oid", "witness_coverage")}), flush=True)
            self.assertEqual(observations[1]["handshake_signature_id"], 0x0905)
            self.assertEqual(observations[1]["handshake_signature_classification"], "post-quantum-signature-observed")
            now = datetime.now(timezone.utc)
            options = dict(as_of=now.strftime(STAMP), max_age_seconds=60)
            review = compare("lab06", observations, **options)
            self.assertTrue(review["row_scopes_differ"])
            self.assertEqual({r["freshness"] for r in review["rows"]}, {"current-by-policy"})
            self.assertEqual(len({r["capture_id"] for r in review["rows"]}), 2)
            self.assertEqual(len({r["capture_sha256"] for r in review["rows"]}), 2)
            self.assertFalse(review["attested"])
            self.assertFalse(review["pqc_assurance"])
            stale = compare("lab06", observations, as_of=(now+timedelta(minutes=2)).strftime(STAMP), max_age_seconds=60)
            self.assertEqual({r["freshness"] for r in stale["rows"]}, {"stale"})
            with self.assertRaisesRegex(ValueError, "tenant"):
                compare("another-tenant", observations, **options)
            with self.assertRaisesRegex(ValueError, "duplicated"):
                compare("lab06", [observations[0], observations[0]], **options)
            changed = observations[0] | {"context": "incorrect-context"}
            with self.assertRaisesRegex(ValueError, "changed capture"):
                compare("lab06", [changed], **options)


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(stream=sys.stdout, verbosity=2))
