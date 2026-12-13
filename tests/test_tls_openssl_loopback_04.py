"""Native alternate-provider qualification; ephemeral fixture, Debian only."""
import hashlib
import json
import os
from pathlib import Path
import selectors
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from qryptpath.offline_planner import PlanningSession, TEMPLATE
from qryptpath.tls_openssl_loopback_04 import OPENSSL, _hello, _message, observe_openssl
from test_tls_loopback_03 import anchor, leaf


@contextmanager
def server(where, group, stem="ok", protocol="-tls1_3"):
    args = [OPENSSL, "s_server", "-accept", "127.0.0.1:0", "-cert", stem+".pem",
            "-key", stem+".key", protocol, "-groups", group, "-naccept", "1", "-num_tickets", "0"]
    with subprocess.Popen(args, cwd=where, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as p:
        try:
            deadline, data = time.monotonic() + 3, b""
            with selectors.DefaultSelector() as sel:
                sel.register(p.stdout, selectors.EVENT_READ)
                while not any(s.startswith(b"ACCEPT ") for s in data.splitlines()):
                    if not sel.select(max(0, deadline - time.monotonic())):
                        raise ValueError("fixture listener unavailable")
                    piece = os.read(p.stdout.fileno(), 4096)
                    if not piece or len(data)+len(piece) > 8192:
                        raise ValueError("fixture listener output")
                    data += piece
            lines = [s for s in data.splitlines() if s.startswith(b"ACCEPT 127.0.0.1:")]
            if len(lines) != 1:
                raise ValueError("fixture startup address mismatch")
            yield int(lines[0].rsplit(b":", 1)[1]), p
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


class ProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="qp-tls04-")
        cls.addClassCleanup(tmp.cleanup)
        cls.where = Path(tmp.name)
        cls.pem, cls.digest = anchor(cls.where, "root")
        cls.other, cls.other_digest = anchor(cls.where, "other")
        leaf(cls.where, "ok", "127.0.0.1", "1")
        leaf(cls.where, "wrong", "127.0.0.2", "1")
        leaf(cls.where, "expired", "127.0.0.1", "0")
        time.sleep(1.05)

    def call(self, port, ca=None, fingerprint=None):
        return observe_openssl("lab", "gateway", "fixture", "127.0.0.1", port,
                               ca or self.pem, fingerprint or self.digest, authorized=True)

    def test_classical_and_hybrid_actual_handshake(self):
        src = self.where / "provider-inventory.csv"
        src.write_text(TEMPLATE, encoding="utf-8")
        session = PlanningSession()
        initial = session.analyze(src, (60, 120), "lab", authorized=True)
        for group, expected, kind in (("X25519", 29, "classical-group-observed"),
                                      ("X25519MLKEM768", 4588, "hybrid-pqc-group-observed")):
            with self.subTest(group=group):
                with server(self.where, group) as (port, p):
                    result = session.observe_tls_lab("gateway", group, "127.0.0.1", port, self.pem,
                                                     self.digest, authorized=True, provider="openssl-3.5.6")
                    output, _ = p.communicate(timeout=3)
                self.assertEqual(result["group"], group)
                self.assertEqual(result["group_id"], expected)
                self.assertEqual(result["group_classification"], kind)
                self.assertEqual(result["handshake_signature_id"], 0x0403)
                self.assertEqual(result["handshake_signature"], "ecdsa_secp256r1_sha256")
                self.assertFalse(result["pqc_assurance"])
                self.assertFalse(result["migration_authorized"])
                self.assertEqual(result["validation"], "runtime-chain-ip-and-validity")
                self.assertEqual(result["ca_sha256"], self.digest)
                leaf_pem = (self.where / "ok.pem").read_text(encoding="ascii")
                self.assertEqual(result["leaf_sha256"], hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf_pem)).hexdigest())
                path = self.where / (group + ".json")
                session.export_tls_lab(path, plaintext_confirmed=True)
                properties = {v["name"]: v["value"] for v in json.loads(path.read_bytes())["metadata"]["properties"]}
                self.assertEqual(json.loads(properties["qryptpath:tls-local-runtime-observation-04"]), result)
                review = json.loads(properties["qryptpath:tls-inventory-review-03"])
                self.assertEqual([v["asset"] for v in review["linked_contexts"]], ["gateway"])
                self.assertEqual(review["linked_contexts"][0]["inventory_dependencies"], ["ca"])
                self.assertEqual({r["collector"] for r in review["manifest"]}, {"same-connection-openssl-handshake"})
                self.assertEqual(session._report, initial)
                self.assertEqual(p.returncode, 0)
                self.assertIn(b"1 server accepts that finished", output)
                print(json.dumps({k: result[k] for k in ("runtime", "protocol", "cipher_suite", "group",
                                 "group_id", "group_classification", "handshake_signature",
                                 "handshake_signature_id", "leaf_certificate_signature_oid")}), flush=True)

    def test_live_refusals(self):
        for stem, protocol, ca, digest in (
            ("ok", "-tls1_3", self.other, self.other_digest),
            ("wrong", "-tls1_3", self.pem, self.digest),
            ("expired", "-tls1_3", self.pem, self.digest),
            ("ok", "-tls1_2", self.pem, self.digest),
        ):
            with self.subTest(stem=stem, protocol=protocol):
                with server(self.where, "X25519", stem, protocol) as (port, _):
                    with self.assertRaisesRegex(ValueError, "provider refused"):
                        self.call(port, ca, digest)

    def test_scope_and_ca_input_fail_before_provider(self):
        with patch("qryptpath.tls_openssl_loopback_04._command", side_effect=AssertionError("provider called")):
            opts = ("lab", "gateway", "fixture", "127.0.0.1", 1)
            with self.assertRaises(PermissionError):
                observe_openssl(*opts, self.pem, self.digest)
            with self.assertRaisesRegex(ValueError, "literal loopback"):
                observe_openssl(*opts[:3], "192.0.2.1", 1, self.pem, self.digest, authorized=True)
            with self.assertRaisesRegex(ValueError, "one PEM"):
                observe_openssl(*opts, self.pem + self.other, self.digest, authorized=True)
            with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
                observe_openssl(*opts, self.pem, self.other_digest, authorized=True)

    def test_parser_distinguishes_ambiguous_or_incomplete_evidence(self):
        fragment = "<<< TLS 1.3, Handshake [length 0008], Finished\n    14 00 00 04 00 01 02 03\n"
        self.assertEqual(_message(fragment, "Finished", 20), b"\0\1\2\3")
        with self.assertRaises(ValueError):
            _message(fragment + fragment, "Finished", 20)
        with self.assertRaises(ValueError):
            _message(fragment.replace("0008", "0009"), "Finished", 20)
        with self.assertRaises(ValueError):
            _hello(b"\x03\x03" + b"\0"*33)


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(stream=sys.stdout, verbosity=2))
