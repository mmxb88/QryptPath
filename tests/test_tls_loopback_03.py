"""Real TLS 1.3 localhost fixture with no writes to OS trust stores."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from qryptpath.offline_planner import PlanningSession, TEMPLATE
from qryptpath.tls_loopback_evidence_03 import observe

OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"


def command(where, *argv):
    subprocess.run([OPENSSL, *argv], cwd=where, check=True, capture_output=True,
                   timeout=15, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)


def anchor(where, stem):
    command(where, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", stem + ".key", "-out", stem + ".pem", "-nodes", "-days", "1",
            "-subj", "/CN=QryptPath TLS03 disposable CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    pem = (where / (stem + ".pem")).read_text(encoding="ascii")
    return pem, hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def leaf(where, stem, ip, days):
    extension = where / (stem + ".ext")
    extension.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                         "extendedKeyUsage=serverAuth\nsubjectAltName=IP:" + ip + "\n", encoding="ascii")
    command(where, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", stem + ".key", "-out", stem + ".csr", "-nodes", "-subj", "/CN=TLS03 ephemeral leaf")
    command(where, "x509", "-req", "-in", stem + ".csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-set_serial", str({"ok": 1, "wrong": 2, "expired": 3}[stem]), "-days", days,
            "-extfile", extension.name, "-out", stem + ".pem")


@contextmanager
def listener(where, stem, *, version=ssl.TLSVersion.TLSv1_3):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = version
    ctx.num_tickets = 0
    ctx.load_cert_chain(where / (stem + ".pem"), where / (stem + ".key"))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        s.settimeout(4)
        evidence = []
        def serve():
            try:
                with s.accept()[0] as peer:
                    peer.settimeout(3)
                    with ctx.wrap_socket(peer, server_side=True) as tls:
                        observed = (tls.version(), tls.cipher()[0])
                        try:
                            content = tls.recv(1)
                        except (ConnectionResetError, ssl.SSLEOFError):
                            content = b""  # peer closed after handshake, before any byte
                        evidence.append((*observed, content))
            except OSError:
                evidence.append("refused")
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield s.getsockname()[1], evidence
        finally:
            thread.join(5)
            if thread.is_alive():
                raise RuntimeError("fixture thread failed to terminate")


class NativeLoopback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not hasattr(ssl.SSLSocket, "get_verified_chain"):
            raise RuntimeError("verified chain API missing")
        temp = tempfile.TemporaryDirectory(prefix="qp-tls03-")
        cls.addClassCleanup(temp.cleanup)
        cls.where = Path(temp.name)
        cls.pem, cls.fingerprint = anchor(cls.where, "root")
        cls.other, cls.other_fingerprint = anchor(cls.where, "other")
        leaf(cls.where, "ok", "127.0.0.1", "1")
        leaf(cls.where, "wrong", "127.0.0.2", "1")
        leaf(cls.where, "expired", "127.0.0.1", "0")
        time.sleep(1.05)

    def observe(self, port, *args, **opts):
        return observe("lab", "gateway", "fixture", "127.0.0.1", port,
                       *(args or (self.pem, self.fingerprint)), authorized=True, **opts)

    def test_native_validation_graph_cbom_and_plan(self):
        src = self.where / "inventory.csv"
        src.write_text(TEMPLATE, encoding="utf-8")
        session = PlanningSession()
        baseline = session.analyze(src, (60, 120), "lab", authorized=True)
        with listener(self.where, "ok") as (port, server):
            result = session.observe_tls_lab("gateway", "fixture", "127.0.0.1", port, self.pem,
                                             self.fingerprint, authorized=True)
        self.assertEqual(server, [("TLSv1.3", result["cipher_suite"], b"")])
        self.assertEqual(result["validation"], "runtime-chain-ip-and-validity")
        self.assertEqual(result["ca_sha256"], result["verified_chain_sha256"][-1])
        self.assertEqual(result["leaf_sha256"], result["verified_chain_sha256"][0])
        self.assertEqual(len(result["verified_chain_sha256"]), 2)
        self.assertFalse(result["pqc_assurance"])
        self.assertFalse(result["migration_authorized"])
        if not hasattr(ssl.SSLSocket, "group"):
            self.assertIsNone(result["group"])
            self.assertEqual(result["group_classification"], "unknown")
        if not hasattr(ssl.SSLSocket, "server_sigalg"):
            self.assertIsNone(result["handshake_signature"])
        output = self.where / "fixture.cbom.json"
        with self.assertRaises(PermissionError):
            session.export_tls_lab(output)
        session.export_tls_lab(output, plaintext_confirmed=True)
        p = {x["name"]: x["value"] for x in json.loads(output.read_bytes())["metadata"]["properties"]}
        self.assertEqual(json.loads(p["qryptpath:tls-local-runtime-observation-03"]), result)
        review = json.loads(p["qryptpath:tls-inventory-review-03"])
        self.assertEqual(review["linked_contexts"][0]["inventory_dependencies"], ["ca"])
        self.assertEqual(review["manifest"][0]["provenance"], "caller-supplied-unverified")
        self.assertTrue(review["linked_contexts"][0]["graph_groups"])
        self.assertEqual(session._report, baseline)
        session.clear()
        with self.assertRaises(ValueError):
            session.export_tls_lab(self.where / "stale.json", plaintext_confirmed=True)
        print(json.dumps({k: result[k] for k in ("runtime", "protocol", "cipher_suite", "group",
                         "group_classification", "handshake_signature", "leaf_certificate_signature_oid")}),
              "chain_members=2 application_bytes=0", flush=True)

    def test_refuse_untrusted_wrong_ip_expired_tls12(self):
        for stem, args, version, reason in (
            ("ok", (self.other, self.other_fingerprint), ssl.TLSVersion.TLSv1_3, "certificate_verification_failed"),
            ("wrong", (), ssl.TLSVersion.TLSv1_3, "certificate_verification_failed"),
            ("expired", (), ssl.TLSVersion.TLSv1_3, "certificate_verification_failed"),
            ("ok", (), ssl.TLSVersion.TLSv1_2, "connection_or_handshake_failed"),
        ):
            with self.subTest(stem=stem, version=version, expected=reason):
                with listener(self.where, stem, version=version) as (port, server):
                    with self.assertRaisesRegex(ValueError, reason):
                        self.observe(port, *args)
                self.assertEqual(server, ["refused"])

    def test_reject_before_socket(self):
        errors = [
            ("lab", "gateway", "fixture", "127.0.0.1", self.pem, self.fingerprint, False, PermissionError),
            ("lab", "gateway", "fixture", "localhost", self.pem, self.fingerprint, True, ValueError),
            ("lab", "gateway", "fixture", "192.0.2.1", self.pem, self.fingerprint, True, ValueError),
            ("lab", "", "fixture", "127.0.0.1", self.pem, self.fingerprint, True, ValueError),
            ("lab", "gateway", "fixture", "127.0.0.1", self.pem + self.other, self.fingerprint, True, ValueError),
            ("lab", "gateway", "fixture", "127.0.0.1", self.pem, self.other_fingerprint, True, ValueError),
        ]
        with patch("socket.socket", side_effect=AssertionError("unexpected connection")):
            for tenant, asset, context, host, pem, digest, auth, exc in errors:
                with self.subTest(host=host, authorized=auth), self.assertRaises(exc):
                    observe(tenant, asset, context, host, 1, pem, digest, authorized=auth)
            path = self.where / "scope.csv"
            path.write_text(TEMPLATE, encoding="utf-8")
            session = PlanningSession()
            session.analyze(path, (60,120), "lab", authorized=True)
            with self.assertRaisesRegex(ValueError, "outside current inventory"):
                session.observe_tls_lab("different", "fixture", "127.0.0.1", 1, self.pem,
                                        self.fingerprint, authorized=True)


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(stream=sys.stdout, verbosity=2))
