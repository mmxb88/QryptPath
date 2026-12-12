"""Native opt-in laboratory; no listener beyond loopback or retained key material."""
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from qryptpath.loopback_tls_observation_r8 import observe_tls

PEM = serialization.Encoding.PEM


def certificate(name, signing=None, *, ca=False, san=None):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder().subject_name(subject)
        .issuer_name(signing[0].subject if signing else subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=10))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(san))]), critical=False
        )
    return builder.sign(signing[1] if signing else key, hashes.SHA256()), key


def invariant(ok, description):
    if not ok:
        raise AssertionError(description)


def observed_tls13_detail(text):
    """Read only the verified OpenSSL fixture's group and CertificateVerify fields."""
    groups = re.findall(r"^Server Temp Key: (X25519), [0-9]{1,4} bits\s*$", text, re.M)
    header = re.findall(
        r"^<<< TLS 1\.3, Handshake \[length [0-9a-fA-F]+\], CertificateVerify\s*\n"
        r" +((?:[0-9a-fA-F]{2} ){5}[0-9a-fA-F]{2})",
        text, re.M,
    )
    invariant(groups == ["X25519"] and len(header) == 1, "missing or ambiguous TLS 1.3 evidence")
    msg, _, _, _, scheme_hi, scheme_lo = bytes.fromhex(header[0])
    invariant(msg == 15 and (scheme_hi, scheme_lo) == (4, 3), "unexpected TLS 1.3 wire scheme")
    return {"source": "openssl_separate_verified_loopback_handshake", "group": groups[0],
            "peer_certificate_verify_scheme": "ecdsa_secp256r1_sha256",
            "peer_certificate_verify_scheme_id": "0x0403"}


def main(openssl):
    root = certificate("Synthetic QryptPath R8 root", ca=True)
    int_ca = certificate("Synthetic QryptPath R8 intermediate", root, ca=True)
    leaf = certificate("Synthetic QryptPath R8 leaf", int_ca, san="127.0.0.1")
    other = certificate("Synthetic QryptPath R8 other CA", ca=True)
    root_pem = root[0].public_bytes(PEM).decode("ascii")
    expected = [hashlib.sha256(pair[0].public_bytes(serialization.Encoding.DER)).hexdigest()
                for pair in (leaf, int_ca, root)]
    with patch("socket.socket", side_effect=AssertionError("unexpected connection")):
        invariant(observe_tls("127.0.0.1", 1, root_pem)["reason"] == "not_authorized", "no opt-in")
        for host in ("localhost", "192.0.2.1", "::ffff:127.0.0.1"):
            invariant(observe_tls(host, 1, root_pem, authorized=True)["reason"] == "not_loopback", "scope")
    evidence = []
    with tempfile.TemporaryDirectory(prefix="qryptpath-test-") as tmp:
        p = Path(tmp)
        ca = p / "ca.pem"
        cert = p / "cert.pem"
        key = p / "key.pem"
        ca.write_text(root_pem, encoding="ascii")
        cert.write_bytes(leaf[0].public_bytes(PEM) + int_ca[0].public_bytes(PEM))
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(leaf[1].private_bytes(
                PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ))
        for version, tls_enum in (("TLSv1.2", ssl.TLSVersion.TLSv1_2),
                                  ("TLSv1.3", ssl.TLSVersion.TLSv1_3)):
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.minimum_version = server.maximum_version = tls_enum
            server.load_cert_chain(cert, key)
            server.num_tickets = 0
            finished = []
            with socket.socket(socket.AF_INET) as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
                listener.settimeout(5)
                listener.listen(4)

                def serve():
                    for ordinal in range(4):
                        with listener.accept()[0] as raw:
                            raw.settimeout(4)
                            try:
                                with server.wrap_socket(raw, server_side=True) as wrapped:
                                    if ordinal == 1:
                                        wrapped.unwrap().close()
                                    finished.append(True)
                            except OSError:
                                finished.append(False)

                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                data = observe_tls("127.0.0.1", port, root_pem, protocol=version, authorized=True)
                invariant(data["state"] == "observed", "Python handshake")
                invariant(data["leaf_sha256"] == expected[0], "leaf fingerprint")
                invariant(data["verified_chain_sha256"] == expected, "ordered leaf/intermediate/root")
                independent = subprocess.run(
                    [openssl, "s_client", "-connect", f"127.0.0.1:{port}", "-verify_ip", "127.0.0.1",
                     "-CAfile", str(ca), "-no-CApath", "-no-CAstore", "-verify_return_error",
                     "-showcerts", "-ign_eof", "-tls1_" + version[-1]] + (["-msg"] if version == "TLSv1.3" else []),
                    input="", encoding="utf-8", errors="replace", capture_output=True, timeout=8,
                )
                result = independent.stdout + independent.stderr
                invariant(independent.returncode == 0, "OpenSSL exit")
                invariant(re.search(r"Protocol\s*:\s*" + re.escape(version), result) is not None or f"New, {version}," in result, "OpenSSL protocol")
                invariant(re.search(r"Cipher(?: is|\s*:)\s+" + re.escape(data["cipher_suite"]), result) is not None, "OpenSSL cipher")
                invariant("Verify return code: 0 (ok)" in result, "OpenSSL verification")
                peer = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", result, re.S)
                peer_digests = [hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest() for pem in peer]
                invariant(peer_digests == expected[:2], "OpenSSL wire chain fingerprints")
                bad = observe_tls("127.0.0.1", port, other[0].public_bytes(PEM).decode("ascii"),
                                  protocol=version, authorized=True)
                invariant(bad.get("reason") == "certificate_verification_failed", "wrong trust root")
                opposite = "TLSv1.3" if version == "TLSv1.2" else "TLSv1.2"
                bad = observe_tls("127.0.0.1", port, root_pem, protocol=opposite, authorized=True)
                invariant(bad.get("reason") == "connection_or_handshake_failed", "no downgrade")
                thread.join(6)
                invariant(not thread.is_alive() and finished == [True, True, False, False], "peer checks")
                if version == "TLSv1.3":
                    data["independent_tls13_detail"] = observed_tls13_detail(result)
                evidence.append({**data, "openssl_independent": True, "openssl_wire_chain_match": True,
                                 "wrong_trust_refused": True, "version_mismatch_refused": True})
    invariant(not p.exists(), "lab key temp cleaned")
    print(json.dumps({"observations": evidence, "opt_in_and_loopback_checks": True,
                      "lab_key_temp_cleaned": True}, indent=2))


if __name__ == "__main__":
    main(sys.argv[1])
