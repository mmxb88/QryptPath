"""Exact Debian OpenSSL TLS1.3 loopback handshake evidence, not a scanner."""
import hashlib
import os
import re
import selectors
import ssl
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from uuid import uuid4

from .ssh_evidence_v1 import identifier
from .tls_loopback_evidence_03 import PEM, SHA

OPENSSL = "/usr/bin/openssl"
SUPPORTED_VERSIONS = ("3.5.6", "3.5.10")
SCHEMA = "qryptpath-tls-loopback-evidence-04"
LIMIT = 512 * 1024
# IANA NamedGroup IDs (RFC 8446 and RFC 10024).
GROUPS = {
    23: ("secp256r1", "classical-group-observed"),
    24: ("secp384r1", "classical-group-observed"),
    25: ("secp521r1", "classical-group-observed"),
    29: ("X25519", "classical-group-observed"),
    30: ("X448", "classical-group-observed"),
    4587: ("SecP256r1MLKEM768", "hybrid-pqc-group-observed"),
    4588: ("X25519MLKEM768", "hybrid-pqc-group-observed"),
    4589: ("SecP384r1MLKEM1024", "hybrid-pqc-group-observed"),
}
SIGNATURES = {
    0x0403: "ecdsa_secp256r1_sha256", 0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512", 0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519", 0x0808: "ed448", 0x0809: "rsa_pss_pss_sha256",
    0x080a: "rsa_pss_pss_sha384", 0x080b: "rsa_pss_pss_sha512",
}
MLDSA44 = 0x0904  # IANA TLS SignatureScheme registry, separate from certificate OID
MLDSA65 = 0x0905
MLDSA_LENGTHS = {MLDSA44: 2420, MLDSA65: 3309}
SIGNATURES.update({MLDSA44: "mldsa44", MLDSA65: "mldsa65"})
CIPHERS = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
           0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
           0x1305: "TLS_AES_128_CCM_8_SHA256"}
HELLO_RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
HEADER = re.compile(r"(?m)^<<< TLS 1\.3, Handshake \[length ([0-9a-fA-F]+)\], (ServerHello|Certificate|CertificateVerify|Finished)\r?$")
HEX_LINE = re.compile(r"[ \t]+(?:[0-9a-fA-F]{2}(?:[ \t]+|$))+")


def _number(v):
    return int.from_bytes(v, "big")


def _message(trace, label, kind):
    matches = [m for m in HEADER.finditer(trace) if m[2] == label]
    if len(matches) != 1:
        raise ValueError("missing or ambiguous server handshake message")
    m = matches[0]
    expected = int(m[1], 16)
    if not 4 <= expected <= 32768:
        raise ValueError("oversize handshake message")
    lines = []
    for line in trace[m.end():].lstrip("\r\n").splitlines():
        if not HEX_LINE.fullmatch(line):
            break
        lines.append(line)
    block = bytes.fromhex(" ".join(lines))
    if len(block) != expected or block[0] != kind or _number(block[1:4]) != expected - 4:
        raise ValueError("invalid handshake message length")
    return block[4:]


def _hello(body):
    if len(body) < 40 or body[:2] != b"\x03\x03" or body[2:34] == HELLO_RETRY:
        raise ValueError("unsupported ServerHello")
    n = 35 + body[34]
    if body[34] > 32 or n + 5 > len(body) or body[n+2] != 0 or _number(body[n+3:n+5]) != len(body) - n - 5:
        raise ValueError("invalid ServerHello extensions")
    cipher = CIPHERS.get(_number(body[n:n+2]))
    ext = {}
    n += 5
    while n < len(body):
        if n + 4 > len(body):
            raise ValueError("truncated ServerHello extension")
        kind, length = _number(body[n:n+2]), _number(body[n+2:n+4])
        n += 4
        if kind in ext or n + length > len(body):
            raise ValueError("ambiguous ServerHello extension")
        ext[kind] = body[n:n+length]
        n += length
    share = ext.get(51, b"")
    if ext.get(43) != b"\x03\x04" or len(share) < 5 or _number(share[2:4]) != len(share) - 4 or 41 in ext:
        raise ValueError("expected certificate-auth TLS1.3 key-share")
    return cipher, _number(share[:2])


def _certificates(body):
    if len(body) < 8 or body[0] != 0 or _number(body[1:4]) != len(body)-4:
        raise ValueError("invalid TLS certificate list")
    certs, n = [], 4
    while n < len(body):
        if len(certs) >= 8 or n+3 > len(body):
            raise ValueError("oversize or truncated TLS certificate list")
        size = _number(body[n:n+3])
        n += 3
        end = n + size
        if size <= 0 or end + 2 > len(body):
            raise ValueError("invalid presented TLS certificate")
        certs.append(body[n:end])
        n = end + 2 + _number(body[end:end+2])
        if n > len(body):
            raise ValueError("truncated TLS certificate extensions")
    leaf = certs[0]
    oid = None
    try:
        from cryptography import x509
        oid = x509.load_der_x509_certificate(leaf).signature_algorithm_oid.dotted_string
    except (ImportError, ValueError):
        pass
    return [hashlib.sha256(cert).hexdigest() for cert in certs], oid


def _certificate_verify(message):
    if len(message) <= 4 or _number(message[2:4]) != len(message)-4:
        raise ValueError("invalid CertificateVerify signature length")
    signature_id = _number(message[:2])
    name = SIGNATURES.get(signature_id)
    classification = "classical-signature-observed" if name is not None else "unknown"
    if signature_id in MLDSA_LENGTHS:
        if len(message)-4 != MLDSA_LENGTHS[signature_id]:
            raise ValueError("invalid ML-DSA signature length")
        classification = "post-quantum-signature-observed"
    return {"handshake_signature_id": signature_id, "handshake_signature": name,
            "handshake_signature_classification": classification}


def _parse(trace):
    if (re.findall(r"(?m)^Verification: ([^\r\n]+)\r?$", trace) != ["OK"]
            or re.findall(r"(?m)^Protocol version: ([^\r\n]+)\r?$", trace) != ["TLSv1.3"]):
        raise ValueError("verified TLS1.3 summary not established")
    order = [m[2] for m in HEADER.finditer(trace)]
    if order != ["ServerHello", "Certificate", "CertificateVerify", "Finished"]:
        raise ValueError("unexpected inbound handshake order")
    cipher, group_id = _hello(_message(trace, "ServerHello", 2))
    if cipher is None or re.findall(r"(?m)^Ciphersuite: ([^\r\n]+)\r?$", trace) != [cipher]:
        raise ValueError("cipher disagrees with ServerHello")
    signature = _certificate_verify(_message(trace, "CertificateVerify", 15))
    if len(_message(trace, "Finished", 20)) not in (32, 48):
        raise ValueError("invalid server Finished")
    presented_chain, leaf_oid = _certificates(_message(trace, "Certificate", 11))
    group, classification = GROUPS.get(group_id, (None, "unknown"))
    return {"protocol": "TLSv1.3", "cipher_suite": cipher, "group_id": group_id,
            "group": group, "group_classification": classification,
            **signature,
            "leaf_sha256": presented_chain[0], "leaf_certificate_signature_oid": leaf_oid,
            "peer_presented_certificate_sha256": presented_chain}


def _command(args, *, timeout):
    """Linux pipe is bounded; retain no trace after parsing."""
    env = {"LANG": "C", "LC_ALL": "C"}
    with subprocess.Popen([OPENSSL, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, env=env) as proc:
        deadline, output = time.monotonic() + timeout, bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not sel.select(remaining):
                        raise ValueError("TLS provider deadline")
                    chunk = os.read(proc.stdout.fileno(), min(8192, LIMIT + 1 - len(output)))
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > LIMIT:
                        raise ValueError("TLS provider output limit")
            code = proc.wait(timeout=max(0, deadline-time.monotonic()))
            if code:
                raise ValueError("TLS provider refused certificate or handshake")
            return output.decode("ascii", errors="replace")
        except subprocess.TimeoutExpired as exc:
            raise ValueError("TLS provider deadline") from exc
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def observe_openssl(tenant, asset, context, host, port, ca_pem, expected_ca_sha256, *, authorized=False):
    if authorized is not True:
        raise PermissionError("explicit TLS endpoint authorization required")
    for val in (tenant, asset, context):
        identifier(val)
    if type(host) is not str or host not in ("127.0.0.1", "::1") or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("literal loopback endpoint required")
    if type(ca_pem) is not str or len(ca_pem) > 16384 or not PEM.fullmatch(ca_pem.strip()):
        raise ValueError("one PEM lab certificate required")
    if type(expected_ca_sha256) is not str or not SHA.fullmatch(expected_ca_sha256):
        raise ValueError("expected lowercase CA fingerprint required")
    anchor = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca_pem.strip())).hexdigest()
    if anchor != expected_ca_sha256:
        raise ValueError("fixture CA fingerprint mismatch")
    if not sys.platform.startswith("linux"):
        raise ValueError("qualified OpenSSL provider is Linux-only")
    version = _command(["version", "-v"], timeout=2).strip()
    match = re.fullmatch(r"OpenSSL (\d+\.\d+\.\d+) [^\r\n]+ \(Library: OpenSSL (\d+\.\d+\.\d+) [^\r\n]+\)", version)
    if match is None or match[1] not in SUPPORTED_VERSIONS or match[1] != match[2]:
        raise ValueError("unqualified OpenSSL version")
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    from pathlib import Path
    with tempfile.TemporaryDirectory(prefix="qryptpath-tls04-ca-") as folder:
        ca = Path(folder) / "fixture-ca.pem"
        ca.write_text(ca_pem.strip() + "\n", encoding="ascii")
        trace = _command(["s_client", "-connect", address, "-tls1_3", "-verify_ip", host,
                          "-verify", "8", "-verify_return_error", "-CAfile", str(ca),
                          "-no-CApath", "-no-CAstore", "-brief",
                          "-msg", "-no_ign_eof", "-no-interactive"], timeout=5)
        parsed = _parse(trace)
    report = {"schema": SCHEMA, "tenant": tenant, "asset": asset, "context": context,
            "source": "same-connection-openssl-handshake", "runtime": version,
            "endpoint": {"host": host, "port": port},
            "observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ca_sha256": anchor, "validation": "runtime-chain-ip-and-validity",
            "verified_chain_sha256": None, **parsed, "revocation_assessed": False,
            "pqc_assurance": False, "migration_authorized": False}
    report["capture_id"] = uuid4().hex
    report["witness_coverage"] = {
        "group": "serverhello-key-share",
        "handshake_signature": "certificateverify",
        "certificate_signature": ("presented-leaf-der" if parsed["leaf_certificate_signature_oid"]
                                  else "not-observed"),
        "certificate_issuer_identity": "not-exported-by-provider",
        "presented_certificate_list": "wire-only-not-verified-path-membership",
        "verification": "pinned-ca-ip-time-of-local-connection",
    }
    from .tls_session_comparison_06 import content_digest
    return report | {"capture_sha256": content_digest(report)}
