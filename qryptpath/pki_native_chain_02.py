"""Verify explicitly pinned, disposable lab certificates using offline OpenSSL."""
import base64
import hashlib
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .cert_evidence import classify_oid

MAX_CERT = 64 * 1024
CONFIG = b"[req]\ndistinguished_name=dn\n[dn]\n"
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----\s*")
NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+test", re.ASCII)
HASH = re.compile(r"[0-9a-f]{64}", re.ASCII)
VERSION = re.compile(r"OpenSSL (3\.[0-9]+\.[0-9]+)\b")
ERROR = re.compile(rb"(?m)^error ([0-9]{1,3}) at ([0-9]{1,2}) depth")


class ChainRefused(ValueError):
    def __init__(self, verify_code=None, depth=None):
        super().__init__("offline certificate path refused")
        self.verify_code = verify_code
        self.depth = depth


def provider():
    path = (Path(r"C:\Program Files\Git\usr\bin\openssl.exe") if os.name == "nt"
            else Path("/usr/bin/openssl"))
    if not path.is_file():
        raise OSError("approved local provider is unavailable")
    return path


def _env():
    env = {"OPENSSL_CONF": "openssl-lab.cnf", "LC_ALL": "C", "LANG": "C"}
    if os.name == "nt":
        env["SYSTEMROOT"] = r"C:\Windows"
    return env


def _call(args, workspace):
    return subprocess.run([str(provider()), *args], cwd=workspace, env=_env(),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=False, timeout=10)


def _tlv(der, start, limit, wanted):
    if start + 2 > limit or der[start] != wanted:
        raise ValueError("invalid X.509 envelope")
    size = der[start + 1]
    start += 2
    if size >= 128:
        count = size & 127
        if not 1 <= count <= 3 or start + count > limit or not der[start]:
            raise ValueError("invalid X.509 length")
        size = int.from_bytes(der[start:start + count], "big")
        start += count
        if size < 128:
            raise ValueError("noncanonical X.509 length")
    end = start + size
    if not size or end > limit:
        raise ValueError("invalid X.509 size")
    return start, end


def _certificate(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_CERT:
        raise ValueError("bounded public certificate required")
    if raw.startswith(b"-----BEGIN"):
        match = PEM.fullmatch(raw)
        if not match:
            raise ValueError("exactly one public PEM certificate required")
        payload = b"".join(match[1].splitlines())
        der = base64.b64decode(payload, validate=True)
        if base64.b64encode(der) != payload:
            raise ValueError("noncanonical PEM certificate")
    else:
        der = raw
    start, end = _tlv(der, 0, len(der), 0x30)
    _, tbs_end = _tlv(der, start, end, 0x30)
    _, algorithm_end = _tlv(der, tbs_end, end, 0x30)
    flags, sig_end = _tlv(der, algorithm_end, end, 0x03)
    if sig_end != end or end != len(der) or der[flags] != 0:
        raise ValueError("exactly one X.509 DER certificate required")
    return der


def _pem(der):
    encoded = base64.b64encode(der)
    lines = [encoded[n:n + 64] for n in range(0, len(encoded), 64)]
    return b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(lines) + b"\n-----END CERTIFICATE-----\n"


def _cert_metadata(der):
    # Optional metadata parser adds nothing to the native verification decision.
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        sig = classify_oid(cert.signature_algorithm_oid.dotted_string, "certificate-signature")
        if hasattr(cert, "not_valid_before_utc"):
            start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
        else:
            start = cert.not_valid_before.replace(tzinfo=timezone.utc)
            end = cert.not_valid_after.replace(tzinfo=timezone.utc)
        return sig, start.isoformat(), end.isoformat()
    except (ImportError, ValueError, AttributeError):
        return None, None, None


def verify(leaf, intermediate, root, *, root_sha256, hostname, leaf_crl=None, intermediate_crl=None, authorized=False):
    """Verify one exact three-certificate HTTPS server path, without network or system roots."""
    if authorized is not True:
        raise PermissionError("explicit offline verification consent required")
    if type(hostname) is not str or len(hostname) > 120 or not NAME.fullmatch(hostname):
        raise ValueError("literal reserved .test DNS name required")
    certs = tuple(_certificate(raw) for raw in (leaf, intermediate, root))
    hashes = tuple(hashlib.sha256(cert).hexdigest() for cert in certs)
    if (type(root_sha256) is not str or not HASH.fullmatch(root_sha256)
            or hashes[-1] != root_sha256 or len(set(hashes)) != 3):
        raise ValueError("separately pinned root and three distinct certificates required")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    with tempfile.TemporaryDirectory(prefix="qrypt-pki-verify-") as directory:
        tmp = Path(directory)
        (tmp / "openssl-lab.cnf").write_bytes(CONFIG)
        version = _call(["version"], tmp)
        match = VERSION.match(version.stdout.decode("ascii", "replace"))
        if version.returncode or match is None:
            raise OSError("OpenSSL 3 required")
        for i, der in enumerate(certs):
            (tmp / f"candidate-{i}.pem").write_bytes(_pem(der))
        verify_args = ["verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
                         "-trusted", "candidate-2.pem", "-untrusted", "candidate-1.pem",
                         "-x509_strict", "-check_ss_sig", "-purpose", "sslserver", "-auth_level", "2",
                         "-verify_hostname", hostname, "-attime", str(int(now.timestamp())),
                         ]
        attempt = _call([*verify_args, "-show_chain", "candidate-0.pem"], tmp)
        if attempt.returncode != 0:
            error = ERROR.search(attempt.stderr)
            raise ChainRefused(*(int(i) for i in error.groups())) if error else ChainRefused()
        depth = re.findall(rb"(?m)^depth=([0-9]+):", attempt.stdout)
        if depth != [b"0", b"1", b"2"]:
            raise ChainRefused()
        from .pki_leaf_crl import check_intermediate_crl, check_leaf_crl
        revocation = check_leaf_crl(leaf_crl, now, tmp, _call, verify_args, hashes[1])
        # The server path was already verified for TLS server usage above. Now
        # target the exact intermediate as the end certificate for its own
        # revocation check, under the same pinned root, not the default store.
        intermediate_args = ["verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
                             "-trusted", "candidate-2.pem", "-x509_strict", "-check_ss_sig",
                             "-auth_level", "2", "-attime", str(int(now.timestamp()))]
        issuer_revocation = check_intermediate_crl(intermediate_crl, now, tmp, _call,
                                                     intermediate_args, hashes[2])
    covered = sum(check["signature_verified"] for check in (revocation, issuer_revocation))
    leaf_digest = revocation["crl_sha256"]
    intermediate_digest = issuer_revocation["crl_sha256"]
    distinct_sources = bool(leaf_digest and intermediate_digest and leaf_digest != intermediate_digest)
    if covered == 2 and not distinct_sources:
        covered = 1
    if any(check["status"] == "revoked-in-verified-lab-crl" for check in (revocation, issuer_revocation)):
        path_status = "revoked-certificate-present"
    elif covered == 2:
        path_status = "both-unlisted-in-verified-lab-crls"
    else:
        path_status = "unknown"
    path_revocation = {"status": path_status, "checked_certificates": covered,
                       "scope": "leaf-and-intermediate-only", "pinned_root": "not-assessed-as-trust-anchor",
                       "intermediate": issuer_revocation, "distinct_sources": distinct_sources}
    result = []
    for role, der, fp in zip(("leaf", "intermediate", "pinned-root"), certs, hashes):
        sig, start, end = _cert_metadata(der)
        result.append({"role": role, "sha256": fp, "certificate_signature": sig,
                       "not_before": start, "not_after": end})
    return {"schema": "qryptpath-pki-native-chain-02", "chain": result,
            "purpose": "sslserver", "provider": f"OpenSSL {match[1]}", "hostname": hostname,
            "verified_at": now.isoformat(), "chain_verified": True,
            "trust_scope": "only-explicit-lab-root", "revocation": "not-checked" if leaf_crl is None else revocation["status"],
            "revocation_check": revocation, "path_revocation": path_revocation,
            "negotiated_tls_signature": None, "migration_authorized": False}
