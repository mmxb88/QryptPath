"""A single explicitly authorized TLS 1.3 observation on the local loopback."""
import hashlib
import re
import ssl
from datetime import datetime, timezone

from .loopback_tls_observation_r8 import _observe_tls
from .msp_tls_discovery import negotiated_metadata
from .ssh_evidence_v1 import identifier
from .tls_evidence_v2 import METHODS, VERSION as CLAIMS_SCHEMA

SCHEMA = "qryptpath-tls-loopback-evidence-03"
PEM = re.compile(r"-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----")
SHA = re.compile(r"[0-9a-f]{64}")


def _runtime_fields(tls, leaf):
    meta = negotiated_metadata(tls, tls.version())
    certificate_oid = None
    try:
        from cryptography import x509
        certificate_oid = x509.load_der_x509_certificate(leaf).signature_algorithm_oid.dotted_string
    except (ImportError, ValueError):
        pass
    return {
        "group": None if meta["negotiated_key_exchange"] == "not-observed" else meta["negotiated_key_exchange"],
        "group_classification": meta["key_exchange_classification"],
        "handshake_signature": None if meta["server_handshake_signature"] == "not-observed" else meta["server_handshake_signature"],
        "leaf_certificate_signature_oid": certificate_oid,
    }


def observe(tenant, asset, context, host, port, ca_pem, expected_ca_sha256, *, authorized=False):
    """Use only the one pinned input anchor; never change Windows or Debian trust."""
    if authorized is not True:
        raise PermissionError("explicit TLS endpoint authorization required")
    for val in (tenant, asset, context):
        identifier(val)
    if host not in ("127.0.0.1", "::1") or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("literal loopback endpoint required")
    if type(ca_pem) is not str or len(ca_pem) > 16384 or not PEM.fullmatch(ca_pem.strip()):
        raise ValueError("one PEM lab certificate required")
    if type(expected_ca_sha256) is not str or not SHA.fullmatch(expected_ca_sha256):
        raise ValueError("expected lowercase CA fingerprint required")
    try:
        anchor = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca_pem.strip())).hexdigest()
    except ValueError as exc:
        raise ValueError("invalid lab certificate") from exc
    if anchor != expected_ca_sha256:
        raise ValueError("fixture CA fingerprint mismatch")
    result = _observe_tls(host, port, ca_pem.strip(), protocol="TLSv1.3",
                          authorized=True, capture=_runtime_fields)
    if result["state"] != "observed":
        raise ValueError("TLS observation refused: " + result["reason"])
    chain = result["verified_chain_sha256"]
    if len(chain) < 2 or chain[-1] != anchor:
        raise ValueError("unexpected verified chain anchor")
    return {"schema": SCHEMA, "tenant": tenant, "asset": asset, "context": context,
            "source": "local-tls-runtime", "runtime": ssl.OPENSSL_VERSION,
            "endpoint": {"host": host, "port": port},
            "observed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "protocol": result["protocol"], "cipher_suite": result["cipher_suite"],
            "leaf_sha256": result["leaf_sha256"], "verified_chain_sha256": chain,
            "ca_sha256": anchor, "validation": "runtime-chain-ip-and-validity",
            **result["observed_detail"], "revocation_assessed": False,
            "pqc_assurance": False, "migration_authorized": False}


def graph_claims(report):
    """Downgrade graph inputs to claims; provenance lives in the native report."""
    fields = {"cipher-suite": report["cipher_suite"], "group": report["group"]}
    return [dict(schema=CLAIMS_SCHEMA, tenant=report["tenant"], asset=report["asset"],
                 context=report["context"], collector="local-tls-runtime",
                 observed_at=report["observed_at"], source="negotiation",
                 method=METHODS["negotiation"], field=field, extract=value)
            for field, value in fields.items() if value is not None]
