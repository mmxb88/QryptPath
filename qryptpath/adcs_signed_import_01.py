"""Offline signed AD CS import; no certificate store or directory access."""
import hashlib
import hmac
import json
import re

from .__main__ import unique_pairs
from .adcs_evidence_01 import review

SCHEMA = "qryptpath-adcs-artifact-manifest-1"
DOMAIN = b"qryptpath-adcs-artifact-manifest-1\x00"
MAX_MANIFEST = 1_048_576
HEX = re.compile(r"[0-9a-f]{64}")


def review_signed(report, publications, policies, manifest, signature, public_key,
                  expected_key_sha256, *, as_of, max_age_seconds=86400):
    """Verify the exact manifest under a caller-pinned key before interpreting it."""
    if (type(manifest) is not bytes or not 1 <= len(manifest) <= MAX_MANIFEST
            or type(signature) is not bytes or len(signature) != 64
            or type(public_key) is not bytes or len(public_key) != 32
            or type(expected_key_sha256) is not str or HEX.fullmatch(expected_key_sha256) is None):
        raise ValueError("invalid AD CS signed artifact envelope")
    fingerprint = hashlib.sha256(public_key).hexdigest()
    if not hmac.compare_digest(fingerprint, expected_key_sha256):
        raise ValueError("AD CS signer is not pinned")
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise RuntimeError("local Ed25519 verifier unavailable") from exc
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, DOMAIN + manifest)
    except (InvalidSignature, UnsupportedAlgorithm, ValueError) as exc:
        raise ValueError("AD CS manifest signature not verified") from exc
    try:
        doc = json.loads(manifest.decode("utf-8"), object_pairs_hook=unique_pairs)
    except RecursionError as exc:
        raise ValueError("invalid AD CS signed manifest schema") from exc
    if type(doc) is not dict or set(doc) != {"schema", "scope"} or doc["schema"] != SCHEMA:
        raise ValueError("invalid AD CS signed manifest schema")
    result = review(report, publications, policies, doc["scope"], as_of=as_of,
                    max_age_seconds=max_age_seconds)
    result["artifact_provenance"] = {
        "schema": SCHEMA,
        "algorithm": "Ed25519",
        "signer_key_sha256": fingerprint,
        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
        "signature_verified": True,
        "directory_attested": False,
    }
    return result
