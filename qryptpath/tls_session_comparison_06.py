"""Bounded comparison of local TLS06 captures; labels and digests are not attestation."""
import re
from datetime import timedelta
from hashlib import sha256

from .ssh_evidence_v1 import canonical, identifier, timestamp

_CAPTURE = re.compile(r"[0-9a-f]{32}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def content_digest(report):
    """Trace link for accidental mismatch detection, not an authenticity check."""
    payload = {k: v for k, v in report.items() if k != "capture_sha256"}
    return sha256(canonical(payload)).hexdigest()


def compare(tenant, reports, *, as_of, max_age_seconds):
    """Keep independent sessions as rows; never create an aggregate PQ posture."""
    identifier(tenant)
    now = timestamp(as_of)
    if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 86400:
        raise ValueError("invalid freshness bound")
    if type(reports) not in (tuple, list) or not 1 <= len(reports) <= 16:
        raise ValueError("invalid local capture count")
    # Local import avoids import cycle and pins interpretation to the wire map.
    from .tls_openssl_loopback_04 import GROUPS, SIGNATURES, SCHEMA
    seen, rows = set(), []
    for observed in reports:
        if (type(observed) is not dict or observed.get("schema") != SCHEMA
                or observed.get("tenant") != tenant or observed.get("source") != "same-connection-openssl-handshake"
                or observed.get("protocol") != "TLSv1.3"):
            raise ValueError("capture outside named tenant or supported source")
        for field in ("asset", "context"):
            identifier(observed.get(field))
        capture = observed.get("capture_id")
        digest = observed.get("capture_sha256")
        if (type(capture) is not str or not _CAPTURE.fullmatch(capture) or capture in seen
                or type(digest) is not str or not _DIGEST.fullmatch(digest)
                or digest != content_digest(observed)):
            raise ValueError("invalid, duplicated or changed capture")
        seen.add(capture)
        endpoint = observed.get("endpoint")
        if (type(endpoint) is not dict or set(endpoint) != {"host", "port"} or
                endpoint["host"] not in ("127.0.0.1", "::1") or type(endpoint["port"]) is not int
                or not 1 <= endpoint["port"] <= 65535):
            raise ValueError("invalid loopback scope")
        stamp = timestamp(observed.get("observed_at"))
        if stamp > now:
            raise ValueError("capture timestamp is in the future")
        group_id = observed.get("group_id")
        sig_id = observed.get("handshake_signature_id")
        if type(group_id) is not int or not 0 <= group_id <= 65535 or type(sig_id) is not int or not 0 <= sig_id <= 65535:
            raise ValueError("invalid negotiated code point")
        group, group_class = GROUPS.get(group_id, (None, "unknown"))
        sig = SIGNATURES.get(sig_id)
        sig_class = ("post-quantum-signature-observed" if sig_id in (0x0904, 0x0905) else
                      "classical-signature-observed" if sig else "unknown")
        if (observed.get("group"), observed.get("group_classification"),
            observed.get("handshake_signature"), observed.get("handshake_signature_classification")) != (group, group_class, sig, sig_class):
            raise ValueError("capture classification does not match code points")
        rows.append({"capture_id": capture, "capture_sha256": digest, "asset": observed["asset"],
                     "context": observed["context"], "endpoint": dict(endpoint),
                     "freshness": "stale" if now-stamp > timedelta(seconds=max_age_seconds) else "current-by-policy",
                     "group": group, "group_classification": group_class,
                     "handshake_signature": sig, "handshake_signature_classification": sig_class,
                     "leaf_certificate_signature_oid": observed.get("leaf_certificate_signature_oid")})
    scopes = {(r["asset"], r["context"], r["endpoint"]["host"], r["endpoint"]["port"]) for r in rows}
    return {"schema": "qryptpath-tls-session-comparison-06", "tenant": tenant,
            "comparison_only": True, "row_scopes_differ": len(scopes) > 1,
            "rows": sorted(rows, key=lambda r: r["capture_id"]),
            "attested": False, "pqc_assurance": False, "migration_authorized": False}
