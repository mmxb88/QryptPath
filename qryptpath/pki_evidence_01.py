"""Scope timestamped Windows PKI metadata to an existing migration inventory."""
import re
from datetime import datetime

from .cert_evidence import classify_oid
from .offline_pki import parse_snapshot

SCHEMA = "qryptpath-pki-review-1"
HASH = re.compile(r"[0-9a-f]{64}")
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def _time(text):
    if type(text) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", text):
        raise ValueError("UTC time required")
    return datetime.strptime(text, STAMP)


def review(report, raw, mapping, *, as_of, warning_days=30):
    """Review declared associations; neither validate a chain nor modify the plan."""
    now = _time(as_of)
    if type(warning_days) is not int or not 0 <= warning_days <= 366:
        raise ValueError("invalid expiry window")
    snap = parse_snapshot(raw)
    analysis = report["analysis"]
    tenant = analysis["tenant"]
    assets = {row["id"]: row for row in analysis["assets"]}
    if (type(mapping) is not dict
            or set(mapping) != {"tenant", "inventory_sha256", "snapshot_sha256", "bindings"}
            or mapping["tenant"] != tenant
            or mapping["inventory_sha256"] != report["source_sha256"]
            or mapping["snapshot_sha256"] != snap["source_sha256"]):
        raise ValueError("PKI mapping scope mismatch")
    entries = mapping["bindings"]
    if type(entries) is not list or not 1 <= len(entries) <= min(4096, len(assets)):
        raise ValueError("invalid PKI mapping size")
    observed = {row["sha256"]: row for row in snap["rows"]}
    bindings = {}
    for entry in entries:
        if type(entry) is not dict or set(entry) != {"asset", "sha256", "issuer_asset"}:
            raise ValueError("invalid PKI binding")
        asset, fp, issuer = (entry[k] for k in ("asset", "sha256", "issuer_asset"))
        if (type(asset) is not str or asset not in assets or asset in bindings
                or type(fp) is not str or not HASH.fullmatch(fp)
                or (issuer is not None and (type(issuer) is not str or issuer == asset
                                            or issuer not in assets[asset]["depends_on"]))):
            raise ValueError("invalid or duplicate PKI binding")
        bindings[asset] = (fp, issuer)

    def validity(row):
        left = _time(row["not_before"])
        right = _time(row["not_after"])
        if now < left:
            return "not-yet-valid"
        if now > right:
            return "expired"
        return ("expiring" if (right - now).total_seconds() <= warning_days * 86400
                else "within-dates")

    rows = []
    for asset, (fp, issuer) in sorted(bindings.items()):
        cert = observed.get(fp)
        issuer_binding = bindings.get(issuer)
        issuer_cert = observed.get(issuer_binding[0]) if issuer_binding else None
        if issuer is None:
            edge = "not-declared"
        elif cert is None or issuer_cert is None:
            edge = "metadata-missing"
        elif fp == issuer_binding[0]:
            edge = "same-certificate-review"
        elif issuer_cert["ca_declared"] is False:
            edge = "issuer-not-declared-ca"
        elif issuer_cert["ca_declared"] is None:
            edge = "issuer-ca-status-unknown"
        else:
            edge = "declared-not-verified"
        row = {
            "asset": asset, "certificate_sha256": fp,
            "inventory_dependencies": sorted(assets[asset]["depends_on"]),
            "issuer_asset": issuer, "issuer_link": edge,
            "issuer_date_status": validity(issuer_cert) if issuer_cert else "unknown",
            "date_status": validity(cert) if cert else "unknown",
            "certificate_metadata": None,
        }
        if cert:
            row["certificate_metadata"] = {
                "not_before": cert["not_before"], "not_after": cert["not_after"],
                "key_bits": cert["key_bits"], "key_usage_mask": cert["key_usage_mask"],
                "ca_declared": cert["ca_declared"],
                "public_key": classify_oid(cert["public_key_oid"], "public-key"),
                "certificate_signature": classify_oid(cert["signature_oid"], "certificate-signature"),
            }
        rows.append(row)
    return {
        "schema": SCHEMA, "tenant": tenant, "inventory_sha256": report["source_sha256"],
        "snapshot_sha256": snap["source_sha256"], "as_of": as_of, "warning_days": warning_days,
        "store": {"location": snap["location"], "name": snap["store"], "coverage": snap["coverage"]},
        "snapshot_freshness": "unknown", "trust": "unknown", "revocation": "unknown",
        "chain_verified": False, "migration_authorized": False, "rows": rows,
    }
