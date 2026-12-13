"""Scoped offline review of TLS 1.3 claims; no connections or attestation."""
from collections import defaultdict
from datetime import timedelta
from hashlib import sha256
from typing import Literal, TypedDict

from .evidence import envelope
from .evidence_graph import build_graph
from .ssh_evidence_v1 import canonical, identifier, timestamp
from .tls_evidence import parse_tls

VERSION = "qryptpath-tls-evidence-v2"
METHODS = {
    "capability": "normalized-implementation-capabilities",
    "configuration": "normalized-effective-configuration",
    "negotiation": "normalized-single-handshake-extract",
}


class Evidence(TypedDict):
    schema: str
    tenant: str
    asset: str
    context: str
    collector: str
    observed_at: str
    source: Literal["capability", "configuration", "negotiation"]
    method: str
    field: Literal["group", "cipher-suite"]
    extract: str


def review(tenant, records, *, as_of, max_age_seconds):
    """Each caller-defined context must refer to one endpoint, role and policy epoch.

    A matching set describes reported metadata, not peer authentication or
    capabilities of other connections. Cipher suites never identify KEX groups.
    """
    identifier(tenant)
    now = timestamp(as_of)
    if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 31536000:
        raise ValueError("invalid age policy")
    if not isinstance(records, (list, tuple)) or len(records) > 256:
        raise ValueError("invalid evidence batch")
    manifest, grouped = {}, defaultdict(list)
    for row in records:
        if type(row) is not dict or set(row) != set(Evidence.__annotations__):
            raise ValueError("invalid evidence fields")
        if row["schema"] != VERSION or row["tenant"] != tenant:
            raise ValueError("scope or schema mismatch")
        for key in ("asset", "context", "collector"):
            identifier(row[key])
        source = row["source"]
        if type(source) is not str or source not in METHODS or row["method"] != METHODS[source]:
            raise ValueError("source and method mismatch")
        when = timestamp(row["observed_at"])
        if when > now:
            raise ValueError("future evidence")
        parsed = parse_tls(source, row["field"], row["extract"])
        record = envelope(tenant, row["asset"], parsed, row["observed_at"])
        digest = sha256(canonical(row)).hexdigest()
        if digest in manifest:
            continue
        fresh = now - when <= timedelta(seconds=max_age_seconds)
        entry = {k: v for k, v in row.items() if k != "extract"} | {
            "sha256": digest, "graph_evidence_sha256": record["sha256"],
            "freshness": "current-by-policy" if fresh else "stale",
            "provenance": "caller-supplied-unverified", "algorithms": parsed["algorithms"],
        }
        manifest[digest] = entry
        grouped[row["asset"], row["context"]].append((record, entry, fresh))
    contexts = []
    for (asset, context), rows in sorted(grouped.items()):
        graph = build_graph(tenant, [record for record, _, fresh in rows if fresh])
        fields = []
        for field in ("group", "cipher-suite"):
            values, flags = defaultdict(set), set()
            relevant = [(entry, fresh) for _, entry, fresh in rows if entry["field"] == field]
            for entry, fresh in relevant:
                source = entry["source"]
                if not fresh:
                    flags.add("stale-" + source)
                    continue
                values[source].add(tuple(sorted(x["algorithm"] for x in entry["algorithms"])))
                if any(x["classification"] == "unknown-review-required" for x in entry["algorithms"]):
                    flags.add("unclassified-algorithm")
            for source in METHODS:
                if not values[source]:
                    flags.add("missing-current-" + source)
                elif len(values[source]) > 1:
                    flags.add("conflicting-" + source)
            chosen = next(iter(values["negotiation"]))[0] if len(values["negotiation"]) == 1 else None
            if chosen is not None:
                for source in ("capability", "configuration"):
                    if len(values[source]) == 1 and chosen not in next(iter(values[source])):
                        flags.add("negotiation-outside-" + source)
            conflict = any(f.startswith(("conflicting-", "negotiation-outside-")) for f in flags)
            incomplete = any(f.startswith("missing-current-") or f == "unclassified-algorithm" for f in flags)
            fields.append({"field": field, "status": "review-required" if conflict else
                           "insufficient" if incomplete else "consistent-reported",
                           "single_reported_negotiation": chosen, "flags": sorted(flags),
                           "evidence": sorted(entry["sha256"] for entry, _ in relevant)})
        contexts.append({"asset": asset, "context": context, "fields": fields,
                         "graph_groups": graph["groups"]})
    return {"schema": VERSION, "tenant": tenant, "as_of_claimed": as_of,
            "max_age_seconds": max_age_seconds, "contexts": contexts,
            "manifest": [manifest[d] for d in sorted(manifest)], "assurance": "none",
            "handshake_verified": False, "migration_authorized": False}
