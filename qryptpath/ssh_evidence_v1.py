"""Versioned, offline SSH KEX claims. Never connects to a server."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
from typing import Literal, TypedDict

from .ssh_evidence import parse_kex

Source = Literal["capability", "configuration", "negotiation"]
METHODS = {"capability": "ssh-Q-kex", "configuration": "ssh-G-kexalgorithms",
           "negotiation": "openssh-client-kex-debug-extract"}
VERSION = "qryptpath-ssh-evidence-v1"
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

class Evidence(TypedDict):
    schema: str
    tenant: str
    asset: str
    context: str
    collector: str
    observed_at: str
    source: Source
    method: str
    extract: str

def identifier(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("invalid opaque identifier")
    return value

def timestamp(value):
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        raise ValueError("UTC timestamp required")
    return datetime.fromisoformat(value[:-1] + "+00:00")

def canonical(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False,
                      sort_keys=True, separators=(",", ":")).encode("ascii")

def review(tenant, records, *, as_of, max_age_seconds):
    """The caller sets age policy; timestamps, labels and provenance are claims."""
    identifier(tenant)
    now = timestamp(as_of)
    if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 31536000:
        raise ValueError("invalid age policy")
    if not isinstance(records, (list, tuple)) or len(records) > 256:
        raise ValueError("invalid evidence batch")
    grouped, manifest = defaultdict(lambda: defaultdict(list)), {}
    for record in records:
        if not isinstance(record, dict) or set(record) != set(Evidence.__annotations__):
            raise ValueError("invalid evidence fields")
        if record["schema"] != VERSION or record["tenant"] != tenant:
            raise ValueError("scope or schema mismatch")
        for key in ("asset", "context", "collector"):
            identifier(record[key])
        source = record["source"]
        if not isinstance(source, str) or source not in METHODS or record["method"] != METHODS[source]:
            raise ValueError("source and method mismatch")
        when = timestamp(record["observed_at"])
        if when > now:
            raise ValueError("future evidence")
        parsed = parse_kex(source, record["extract"])
        digest = sha256(canonical(record)).hexdigest()
        if digest in manifest:
            continue
        freshness = "stale" if now - when > timedelta(seconds=max_age_seconds) else "current-by-policy"
        manifest[digest] = {k: v for k, v in record.items() if k != "extract"} | {
            "sha256": digest, "freshness": freshness, "algorithms": parsed["algorithms"],
            "provenance": "caller-supplied-unverified",
        }
        grouped[(record["asset"], record["context"])][source].append(manifest[digest])

    contexts = []
    for (asset, context), roles in sorted(grouped.items()):
        values, flags = {}, set()
        for source in METHODS:
            rows = roles[source]
            current = [r for r in rows if r["freshness"] == "current-by-policy"]
            values[source] = {tuple(sorted(x["algorithm"] for x in r["algorithms"])) for r in current}
            if not current:
                flags.add("missing-current-" + source)
            if len(values[source]) > 1:
                flags.add("contradictory-" + source)
            if len(current) != len(rows):
                flags.add("stale-" + source)
            if any(x["classification"] == "unknown-review-required"
                   for r in current for x in r["algorithms"]):
                flags.add("unclassified-algorithm")
        chosen = next(iter(values["negotiation"]))[0] if len(values["negotiation"]) == 1 else None
        if chosen:
            for source in ("capability", "configuration"):
                if len(values[source]) == 1 and chosen not in next(iter(values[source])):
                    flags.add("negotiation-outside-" + source)
        contradictions = any(f.startswith(("contradictory-", "negotiation-outside-")) for f in flags)
        insufficient = not chosen or any(f.startswith("missing-current-") for f in flags) or "unclassified-algorithm" in flags
        contexts.append({"asset": asset, "context": context, "flags": sorted(flags),
                         "status": "contradictory" if contradictions else "insufficient" if insufficient else "consistent-reported",
                         "negotiated_kex_reported": None if contradictions else chosen,
                         "evidence": sorted(r["sha256"] for rows in roles.values() for r in rows),
                         "recommendation": "manual-review-only", "authentication_assessed": False})
    return {"schema": VERSION, "tenant": tenant, "as_of": as_of, "max_age_seconds": max_age_seconds,
            "contexts": contexts, "evidence": [manifest[k] for k in sorted(manifest)],
            "migration_authorized": False, "assurance": "none"}
