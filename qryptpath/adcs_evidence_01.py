"""Bind declared AD CS evidence to an authorized offline planning inventory."""
import hashlib
import json

from .__main__ import unique_pairs
from .adcs import ID, parse_adcs
from .offline_adcs import parse_snapshot
from .ssh_evidence_v1 import timestamp

MAX_BYTES = 1_048_576


def _bindings(rows, allowed, assets, used):
    if type(rows) is not dict or len(rows) > len(allowed):
        raise ValueError("invalid AD CS inventory bindings")
    for key, asset in rows.items():
        if (type(key) is not str or key not in allowed or type(asset) is not str
                or asset not in assets or asset in used):
            raise ValueError("unknown or duplicate AD CS inventory binding")
        used.add(asset)
    return rows


def review(report, publications, policies, scope, *, as_of, max_age_seconds=86400):
    if type(publications) is not bytes or not 1 <= len(publications) <= MAX_BYTES:
        raise ValueError("invalid AD CS publication snapshot size")
    doc = parse_adcs(json.loads(publications.decode("utf-8"), object_pairs_hook=unique_pairs))
    policy = None if policies is None else parse_snapshot(policies)
    policy_hash = None if policy is None else policy["source_sha256"]
    analysis = report["analysis"]
    source_hash = hashlib.sha256(publications).hexdigest()
    required = {"tenant", "forest", "inventory_sha256", "publications_sha256", "policies_sha256",
                "observed_at", "source", "authorities", "templates"}
    if (type(scope) is not dict or set(scope) != required
            or scope["tenant"] != analysis["tenant"] or doc["tenant"] != analysis["tenant"]
            or scope["forest"] != doc["forest"] or scope["inventory_sha256"] != report["source_sha256"]
            or scope["publications_sha256"] != source_hash or scope["policies_sha256"] != policy_hash):
        raise ValueError("AD CS evidence scope mismatch")
    if type(scope["source"]) is not str or ID.fullmatch(scope["source"]) is None:
        raise ValueError("opaque AD CS source identifier required")
    if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 2_678_400:
        raise ValueError("invalid freshness window")
    now, observed = timestamp(as_of), timestamp(scope["observed_at"])
    age = (now - observed).total_seconds()
    if age < 0:
        raise ValueError("AD CS observation has a future timestamp")
    authorities = {r["id"]: r for r in doc["authorities"]}
    assets = {r["id"]: r for r in analysis["assets"]}
    used = set()
    ca_bindings = _bindings(scope["authorities"], authorities, assets, used)
    template_bindings = _bindings(scope["templates"], set(doc["templates"]), assets, used)
    policy_rows = {} if policy is None else {r["template_id"]: r for r in policy["rows"]}
    ca_rows = {k: dict(r, inventory_asset=ca_bindings.get(k), reported_publications=0,
                       unresolved_publications=0) for k, r in authorities.items()}
    edges = []
    for edge in doc["publications"]:
        ca, template = edge["authority"], edge["template"]
        ca_asset, template_asset = ca_bindings.get(ca), template_bindings.get(template)
        relation = "unbound"
        if ca_asset is not None and template_asset is not None:
            relation = ("declared-in-approved-inventory" if ca_asset in assets[template_asset]["depends_on"]
                        else "not-declared-in-approved-inventory")
        ca_rows[ca]["reported_publications"] += 1
        ca_rows[ca]["unresolved_publications"] += not edge["template_present"]
        edges.append(dict(edge, authority_asset=ca_asset, template_asset=template_asset,
                          inventory_relation=relation))
    templates = [{"id": t, "inventory_asset": template_bindings.get(t),
                  "declared_policy": policy_rows.get(t)} for t in doc["templates"]]
    return {"schema": "qryptpath-adcs-evidence-01", "tenant": doc["tenant"], "forest": doc["forest"],
            "inventory_sha256": report["source_sha256"], "publications_sha256": source_hash,
            "policies_sha256": policy_hash, "observed_at": scope["observed_at"], "as_of": as_of,
            "source": scope["source"], "freshness": "reported-recent" if age <= max_age_seconds else "reported-stale",
            "policy_coverage": None if policy is None else policy["coverage"],
            "authority_rows": [ca_rows[k] for k in sorted(ca_rows)], "template_rows": templates,
            "publications": edges, "unresolved_templates": doc["unresolved_templates"],
            "unmatched_policy_ids": sorted(policy_rows.keys() - set(doc["templates"])),
            "provenance": "caller-supplied-digest-bound-not-authenticated", "coverage": "unknown",
            "issuance_verified": False, "enrollment_rights_verified": False,
            "migration_ready": False, "migration_authorized": False}
