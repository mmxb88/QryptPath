"""Compare two signed export artifacts; no directory access or use-rights inference."""
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest

from .adcs_signed_import_01 import HEX, MAX_MANIFEST, review_signed
from .ssh_evidence_v1 import timestamp


@dataclass(frozen=True)
class SignedADCSArtifact:
    publications: bytes
    policies: bytes | None
    manifest: bytes
    signature: bytes


def _index(rows):
    return {r["id"]: r for r in rows}


def _same_bindings(first, second):
    for key in first.keys() & second.keys():
        if first[key]["inventory_asset"] != second[key]["inventory_asset"]:
            raise ValueError("AD CS inventory mapping changed for shared identifier")


def _priority(category, identifiers):
    return {"category": category, "count": len(identifiers), "examples": identifiers[:8]}


def compare(report, baseline, candidate, public_key, expected_key_sha256,
            expected_baseline_sha256, *, as_of, max_age_seconds=86400):
    """Declared drift relative to an independently pinned, authenticated baseline."""
    if type(baseline) is not SignedADCSArtifact or type(candidate) is not SignedADCSArtifact:
        raise TypeError("expected two signed AD CS artifacts")
    if (type(expected_baseline_sha256) is not str or HEX.fullmatch(expected_baseline_sha256) is None
            or type(baseline.manifest) is not bytes or not 1 <= len(baseline.manifest) <= MAX_MANIFEST
            or not compare_digest(sha256(baseline.manifest).hexdigest(), expected_baseline_sha256)):
        raise ValueError("AD CS baseline manifest is not pinned")

    def verified(artifact):
        return review_signed(report, artifact.publications, artifact.policies, artifact.manifest,
                             artifact.signature, public_key, expected_key_sha256, as_of=as_of,
                             max_age_seconds=max_age_seconds)

    first = verified(baseline)
    second = verified(candidate)
    if (first["forest"], first["source"]) != (second["forest"], second["source"]):
        raise ValueError("AD CS comparison requires the same forest and export source")
    base_sha = first["artifact_provenance"]["manifest_sha256"]
    candidate_sha = second["artifact_provenance"]["manifest_sha256"]
    result = {
        "schema": "qryptpath-adcs-declared-drift-1",
        "tenant": first["tenant"], "forest": first["forest"], "source": first["source"],
        "inventory_sha256": first["inventory_sha256"], "signer_key_sha256": expected_key_sha256,
        "baseline_manifest_sha256": base_sha, "candidate_manifest_sha256": candidate_sha,
        "baseline_observed_at": first["observed_at"], "candidate_observed_at": second["observed_at"],
        "baseline_freshness": first["freshness"], "candidate_freshness": second["freshness"],
        "drift": None, "review_priorities": [], "artifact_signatures_verified": True,
        "directory_attested": False, "coverage": "unknown", "removal_verified": False,
        "enrollment_rights_verified": False, "issuance_verified": False,
        "migration_ready": False, "migration_authorized": False,
    }
    if base_sha == candidate_sha:
        return dict(result, status="baseline-replay")
    base_time, candidate_time = timestamp(first["observed_at"]), timestamp(second["observed_at"])
    if candidate_time == base_time:
        return dict(result, status="same-time-ambiguous")
    if candidate_time < base_time:
        return dict(result, status="out-of-order")
    if second["freshness"] != "reported-recent":
        return dict(result, status="candidate-reported-stale")

    c1, c2 = _index(first["authority_rows"]), _index(second["authority_rows"])
    t1, t2 = _index(first["template_rows"]), _index(second["template_rows"])
    _same_bindings(c1, c2)
    _same_bindings(t1, t2)
    e1, e2 = ({(e["authority"], e["template"]): e for e in snap["publications"]} for snap in (first, second))
    kind = [{"authority": k, "before": c1[k]["kind"], "after": c2[k]["kind"]}
            for k in sorted(c1.keys() & c2.keys()) if c1[k]["kind"] != c2[k]["kind"]]
    policy, policy_uncomparable = [], []
    for k in sorted(t1.keys() & t2.keys()):
        p1, p2 = t1[k]["declared_policy"], t2[k]["declared_policy"]
        if p1 is None or p2 is None:
            policy_uncomparable.append(k)
        elif p1 != p2:
            policy.append({"template": k, "changed_fields":
                           sorted(field for field in p1 if p1[field] != p2[field])})
    resolution = [{"authority": a, "template": t, "before_template_present": e1[a,t]["template_present"],
                   "after_template_present": e2[a,t]["template_present"]}
                  for a, t in sorted(e1.keys() & e2.keys())
                  if e1[a,t]["template_present"] != e2[a,t]["template_present"]]
    drift = {
        "authorities_newly_reported": sorted(c2.keys() - c1.keys()),
        "authorities_not_reobserved": sorted(c1.keys() - c2.keys()),
        "authority_kind_changed": kind,
        "templates_newly_reported": sorted(t2.keys() - t1.keys()),
        "templates_not_reobserved": sorted(t1.keys() - t2.keys()),
        "publications_newly_reported": [list(edge) for edge in sorted(e2.keys() - e1.keys())],
        "publications_not_reobserved": [list(edge) for edge in sorted(e1.keys() - e2.keys())],
        "publication_resolution_changed": resolution,
        "policy_declarations_changed": policy,
        "policies_not_comparable": policy_uncomparable,
        "candidate_unresolved_templates": second["unresolved_templates"],

    }
    priority_keys = ("authority_kind_changed", "publications_not_reobserved",
                     "candidate_unresolved_templates", "policy_declarations_changed",
                     "policies_not_comparable")
    return dict(result, status="comparable-declarations", drift=drift,
                review_priorities=[_priority(k, drift[k]) for k in priority_keys if drift[k]])
