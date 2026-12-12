"""Offline migration decisions. Inventory facts never stand in for an approved use case."""
from dataclasses import dataclass
import re
from .offline_inventory_cbom_r8 import build_anonymous_cbom, from_directory
from .offline_pq_context_r8 import FIPS203, FIPS204, FIPS205, RSA

TRANSITION = "https://csrc.nist.gov/pubs/ir/8547/final"
AGILITY = "https://csrc.nist.gov/Projects/crypto-agility"
ECC = frozenset({"1.2.840.10045.2.1", "1.3.101.112", "1.3.101.113"})
_DURATIONS = {"unknown", "short_lived", "long_lived"}
_DEPENDENCY = {"unknown", "incompatible", "compatible_in_lab"}
_WORKFLOW = ("inventory_only", "use_confirmed", "compatibility_observed", "pilot_observed")

@dataclass(frozen=True)
class ReviewedContext:
    """Caller supplies explicitly reviewed business context, never guessed from a ciphersuite."""
    use: str = "unknown"
    primitive_family: str = "unknown"
    confidentiality: str = "unknown"
    traffic_capture: str = "unknown"
    peers: str = "unknown"
    dependencies: str = "unknown"
    profile_tested: bool = False
    pilot_observed: bool = False

def decide(context):
    if not isinstance(context, ReviewedContext):
        raise ValueError("reviewed context required")
    if (context.use not in {"unknown", "key_establishment", "signature"}
            or context.primitive_family not in {"unknown", "classical_public_key", "pqc_or_hybrid"}
            or context.confidentiality not in _DURATIONS
            or context.traffic_capture not in {"unknown", "credible", "not_identified"}
            or context.peers not in _DEPENDENCY or context.dependencies not in _DEPENDENCY
            or type(context.profile_tested) is not bool or type(context.pilot_observed) is not bool):
        raise ValueError("invalid context")
    sig = context.use == "signature"
    kem = context.use == "key_establishment"
    if sig and (context.confidentiality != "unknown" or context.traffic_capture != "unknown"):
        raise ValueError("bulk confidentiality context is not a signature property")
    if context.use == "unknown" and (context.primitive_family != "unknown" or context.confidentiality != "unknown" or context.traffic_capture != "unknown"
                                    or context.peers != "unknown" or context.dependencies != "unknown"):
        raise ValueError("context cannot resolve an unknown cryptographic use")
    compatible = context.peers == context.dependencies == "compatible_in_lab"
    if (context.profile_tested and (not compatible or context.use == "unknown")
            or context.pilot_observed and not context.profile_tested):
        raise ValueError("readiness cannot exceed supporting evidence")
    stage = (3 if context.pilot_observed else 2 if context.profile_tested
             else 1 if context.use != "unknown" else 0)
    potential = (kem and context.primitive_family == "classical_public_key"
                 and context.confidentiality == "long_lived"
                 and context.traffic_capture == "credible")
    if potential:
        priority = "prioritize_confidentiality_review"
    elif context.use == "unknown":
        priority = "confirm_operational_use"
    elif kem and "unknown" in (context.primitive_family, context.confidentiality, context.traffic_capture):
        priority = "document_primitive_confidentiality_and_capture"
    else:
        priority = "review_compatibility_and_policy"
    blocked = ("incompatible" in {context.peers, context.dependencies})
    return {
        "priority": priority,
        "workflow": _WORKFLOW[stage],
        "compatibility": ("blocked_by_incompatibility" if blocked else "profile_tested_in_lab"
                          if context.profile_tested else "not_established"),
        "harvest_now_decrypt_later": ("context_supports_review" if potential else
                                     "not_assessed" if kem or not sig else "not_signature_risk"),
        "replacement_for_evaluation_only": ["ML-KEM"] if kem else ["ML-DSA", "SLH-DSA"] if sig else [],
        "references": ([FIPS203] if kem else [FIPS204, FIPS205] if sig else []) + [TRANSITION, AGILITY],
        "hybrid_review": ("verify_named_protocol_profile_and_both_peers" if kem
                          else "not_a_key_establishment_migration"),
        "crypto_agility_checks": ["version_dependency_matrix", "bounded_pilot", "document_fallback_and_rollback"]
                                  if context.use != "unknown" else ["identify_owners_and_actual_use"],
        "automatic_action": False,
    }

def _dependency_observations(state):
    snapshot = next(iter(state["head"].values()))["snapshot"]["evidence"]
    obs = snapshot.get("crypto_observations")
    if not isinstance(obs, dict) or obs.get("schema") != "qryptpath-local-crypto-observations-r7":
        return []
    openssl = obs.get("openssl") or {}
    packages = (obs.get("libraries") or {}).get("packages") or {}
    options = (("openssl_python_tls", openssl.get("python_tls"), "runtime_observed"),
               ("openssl_crypto_backend", openssl.get("crypto_backend"), "runtime_observed"),
               *((name, packages.get(name), "installed_only") for name in ("cryptography","cffi","pycparser")))
    return [{"component": name, "version": value, "state": state,
             "migration_compatibility": "not_established"}
            for name, value, state in options
            if isinstance(value, str) and re.fullmatch(r"[0-9][0-9A-Za-z_.+!-]{0,63}", value, re.ASCII)]

def build_inventory_plan(state):
    """Only uses data from a complete, decrypted snapshot; does not conflate fixture with deployment."""
    cbom = build_anonymous_cbom(state)
    generation = next(x["value"] for x in cbom["metadata"]["properties"]
                      if x["name"] == "qryptpath:generation")
    out = []
    for asset in cbom["components"]:
        props = {p["name"].split(":", 1)[1]: p["value"] for p in asset.get("properties", [])}
        crypto = asset["cryptoProperties"]
        if crypto["assetType"] == "certificate":
            oid = props["public-key-oid"]
            cert = crypto["certificateProperties"]
            out.append({"id": asset["bom-ref"], "kind": "certificate",
                        "family": "RSA" if oid in RSA else "ECC" if oid in ECC else "other_or_unknown",
                        "key_oid": oid, "key_bits": int(props["public-key-bits"]) if "public-key-bits" in props else None,
                        "signature_ref": cert["signatureAlgorithmRef"], "validity": props["observed-validity"],
                        "classical_findings": props["classical-review"], "use": "not_observed",
                        "decision": decide(ReviewedContext())})
        elif crypto["assetType"] == "protocol":
            protocol = crypto["protocolProperties"]
            out.append({"id": asset["bom-ref"], "kind": "authorized_loopback_fixture",
                        "protocol": protocol["version"], "suite": protocol["cipherSuites"][0]["name"],
                        "negotiated_group": None, "handshake_signature_algorithm": None,
                        "deployment_use": "not_observed", "decision": decide(ReviewedContext())})
    return {"schema": "qryptpath-pq-inventory-plan-r9", "generation": generation,
            "replacements_require_review": True, "dependencies": _dependency_observations(state), "assets": out}



def main():
    import json
    import sys
    from .offline_inventory_portable_r1 import base
    if sys.argv[1:] != ["--approved-local-plan"]:
        return 2
    try:
        root = base()
        plan = from_directory(root.with_name(root.name + "-data"), builder=build_inventory_plan)
        raw = json.dumps(plan, ensure_ascii=True, allow_nan=False).encode("ascii") + b"\n"
        if len(raw) > 4 * 1024 * 1024:
            return 4
        sys.stdout.buffer.write(raw)
        return 0
    except Exception:
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
