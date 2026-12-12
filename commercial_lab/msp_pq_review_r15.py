"""Offline review of QryptPath pseudonymized certificate CBOMs; emits aggregates only."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import zipfile

MAX_BYTES = 8 * 1024 * 1024
SCOPE = "organization-certificate-inventory"
RSA = {"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"}
ECC = {"1.2.840.10045.2.1", "1.3.101.112", "1.3.101.113", "1.3.101.110", "1.3.101.111"}
LEGACY = {"1.2.840.113549.1.1.2", "1.2.840.113549.1.1.3", "1.2.840.113549.1.1.4",
          "1.2.840.113549.1.1.5", "1.2.840.10040.4.3", "1.2.840.10045.4.1", "1.3.14.3.2.29"}
OID = re.compile(r"[0-2](?:\.[0-9]{1,20}){1,30}", re.ASCII)
SOURCES = {"windows-store", "debian-ca"}
FRESH = {"recent", "stale"}

def pairs(items):
    out = {}
    for key, value in items:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out

def load(payload):
    if not 0 < len(payload) <= MAX_BYTES:
        raise ValueError("input size")
    return json.loads(payload, object_pairs_hook=pairs)

def stamp(value):
    t = datetime.fromisoformat(value)
    if t.utcoffset() is None:
        raise ValueError("timezone required")
    return t

def properties(item):
    values = {}
    obs = []
    for row in item["properties"]:
        k = row["name"]
        if k == "qryptpath:observation":
            obs.append(load(row["value"].encode("utf-8")))
        elif k in values:
            raise ValueError("duplicate property")
        else:
            values[k] = row["value"]
    return values, obs

def review(payload):
    document = load(payload)
    if (document["bomFormat"], document["specVersion"]) != ("CycloneDX", "1.6"):
        raise ValueError("unexpected CBOM format")
    meta, _ = properties(document["metadata"])
    if (meta.get("qryptpath:scope"), meta.get("qryptpath:usage")) != (SCOPE, "not-observed"):
        raise ValueError("unsupported inventory/usage scope")
    generated = stamp(document["metadata"]["timestamp"])
    components = document["components"]
    by_ref = {row["bom-ref"]: row for row in components}
    if len(by_ref) != len(components):
        raise ValueError("duplicate CBOM reference")
    alg = Counter()
    counts, families, validity, sizes, serials = (Counter() for _ in range(5))
    sources, freshness, generations = Counter(), Counter(), set()
    for row in components:
        c = row["cryptoProperties"]
        if c["assetType"] == "algorithm":
            counts["algorithm_definitions"] += 1
            continue
        if c["assetType"] != "certificate":
            raise ValueError("unsupported observation kind")
        p, obs = properties(row)
        if not obs or p.get("qryptpath:usage") != "not-observed":
            raise ValueError("certificate usage or provenance unsupported")
        kr = c["certificateProperties"]
        signature = by_ref[kr["signatureAlgorithmRef"]]["cryptoProperties"]
        oid = signature["oid"]
        pk = p["qryptpath:public-key-oid"]
        if not OID.fullmatch(oid) or not OID.fullmatch(pk) or signature["assetType"] != "algorithm" or signature["algorithmProperties"]["primitive"] != "signature":
            raise ValueError("invalid algorithm reference")
        family = "RSA" if pk in RSA else "ECC" if pk in ECC else "other_or_unknown"
        bits = p.get("qryptpath:public-key-bits")
        if bits is not None:
            if not re.fullmatch(r"[1-9][0-9]{0,5}", bits, re.ASCII):
                raise ValueError("invalid key size")
            sizes[f"{family}:{bits}"] += 1
        flag = p["qryptpath:classic-legacy-signature"]
        if flag not in {"true","false"}:
            raise ValueError("invalid legacy-signature flag")
        if (flag == "true") != (oid in LEGACY):
            counts["legacy_classification_disagreement"] += 1
        counts["legacy_signature_by_oid"] += oid in LEGACY
        counts["reported_legacy_signature"] += flag == "true"
        counts["rsa_below_2048"] += family == "RSA" and bits is not None and int(bits) < 2048
        dates = (stamp(kr["notValidBefore"]), stamp(kr["notValidAfter"]))
        if dates[1] < dates[0]:
            raise ValueError("inconsistent validity bounds")
        serial = p["qryptpath:serial-class"]
        if serial not in {"positive","zero","negative","unknown"}:
            raise ValueError("unknown serial status")
        agents = set()
        for event in obs:
            agent, source, generation, fresh = (event[k] for k in ("agent","source","generation","freshness"))
            instant = stamp(event["observed"])
            if (source not in SOURCES or fresh not in FRESH or type(generation) is not int or generation < 1
                    or instant > generated or type(agent) is not str or not 1 <= len(agent) <= 64 or agent in agents):
                raise ValueError("invalid observation provenance")
            agents.add(agent)
            generations.add((agent, generation))
            sources[source] += 1
            freshness[fresh] += 1
        counts["certificate_components"] += 1
        counts["certificates_on_multiple_agents"] += len(agents) > 1
        counts["observation_occurrences"] += len(obs)
        alg[oid] += 1
        families[family] += 1
        serials[serial] += 1
        validity["expired" if generated > dates[1] else "not_yet_valid" if generated < dates[0] else "within_validity_period"] += 1
    return {
        "schema": "qryptpath-msp-pq-review-r4",
        "source": {"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload),
                   "as_of": generated.isoformat(), "scope": SCOPE,
                   "upstream_authenticity": "not_reverified_by_offline_analyzer",
                   "cyclonedx_schema_validation": "not_performed_by_analyzer"},
        "confirmed_from_file": {"counts": dict(counts), "families": dict(families),
            "validity_as_of_export": dict(validity), "serial_classes": dict(serials),
            "key_sizes": dict(sizes), "certificate_signature_oid_counts": dict(alg),
            "observation_sources": dict(sources), "export_freshness_labels": dict(freshness),
            "agent_count": len({a for a,_ in generations})},
        "usage_assessment": {"operational_usage": "not_observed", "effective_trust": "not_assessed",
            "protocol_or_handshake": "not_observed", "capture_exposure": "not_assessed",
            "confidentiality_lifetime": "not_known", "harvest_now_decrypt_later": "not_assessed",
            "migration_readiness": "not_established", "proven_vulnerabilities": None,
            "automatic_migration": False, "missing_categories": meta["qryptpath:missing-categories"].split(",")},
        "admin_review": [
            "Confirm current relying services, certificate roles, trust policies, and actual secure protocols.",
            "Check whether certificates flagged for expired validity, legacy signature, short RSA key, or atypical serial are still relied on.",
            "Document data confidentiality lifetime and credible capture exposure before assessing collection-now/decryption-later risk.",
            "Map library and peer dependencies and qualify interoperability before proposing any replacement."
        ],
        "conditional_references": {
            "confirmed_key_establishment": {"algorithm":"ML-KEM","standard":"FIPS 203","url":"https://csrc.nist.gov/pubs/fips/203/final"},
            "confirmed_signature": [{"algorithm":"ML-DSA","standard":"FIPS 204","url":"https://csrc.nist.gov/pubs/fips/204/final"},
                                     {"algorithm":"SLH-DSA","standard":"FIPS 205","url":"https://csrc.nist.gov/pubs/fips/205/final"}]
        }
    }

def read_input(path):
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as archive:
            candidates = [it for it in archive.infolist() if it.filename == "consolidated.cdx.json"]
            if len(candidates) != 1 or candidates[0].file_size > MAX_BYTES:
                raise ValueError("invalid archive member")
            with archive.open(candidates[0]) as src:
                return src.read(MAX_BYTES + 1)
    with path.open("rb") as src:
        return src.read(MAX_BYTES + 1)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cbom", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    report = review(read_input(a.cbom))
    with a.output.open("x",encoding="utf-8",newline="\n") as f:
        json.dump(report, f, indent=2, sort_keys=True, allow_nan=False)
        f.write("\n")

if __name__ == "__main__":
    main()
