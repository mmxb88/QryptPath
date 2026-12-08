"""Deterministic evidence correlation, not authenticated identity or deployment proof."""
from collections import defaultdict
import re
from .offline_observation_register import ObservationRegister

SHA=re.compile("[0-9a-f]{64}")

def correlate(register):
    if not isinstance(register,ObservationRegister):raise ValueError("validated register required")
    groups=defaultdict(list)
    for row in register.snapshot()["rows"]:
        kind=row["kind"];d=row["detail"]
        if kind in ("certificate","pki","tls"):
            family="x509-certificate"
            fp=d["certificate_sha256"] if kind=="tls" else row["identity"]
        elif kind=="ssh-key":
            family="ssh-public-key";fp=row["identity"]
        else:continue
        if type(fp) is not str or not SHA.fullmatch(fp):raise ValueError("invalid correlation fingerprint")
        groups[(family,fp)].append(row)
    result=[]
    for (family,fp),rows in sorted(groups.items()):
        attributes=defaultdict(set)
        locations=[]
        for row in rows:
            d=row["detail"];kind=row["kind"]
            if kind=="certificate":
                for a in d["algorithms"]:attributes[a["field"]].add(a["oid"])
            elif kind=="pki":
                attributes["public-key"].add(d["public_key_oid"])
                attributes["certificate-signature"].add(d["signature_oid"])
                for key in ("key_bits","not_before","not_after","ca_declared","key_usage_mask"):
                    if d[key] is not None:attributes[key].add(d[key])
            elif kind=="ssh-key":
                for key in ("algorithm","key_type","bits"):attributes[key].add(d[key])
            locations.append(dict(machine=row["machine"],kind=kind,identity=row["identity"],
                                  detail=d,sources=row["sources"]))
        conflicts=sorted(k for k,v in attributes.items() if len(v)>1)
        machines=sorted({r["machine"] for r in rows})
        endpoints=sorted({r["identity"] for r in rows if r["kind"]=="tls"})
        result.append(dict(family=family,fingerprint=fp,observations=len(rows),
                           machines=machines,reported_tls_endpoints=endpoints,
                           conflicts=conflicts,attributes={k:sorted(v) for k,v in sorted(attributes.items())},
                           occurrences=locations,
                           status="conflicting-metadata" if conflicts else "matching-reported-fingerprint" if len(rows)>1 else "single-observation"))
    return dict(tenant=register.tenant,groups=result,unique_reported_fingerprints=len(result),
                correlated_groups=sum(g["observations"]>1 for g in result),
                conflicts=sum(bool(g["conflicts"]) for g in result),
                evidence_verified=False,migration_authorized=False,
                limitation="Exact reported fingerprint within the same object family only. Machine aliases are source labels; TLS source machine need not host the endpoint. No key sharing, ownership, usage, deployment, package-version or dependency proof.")
