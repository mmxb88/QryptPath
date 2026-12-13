"""Deterministic review of validated register observations, not asset assurance."""
from collections import Counter
from datetime import datetime,timezone,timedelta
from .cert_evidence import classify_oid

VALIDITY=("expired","not-yet-valid","renewal-review","within-declared-validity","unknown")
RISK=("classical-review","pqc-reported-review","unknown-review","not-assessed")

def review(register,as_of,renewal_days=90):
    if not isinstance(as_of,datetime) or as_of.tzinfo is None or as_of.utcoffset() is None:
        raise ValueError("timezone-aware reference time required")
    if type(renewal_days) is not int or not 1<=renewal_days<=365:raise ValueError("invalid renewal window")
    as_of=as_of.astimezone(timezone.utc)
    rows=[]
    validity=Counter();risk=Counter();sizes=Counter()
    for i,row in enumerate(register.snapshot()["rows"]):
        d=row["detail"]
        kind=row["kind"]
        state="unknown";priority="not-assessed"
        algorithms=[]
        if kind=="pki":
            start=datetime.strptime(d["not_before"],"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            end=datetime.strptime(d["not_after"],"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if as_of>end:state="expired"
            elif as_of<start:state="not-yet-valid"
            elif end-as_of<=timedelta(days=renewal_days):state="renewal-review"
            else:state="within-declared-validity"
            algorithms=[classify_oid(d["public_key_oid"],"public-key"),classify_oid(d["signature_oid"],"certificate-signature")]
            sizes["known" if d["key_bits"] is not None else "unknown"]+=1
        elif kind=="certificate":
            algorithms=d["algorithms"]
            if not algorithms and d.get("status")=="nonpositive-serial-fingerprint-only":
                priority="unknown-review"
        if algorithms:
            classes={a["classification"] for a in algorithms}
            if "quantum-vulnerable-algorithm-reported" in classes:priority="classical-review"
            elif classes=={"pqc-algorithm-reported"}:priority="pqc-reported-review"
            else:priority="unknown-review"
        elif kind=="adcs-template":
            from .offline_adcs import ALGORITHMS
            priority="classical-review" if d["asymmetric_algorithm"] in ALGORITHMS else "unknown-review"
        elif kind=="ssh-key":
            priority="classical-review" # validated classical public-key record
        elif kind=="tls":
            priority={"classical-group-observed":"classical-review","hybrid-pqc-group-observed":"pqc-reported-review"}.get(d["key_exchange_classification"],"unknown-review")
        if kind in ("pki","certificate"):validity[state]+=1
        risk[priority]+=1
        rows.append(dict(index=i,kind=kind,validity=state,risk=priority))
    return dict(as_of=as_of.isoformat(),renewal_days=renewal_days,rows=rows,
                validity_counts={k:validity[k] for k in VALIDITY},
                risk_counts={k:risk[k] for k in RISK},
                pki_size_counts={k:sizes[k] for k in ("known","unknown")},
                evidence_verified=False,migration_authorized=False,
                count_basis="normalized-observations-not-unique-assets",
                limitation="Declared validity only, not trust or revocation. Algorithm observations do not establish usage or PQC assurance.")
