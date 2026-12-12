"""Evidence-driven review actions, never an exploit verdict or automated migration."""
from datetime import datetime, timedelta
FIPS203="https://doi.org/10.6028/NIST.FIPS.203"
FIPS204="https://doi.org/10.6028/NIST.FIPS.204"
FIPS205="https://doi.org/10.6028/NIST.FIPS.205"
TRANSITION="https://doi.org/10.6028/NIST.SP.800-131Ar2"
RSA=frozenset(("1.2.840.113549.1.1.1","1.2.840.113549.1.1.10"))
CLASSICAL=RSA|frozenset(("1.2.840.10045.2.1","1.2.840.10040.4.1","1.3.101.112","1.3.101.113"))
OLD_SIG=frozenset(("1.2.840.113549.1.1.2","1.2.840.113549.1.1.4","1.2.840.113549.1.1.5",
                   "1.2.840.10040.4.3","1.2.840.10045.4.1","1.3.14.3.2.29"))

def certificate_assessment(row, at):
    if at.tzinfo is None:raise ValueError("observation time zone required")
    a=datetime.fromisoformat(row["not_before"]); b=datetime.fromisoformat(row["not_after"])
    if a.tzinfo is None or b.tzinfo is None or a>b:raise ValueError("certificate time evidence")
    if at<a:validity="not_yet_valid"
    elif at>b:validity="expired"
    elif b-at<=timedelta(days=30):validity="ends_within_30_days"
    else:validity="within_reported_validity"
    reasons=[]; targets=[]
    if validity!="within_reported_validity":reasons.append(validity)
    oid=row.get("public_key_oid"); bits=row.get("key_bits");sig=row.get("signature_oid")
    if oid in RSA and type(bits) is int and 0<bits<2048:reasons.append("rsa_key_below_2048_review")
    if sig in OLD_SIG:reasons.append("legacy_signature_review")
    if oid in CLASSICAL:targets.append("classical_public_key_inventory")
    return {"validity":validity,"classical_review":reasons,"pq_inventory_indicators":targets,
       "usage":"not_observed","negotiated_protocol":"not_observed","exposure":"not_assessed",
       "priority":"confirm_usage_then_assess_flag" if reasons else "confirm_usage_before_prioritising",
       "proven_vulnerability":False,"automatic_replacement":None,
       "reference":([TRANSITION] if any(x.endswith("_review") for x in reasons) else [])}

def planning_references(operation=None):
    if operation=="verified_key_establishment":
        return {"standards":[FIPS203],"check":"protocol, peers, dependency support and approved transition profile"}
    if operation=="verified_signature":
        return {"standards":[FIPS204,FIPS205],"check":"signature policy, trust-chain, key management and verifier support"}
    return {"standards":[],"check":"identify real reliance and distinguish key establishment from signatures"}
