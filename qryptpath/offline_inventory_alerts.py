"""Conservative transition alerts from validated local observation snapshots.

No network delivery, trust inference or migration authorization. The same
condition on the same observed identity is reported once until it disappears.
"""
from collections import Counter
from datetime import datetime,timezone
from .offline_observation_register import ObservationRegister
from .offline_observation_review import review

def conditions(register,as_of,renewal_days=90):
    if not isinstance(register,ObservationRegister):raise ValueError("register required")
    result=review(register,as_of,renewal_days)
    rows=register.snapshot()["rows"]
    found=set()
    for a in result["rows"]:
        r=rows[a["index"]]
        key=(r["machine"],r["kind"],r["identity"])
        if a["validity"] in ("expired","renewal-review","not-yet-valid"):
            found.add((*key,a["validity"]))
        if a["risk"] in ("classical-review","unknown-review"):
            found.add((*key,a["risk"]))
        if r["kind"]=="tls-refused":found.add((*key,"observation-refused"))
        if r["kind"]=="application-unavailable":found.add((*key,"application-not-running"))
    return found

def alert_summary(current,as_of,*,previous=None,previous_as_of=None,renewal_days=90):
    if (previous is None)!=(previous_as_of is None):raise ValueError("incomplete previous baseline")
    if previous is not None:
        if not isinstance(previous,ObservationRegister) or not isinstance(current,ObservationRegister) or previous.tenant!=current.tenant:
            raise ValueError("register scope mismatch")
        if not isinstance(as_of,datetime) or not isinstance(previous_as_of,datetime) or as_of.tzinfo is None or previous_as_of.tzinfo is None or as_of.utcoffset() is None or previous_as_of.utcoffset() is None or as_of<previous_as_of:
            raise ValueError("nonmonotonic review time")
    now=conditions(current,as_of,renewal_days)
    old=set() if previous is None else conditions(previous,previous_as_of,renewal_days)
    def counts(items):return dict(sorted(Counter(k[-1] for k in items).items()))
    return dict(as_of=as_of.astimezone(timezone.utc).isoformat(),renewal_days=renewal_days,
                active=counts(now),new=counts(now-old),no_longer_observed=counts(old-now),
                baseline=previous is None,evidence_verified=False,resolution_verified=False,
                migration_authorized=False,delivery="local-aggregate-only")
