"""Bridge existing QryptPath normalized inventory to managed reports.

Only a trusted local caller may provide an already imported register and
its externally established collection time. No file access, collection,
authentication or transfer. The register is not proof of source authenticity.
A single copied snapshot is used for review and aggregation; no live reads
or mutation of the original register. Machines without normalized rows
are not represented, and counts are not unique assets or proof of coverage.
"""
from datetime import datetime,timezone
from collections import defaultdict
from .managed_report import MachineSummary,MAX_MACHINES,MAX_COUNT,report
from .entitlements import token
from qryptpath.offline_observation_register import ObservationRegister,MAX_ROWS
from qryptpath.offline_observation_review import review

def summarize(register,*,tenant,observed_at,authorized=False):
    if authorized is not True:
        raise PermissionError("explicit aggregate review consent required")
    if (type(register) is not ObservationRegister or not token(tenant)
            or register.tenant!=tenant or type(observed_at) is not int
            or not 0<=observed_at<=253402300799):
        raise ValueError("invalid register scope or time")
    snap=register.snapshot()
    if snap["tenant"]!=tenant or not 1<=len(snap["rows"])<=MAX_ROWS:
        raise ValueError("empty or invalid normalized coverage")
    class Frozen:
        def snapshot(self):
            return snap
    assessed=review(Frozen(),datetime.fromtimestamp(observed_at,timezone.utc))
    rows=snap["rows"]
    if len(assessed["rows"])!=len(rows):
        raise ValueError("review coverage mismatch")
    counts=defaultdict(lambda:[0,0,0])
    for i,(row,assessment) in enumerate(zip(rows,assessed["rows"])):
        machine=row["machine"]
        if not token(machine) or assessment["index"]!=i or assessment["kind"]!=row["kind"]:
            raise ValueError("invalid review scope")
        values=counts[machine]
        values[0]+=1
        if assessment["risk"] in ("classical-review","unknown-review","pqc-reported-review"):
            values[1]+=1
        elif assessment["risk"]!="not-assessed":
            raise ValueError("unknown review classification")
        if row["kind"] in ("tls-refused","application-unavailable"):
            values[2]+=1
        if len(counts)>MAX_MACHINES or max(values)>MAX_COUNT:
            raise ValueError("aggregate limits exceeded")
    return tuple(MachineSummary(tenant,m,observed_at,*counts[m]) for m in sorted(counts))

def report_register(access,*,authenticated_tenant,register,observed_at,clock,authorized=False):
    if authorized is not True:
        raise PermissionError("explicit aggregate review consent required")
    return report(access,authenticated_tenant=authenticated_tenant,
                  source=lambda tenant:summarize(register,tenant=tenant,
                      observed_at=observed_at,authorized=True),clock=clock)
