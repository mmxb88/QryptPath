"""MSP fleet coverage summary for one authenticated organization.

Trusted callers supply an explicitly configured machine roster and local
aggregate observations. No discovery, remote agents, cross-organization
delegation, persistent storage, or compliance assurance. Missing and stale
machines are coverage gaps, never evidence of removal. No machine IDs
leave this boundary. Authorization is checked before reading and at return.
"""
from .entitlements import token
from .local_access import LocalAccess
from .managed_report import MachineSummary,MAX_MACHINES,MAX_COUNT,MAX_SNAPSHOT_AGE

def fleet(access,*,authenticated_tenant,expected_machines,source,clock,authorized=False):
    if authorized is not True:
        raise PermissionError("explicit fleet review consent required")
    if type(access) is not LocalAccess or not callable(source) or not callable(clock):
        raise ValueError("invalid fleet boundary")
    def check():
        if access.check(authenticated_tenant=authenticated_tenant,
                        service="fleet-supervision")["allowed"] is not True:
            raise PermissionError("fleet supervision unavailable")
    check()
    result=_aggregate(authenticated_tenant,expected_machines,source,clock)
    check()
    return result

def _aggregate(tenant,expected_machines,source,clock):
    """Internal data-only aggregation; caller must enforce authorization."""
    if (type(expected_machines) not in (tuple,list)
            or not 1<=len(expected_machines)<=MAX_MACHINES
            or not all(token(m) for m in expected_machines)
            or len(set(expected_machines))!=len(expected_machines)):
        raise ValueError("invalid configured fleet")
    roster=set(expected_machines)
    started=clock()
    if type(started) is not int or started<0:
        raise ValueError("invalid fleet time")
    rows=source(tenant)
    if type(rows) not in (list,tuple) or len(rows)>len(roster):
        raise ValueError("invalid fleet observations")
    seen=set()
    snapshots=[]
    for row in rows:
        if (type(row) is not MachineSummary or row.tenant!=tenant
                or not token(row.machine) or row.machine not in roster
                or row.machine in seen or type(row.observed_at) is not int
                or not 0<=row.observed_at<=started):
            raise ValueError("foreign or ambiguous fleet observation")
        vals=(row.observations,row.migration_review,row.coverage_gaps)
        if (any(type(n) is not int or not 0<=n<=MAX_COUNT for n in vals)
                or row.migration_review>row.observations
                or row.coverage_gaps>row.observations):
            raise ValueError("invalid fleet counts")
        seen.add(row.machine)
        snapshots.append(row)
    completed=clock()
    if type(completed) is not int or not started<=completed<=started+30:
        raise ValueError("fleet review time budget exceeded")
    fresh=[r for r in snapshots if completed-r.observed_at<=MAX_SNAPSHOT_AGE]
    result={
        "expected_machines":len(roster),
        "fresh_machines":len(fresh),
        "stale_machines":len(snapshots)-len(fresh),
        "missing_machines":len(roster-seen),
        "fresh_observations":sum(r.observations for r in fresh),
        "fresh_migration_review":sum(r.migration_review for r in fresh),
        "fresh_coverage_gaps":sum(r.coverage_gaps for r in fresh),
        "coverage_complete":False,
        "deletion_verified":False,
        "migration_authorized":False,
        "laboratory_only":True,
    }
    return result
