"""First managed-report deliverable, synthetic local laboratory only.

The trusted source must supply tenant-scoped aggregate observations, not
arbitrary uploaded files or Stripe metadata. Existing MIT exports are not
restricted. This service is not a collector, authentication provider, signed
report or compliance assessment. No external calls or persistent report
storage. Check entitlement before acquisition and immediately before return;
a concurrent change after the final decision is outside this boundary.
"""
from dataclasses import dataclass
from .entitlements import token
from .local_access import LocalAccess

MAX_MACHINES=128
MAX_COUNT=1000000
MAX_SNAPSHOT_AGE=86400

@dataclass(frozen=True)
class MachineSummary:
    tenant: str
    machine: str
    observed_at: int
    observations: int
    migration_review: int
    coverage_gaps: int

def report(access,*,authenticated_tenant,source,clock):
    """Render a bounded Markdown report for the authenticated tenant.

    Source and clock are trusted in-process dependencies. Source must
    return a list or tuple of MachineSummary objects for exactly that tenant.
    No raw asset identifiers, machine aliases, or secrets are rendered.
    """
    if type(access) is not LocalAccess or not callable(source) or not callable(clock):
        raise ValueError("invalid report boundary")
    def check():
        if access.check(authenticated_tenant=authenticated_tenant,
                        service="managed-reports")["allowed"] is not True:
            raise PermissionError("managed report unavailable")
    check()
    started=clock()
    if type(started) is not int or started<0:
        raise ValueError("invalid report time")
    summaries=source(authenticated_tenant)
    if type(summaries) not in (list,tuple) or not 1<=len(summaries)<=MAX_MACHINES:
        raise ValueError("invalid report coverage")
    seen=set()
    counts=[0,0,0]
    oldest=started
    for row in summaries:
        if (type(row) is not MachineSummary or row.tenant!=authenticated_tenant
                or not token(row.machine) or row.machine in seen
                or type(row.observed_at) is not int
                or not 0<=row.observed_at<=started
                or started-row.observed_at>MAX_SNAPSHOT_AGE):
            raise ValueError("invalid or foreign report observation")
        values=(row.observations,row.migration_review,row.coverage_gaps)
        if (any(type(n) is not int or not 0<=n<=MAX_COUNT for n in values)
                or row.migration_review>row.observations):
            raise ValueError("invalid report counts")
        seen.add(row.machine)
        oldest=min(oldest,row.observed_at)
        counts=[a+b for a,b in zip(counts,values)]
    completed=clock()
    if type(completed) is not int or not started<=completed<=started+30:
        raise ValueError("report time budget exceeded")
    if completed-oldest>MAX_SNAPSHOT_AGE:
        raise ValueError("report observations expired")
    body=(
        "# QryptPath — Managed inventory summary\n\n"
        "Laboratory only — not a compliance assessment.\n\n"
        f"Machines represented: {len(seen)}\n\n"
        f"Inventory observations: {counts[0]}\n\n"
        f"Observations requiring migration review: {counts[1]}\n\n"
        f"Reported coverage gaps: {counts[2]}\n\n"
        f"Oldest observation age (seconds): {completed-oldest}\n\n"
        "Review coverage gaps and validate migration candidates with asset owners. "
        "Observed inventory does not establish cryptographic usage or PQC compliance.\n"
    )
    check()
    return {"format":"text/markdown","content":body,"laboratory_only":True}
