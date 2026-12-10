"""Explicit, process-local MSP delegation for aggregate fleet views.

Only a trusted operator may register a separately verified owner consent.
This module does not authenticate owners or prove consent. No persistent
delegations, customer credentials, automatic access, raw inventory output,
or billing changes. A portfolio result is all-or-nothing. Authorization
and generation checks are point-in-time, not atomic with external delivery.
"""
from dataclasses import dataclass
import threading
from .entitlements import token
from .local_access import LocalAccess
from .managed_report import MAX_MACHINES
from .fleet_supervision import _aggregate

MAX_ORGS=8
MAX_DELEGATIONS=64
MAX_DURATION=86400

@dataclass(frozen=True)
class Grant:
    msp: str
    owner: str
    machines: tuple
    expires: int
    generation: int

def valid_time(value):
    return type(value) is int and 0<=value<=999999999999

class Delegations:
    def __init__(self):
        self._lock=threading.Lock()
        self._grants={}
        self._generation=0

    def grant(self,*,msp,owner,machines,now,expires,authorized=False):
        if authorized is not True:
            raise PermissionError("verified owner consent required")
        if (not token(msp) or not token(owner) or msp==owner
                or type(machines) not in (list,tuple) or not 1<=len(machines)<=MAX_MACHINES
                or not all(token(m) for m in machines) or len(set(machines))!=len(machines)
                or not valid_time(now) or not valid_time(expires)
                or not now<expires<=now+MAX_DURATION):
            raise ValueError("invalid delegation scope")
        key=(msp,owner)
        with self._lock:
            if key not in self._grants and len(self._grants)>=MAX_DELEGATIONS:
                raise ValueError("delegation registry full")
            self._generation+=1
            self._grants[key]=(Grant(msp,owner,tuple(sorted(machines)),expires,self._generation),now)

    def revoke(self,*,msp,owner,authorized=False):
        if authorized is not True:
            raise PermissionError("explicit revocation required")
        if not token(msp) or not token(owner):
            raise ValueError("invalid delegation scope")
        with self._lock:
            return self._grants.pop((msp,owner),None) is not None

    def snapshot(self,*,msp,owners,now):
        if (not token(msp) or type(owners) not in (tuple,list)
                or not 1<=len(owners)<=MAX_ORGS or not all(token(o) for o in owners)
                or len(set(owners))!=len(owners) or not valid_time(now)):
            raise ValueError("invalid portfolio scope")
        with self._lock:
            result=[]
            for owner in owners:
                row=self._grants.get((msp,owner))
                if row is None or not row[1]<=now<row[0].expires:
                    raise PermissionError("portfolio delegation unavailable")
                result.append(row[0])
            return tuple(result)

def portfolio(access,delegations,*,authenticated_msp,owners,source,clock,authorized=False):
    if authorized is not True:
        raise PermissionError("explicit portfolio review consent required")
    if (type(access) is not LocalAccess or type(delegations) is not Delegations
            or not callable(source) or not callable(clock)):
        raise ValueError("invalid portfolio boundary")
    def check():
        if access.check(authenticated_tenant=authenticated_msp,
                        service="fleet-supervision")["allowed"] is not True:
            raise PermissionError("MSP subscription unavailable")
    check()
    start=clock()
    grants=delegations.snapshot(msp=authenticated_msp,owners=owners,now=start)
    owner_scope=tuple(g.owner for g in grants)
    def validate():
        check()
        now=clock()
        if not valid_time(now) or not start<=now<=start+30:
            raise ValueError("portfolio time budget exceeded")
        if delegations.snapshot(msp=authenticated_msp,owners=owner_scope,now=now)!=grants:
            raise PermissionError("portfolio delegation changed")
    results=[]
    for grant in grants:
        validate()
        results.append(_aggregate(grant.owner,grant.machines,source,clock))
    keys=("expected_machines","fresh_machines","stale_machines","missing_machines",
          "fresh_observations","fresh_migration_review","fresh_coverage_gaps")
    result={k:sum(r[k] for r in results) for k in keys}
    result.update(organizations=len(grants),coverage_complete=False,
                  deletion_verified=False,migration_authorized=False,laboratory_only=True)
    validate()
    return result
