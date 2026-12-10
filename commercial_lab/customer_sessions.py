"""Local customer sessions for the paid service laboratory.

Enrollment requires independently verified identity by a trusted operator.
Sessions are account-bound, short-lived and process-local. No public login,
HTTP, OAuth, payment or raw inventory export. Source callbacks are trusted
server-side dependencies; the client cannot provide them. Recheck both
session and subscription before returning any result.
"""
import hashlib
import re
import secrets
import threading
from .entitlements import token
from .local_access import LocalAccess
from .managed_report import report
from .fleet_supervision import fleet
from .msp_portfolio import DurableDelegations,portfolio,valid_time

MAX_SESSIONS=64
MAX_TTL=1800
SESSION=re.compile(r"qpc_[A-Za-z0-9_-]{43}",re.ASCII)

def digest(raw):
    if type(raw) is not str or not SESSION.fullmatch(raw):
        raise PermissionError("customer session refused")
    return hashlib.sha256(raw.encode("ascii")).digest()

class CustomerSessions:
    def __init__(self,access,*,clock,report_source,fleet_source,roster_source,delegations):
        if (type(access) is not LocalAccess or type(delegations) is not DurableDelegations
                or delegations.account!=access.account
                or not all(callable(f) for f in (clock,report_source,fleet_source,roster_source))):
            raise ValueError("invalid customer service scope")
        self._access=access
        self._clock=clock
        self._report_source=report_source
        self._fleet_source=fleet_source
        self._roster_source=roster_source
        self._delegations=delegations
        self._lock=threading.Lock()
        self._sessions={}
        self._closed=False
        self._watermark=0

    def _time(self):
        now=self._clock()
        if self._closed or not valid_time(now) or now<self._watermark:
            raise PermissionError("customer session unavailable")
        self._watermark=now
        for key,(_,expires) in tuple(self._sessions.items()):
            if now>=expires:del self._sessions[key]
        return now

    def issue(self,*,tenant,ttl,authorized=False):
        if authorized is not True:
            raise PermissionError("verified customer enrollment required")
        if not token(tenant) or type(ttl) is not int or not 1<=ttl<=MAX_TTL:
            raise ValueError("invalid customer enrollment")
        with self._lock:
            now=self._time()
            if not valid_time(now+ttl) or len(self._sessions)>=MAX_SESSIONS:
                raise ValueError("session capacity exceeded")
            if self._access.check(authenticated_tenant=tenant,service="managed-reports")["allowed"] is not True:
                raise PermissionError("customer entitlement unavailable")
            raw="qpc_"+secrets.token_urlsafe(32)
            key=digest(raw)
            if key in self._sessions:raise RuntimeError("session collision")
            self._sessions[key]=(tenant,now+ttl)
            return raw

    def _resolve(self,raw,service):
        with self._lock:
            self._time()
            record=self._sessions.get(digest(raw))
            if record is None:
                raise PermissionError("customer session refused")
            tenant=record[0]
            if self._access.check(authenticated_tenant=tenant,service=service)["allowed"] is not True:
                raise PermissionError("customer entitlement unavailable")
            return tenant

    def logout(self,raw):
        with self._lock:
            return self._sessions.pop(digest(raw),None) is not None

    def close(self):
        with self._lock:
            self._closed=True
            self._sessions.clear()

    def managed_report(self,raw):
        service="managed-reports"
        tenant=self._resolve(raw,service)
        result=report(self._access,authenticated_tenant=tenant,
                      source=self._report_source,clock=self._clock)
        self._resolve(raw,service)
        return result

    def own_fleet(self,raw):
        service="fleet-supervision"
        tenant=self._resolve(raw,service)
        roster=self._roster_source(tenant)
        self._resolve(raw,service)
        result=fleet(self._access,authenticated_tenant=tenant,
                     expected_machines=roster,source=self._fleet_source,
                     clock=self._clock,authorized=True)
        self._resolve(raw,service)
        return result

    def delegated_fleet(self,raw,*,owners):
        service="fleet-supervision"
        tenant=self._resolve(raw,service)
        result=portfolio(self._access,self._delegations,authenticated_msp=tenant,
                         owners=owners,source=self._fleet_source,
                         clock=self._clock,authorized=True)
        self._resolve(raw,service)
        return result
