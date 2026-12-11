"""Short-lived process-local browser session over live OAuth introspection.

Trusted local operator only. No refresh, token persistence, cookie, public
listener, or production enrollment. ExternalServices remains responsible
for checking live identity and billing before and after every data read.
"""
import hashlib
import math
import re
import secrets
import threading
import time
from .external_identity import access_token,ExternalIdentity
from .external_services import ExternalServices

HANDLE=re.compile(r"qpo_[A-Za-z0-9_-]{43}",re.ASCII)

def key(handle):
    if type(handle) is not str or not HANDLE.fullmatch(handle):
        raise PermissionError("local OAuth session refused")
    return hashlib.sha256(handle.encode("ascii")).digest()

class OAuthSessions:
    def __init__(self,identity,services,*,clock=time.monotonic,ttl=120):
        if (type(identity) is not ExternalIdentity or type(services) is not ExternalServices
                or services._identity is not identity or not callable(clock)
                or type(ttl) is not int or not 1<=ttl<=300):
            raise ValueError("invalid local OAuth session scope")
        self._identity=identity
        self._services=services
        self._clock=clock
        self._ttl=ttl
        self._lock=threading.Lock()
        self._records={}
        self._watermark=None
        self._closed=False

    def _now(self):
        now=self._clock()
        if (self._closed or type(now) not in (int,float) or not math.isfinite(now)
                or (self._watermark is not None and now<self._watermark)):
            self._closed=True
            self._records.clear()
            raise PermissionError("local OAuth sessions unavailable")
        self._watermark=now
        for k,record in tuple(self._records.items()):
            if now>=record[2]:
                del self._records[k]
        return now

    def issue(self,raw,*,authorized=False):
        if authorized is not True:
            raise PermissionError("local OAuth enrollment refused")
        raw=access_token(raw)
        with self._lock:
            now=self._now()
            if len(self._records)>=16:
                raise PermissionError("local OAuth session capacity exceeded")
            principal=self._identity.resolve(raw)
            if self._now()>=now+self._ttl:
                raise PermissionError("local OAuth login expired")
            handle="qpo_"+secrets.token_urlsafe(32)
            k=key(handle)
            if k in self._records:
                raise RuntimeError("local OAuth session collision")
            self._records[k]=(raw,principal,now+self._ttl)
            return handle

    def _lookup(self,handle):
        with self._lock:
            self._now()
            record=self._records.get(key(handle))
            if record is None:
                raise PermissionError("local OAuth session refused")
            return record

    def logout(self,handle):
        """Invalidate local handle only; no provider logout claim."""
        with self._lock:
            return self._records.pop(key(handle),None) is not None

    def close(self):
        with self._lock:
            self._closed=True
            self._records.clear()

    def _run(self,handle,operation):
        record=self._lookup(handle)
        raw,principal,_=record
        try:
            if self._identity.resolve(raw)!=principal:
                raise PermissionError("local OAuth principal changed")
            result=operation(raw)
            if self._identity.resolve(raw)!=principal or self._lookup(handle) is not record:
                raise PermissionError("local OAuth session changed")
            return result
        except PermissionError:
            # Denials from paid service (including tier refusal) do not
            # automatically terminate an otherwise valid local login.
            raise

    def managed_report(self,handle):
        return self._run(handle,self._services.managed_report)

    def own_fleet(self,handle):
        return self._run(handle,self._services.own_fleet)

    def delegated_fleet(self,handle,*,owners):
        return self._run(handle,lambda raw:self._services.delegated_fleet(raw,owners=owners))
