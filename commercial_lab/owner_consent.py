"""Local owner credential and consent boundary; not a public login service.

A trusted operator must verify the owner outside this module before issuing
a short-lived credential. Tokens are random and only SHA-256 digests remain
in memory. Restart invalidates credentials, not durable owner delegations.
No network, password login, identity proof, logs or token persistence.
Same-process callers and the private delegation database are trusted.
"""
import hashlib
import re
import secrets
import threading
from .entitlements import token
from .msp_portfolio import DurableDelegations,valid_time

MAX_CREDENTIALS=64
MAX_TTL=3600
CREDENTIAL=re.compile(r"qpo_[A-Za-z0-9_-]{43}",re.ASCII)

def digest(value):
    if type(value) is not str or not CREDENTIAL.fullmatch(value):
        raise PermissionError("owner credential refused")
    return hashlib.sha256(value.encode("ascii")).digest()

class OwnerConsent:
    def __init__(self,delegations,*,clock):
        if type(delegations) is not DurableDelegations or not callable(clock):
            raise ValueError("invalid owner consent boundary")
        self._delegations=delegations
        self._clock=clock
        self._lock=threading.Lock()
        self._credentials={}
        self._watermark=0
        self._closed=False

    def _time(self):
        now=self._clock()
        if self._closed or not valid_time(now) or now<self._watermark:
            raise PermissionError("owner credential unavailable")
        self._watermark=now
        for key,(_,expires) in tuple(self._credentials.items()):
            if now>=expires:del self._credentials[key]
        return now

    def issue(self,*,owner,ttl,authorized=False):
        """Trusted operator issues only after independently verifying identity."""
        if authorized is not True:
            raise PermissionError("verified owner enrollment required")
        if not token(owner) or type(ttl) is not int or not 1<=ttl<=MAX_TTL:
            raise ValueError("invalid credential enrollment")
        with self._lock:
            now=self._time()
            if not valid_time(now+ttl) or len(self._credentials)>=MAX_CREDENTIALS:
                raise ValueError("credential capacity exceeded")
            raw="qpo_"+secrets.token_urlsafe(32)
            key=digest(raw)
            if key in self._credentials:
                raise RuntimeError("credential collision")
            self._credentials[key]=(owner,now+ttl)
            return raw

    def _owner(self,credential):
        now=self._time()
        record=self._credentials.get(digest(credential))
        if record is None:
            raise PermissionError("owner credential refused")
        return record[0],now

    def grant(self,credential,*,msp,machines,expires,consent=False):
        """Owner comes exclusively from the verified credential, never input."""
        if consent is not True:
            raise PermissionError("explicit owner consent required")
        with self._lock:
            owner,now=self._owner(credential)
            self._delegations.grant(msp=msp,owner=owner,machines=machines,
                                    now=now,expires=expires,authorized=True)

    def revoke(self,credential,*,msp,consent=False):
        if consent is not True:
            raise PermissionError("explicit owner revocation required")
        with self._lock:
            owner,_=self._owner(credential)
            return self._delegations.revoke(msp=msp,owner=owner,authorized=True)

    def revoke_credential(self,credential,*,authorized=False):
        if authorized is not True:
            raise PermissionError("operator authorization required")
        with self._lock:
            return self._credentials.pop(digest(credential),None) is not None

    def close(self):
        with self._lock:
            self._closed=True
            self._credentials.clear()
