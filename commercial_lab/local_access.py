"""Process-local authorization boundary for future paid service handlers.

This is NOT user authentication, an HTTP endpoint or a transferable token.
Only trusted in-process callers may use it after authenticating a tenant.
Persisted reconciliation evidence alone must never authorize a paid service.
A process crash destroys this boundary; a new process must start closed.
No guarantee is made about operations already admitted before shutdown.
"""
import threading
import sqlite3
import os
from .entitlements import Binding,token
from .reconciliation import authorize,authorize_in_transaction,install_colocated_fence

def denied(reason):
    return {"allowed":False,"tier":None,"reason":reason,"laboratory_only":True}

class LocalAccess:
    def __init__(self,database,*,account,bindings,prices,stop,clock):
        if (not isinstance(stop,threading.Event) or not callable(clock)
                or not token(account) or type(prices) is not dict
                or set(prices)!={"professional","msp"}
                or not all(token(p) and p.startswith("price_") for p in prices.values())
                or len(set(prices.values()))!=2):
            raise ValueError("invalid process access scope")
        registry=tuple(bindings)
        if (not registry or any(type(b) is not Binding or b.account!=account
                or b.price not in prices.values() for b in registry)
                or len({b.tenant for b in registry})!=len(registry)):
            raise ValueError("invalid process access registry")
        self._database=database
        self._account=account
        self._registry={b.tenant:b for b in registry}
        self._prices=dict(prices)
        self._stop=stop
        self._clock=clock
        self._lock=threading.Lock()
        self._active=False
        self._closed=False

    @property
    def account(self):
        return self._account

    def open(self):
        with self._lock:
            if self._closed or self._stop.is_set() or self._active:
                raise ValueError("process access cannot open")
            self._active=True

    def close(self):
        with self._lock:
            self._active=False
            self._closed=True

    def _enabled(self):
        with self._lock:
            return self._active and not self._closed and not self._stop.is_set()

    def prepare_colocated(self,path):
        if not os.path.samefile(self._database,path):
            raise ValueError("billing and MSP commit domains must be the same file")
        install_colocated_fence(path)

    def check(self,*,authenticated_tenant,service):
        return self._check(authenticated_tenant,service)

    def in_commit(self,db,*,authenticated_tenant,service):
        return self._check(authenticated_tenant,service,db=db)

    def _check(self,tenant,service,*,db=None):
        # Never hold the process mutex while waiting for SQLite. A writer
        # holds the SQLite reservation when it checks its epoch.
        if not self._enabled():
            return denied("service-inactive")
        if not token(tenant) or tenant not in self._registry:
            return denied("binding-mismatch")
        binding=self._registry[tenant]
        params=dict(account=self._account,prices=self._prices,tenant=tenant,service=service,now=self._clock())
        try:
            if db is None:
                decision=authorize(self._database,binding,**params)
            else:
                name=db.execute("PRAGMA database_list").fetchone()[2]
                if not db.in_transaction or not os.path.samefile(self._database,name):
                    return denied("commit-domain-mismatch")
                decision=authorize_in_transaction(db,binding,**params)
        except (OSError,ValueError,TypeError,sqlite3.Error):
            return denied("evidence-unavailable")
        return decision if self._enabled() else denied("service-inactive")
