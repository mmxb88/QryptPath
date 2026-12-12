"""Bounded reconciliation dispatcher for the local billing laboratory.

A trusted operator supplies an explicit registry of test bindings. Webhook
identifiers never create bindings or select provider requests. A new event
invalidates its bound tenant or conservatively fences the account. No daemon,
public listener, automatic provisioning or production billing is provided.
Only one dispatcher should be scheduled per database; generation guards
prevent stale commits but do not provide a distributed worker lease.
"""
from .entitlements import Binding, MAX_AGE, token
from .reconciliation import transaction, scope, load, same_binding, count_inbox
from .provider_worker import reconcile

REFRESH_SECONDS = 60
RETRY_SECONDS = 10
MAX_BINDINGS = 32
MAX_BATCH = 4

def due(database,binding,*,now):
    key=scope(binding,now)
    with transaction(database) as db:
        row=load(db,key)
        if row is None:
            return True
        if not same_binding(row,binding) or now<row[4]:
            raise ValueError("binding or clock regression")
        count=count_inbox(db,binding.account,binding.tenant)
        if count<row[5]:
            raise ValueError("inbox regression")
        if count!=row[5]:
            return True
        interval=RETRY_SECONDS if row[6] is None else REFRESH_SECONDS
        return now-row[4]>=interval

class Dispatcher:
    """One bounded pass at a time; cursor advances even after failed fetches."""
    def __init__(self,database,*,bindings,adapter,account,clock,batch=MAX_BATCH):
        if (type(bindings) not in (list,tuple) or not 1<=len(bindings)<=MAX_BINDINGS
                or type(batch) is not int or not 1<=batch<=MAX_BATCH
                or not token(account) or not callable(clock)
                or getattr(adapter,"account",None)!=account
                or getattr(adapter,"livemode",None) is not False):
            raise ValueError("invalid dispatcher scope")
        checked=tuple(bindings)
        for b in checked:
            scope(b,0)
            if b.account!=account:
                raise ValueError("foreign account binding")
        for key in ("tenant","customer","subscription"):
            if len({getattr(b,key) for b in checked})!=len(checked):
                raise ValueError("duplicate binding")
        self._database=database
        self._bindings=checked
        self._adapter=adapter
        self._account=account
        self._clock=clock
        self._batch=batch
        self._cursor=0

    def run_pass(self):
        attempted=0
        committed=0
        examined=0
        while examined<len(self._bindings) and attempted<self._batch:
            binding=self._bindings[self._cursor]
            self._cursor=(self._cursor+1)%len(self._bindings)
            examined+=1
            now=self._clock()
            if not due(self._database,binding,now=now):
                continue
            attempted+=1
            result=reconcile(self._database,binding,adapter=self._adapter,
                             expected_account=self._account,clock=self._clock)
            if result["committed"] is True:
                committed+=1
        return {"examined":examined,"attempted":attempted,"committed":committed,
                "laboratory_only":True}
