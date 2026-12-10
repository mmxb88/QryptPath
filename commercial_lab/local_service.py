"""Explicit foreground lifecycle for the local billing laboratory.

No installation, startup registration, tunnel, public interface or live
billing. A trusted operator must supply private storage and a test adapter.
The caller owns the stop event and must run one instance per database.
Stop is cooperative: a blocked provider call cannot be forcibly canceled.
Startup and cooperative shutdown clear persisted grants for the account.
An abrupt process death or storage failure still relies on freshness limits.
"""
import threading
import time
from .reconciliation_dispatch import Dispatcher
from .reconciliation import invalidate_account
from .local_access import LocalAccess
from .webhook_http import create_server

def run_local(database, *, secret, account, bindings, adapter, stop,
              port=0, clock=lambda:int(time.time()), interval=1,
              on_ready=None, access_prices=None, on_access_ready=None):
    """Run a foreground dispatcher and a concurrent loopback receiver.

    Readiness reports the bound local address, not Stripe connectivity.
    Unexpected dispatcher or receiver failures stop the service and surface
    to the caller. No success result is returned until the receiver exits.
    """
    if (not isinstance(stop,threading.Event)
            or type(interval) not in (int,float) or not 0.01<=interval<=5
            or (on_ready is not None and not callable(on_ready))):
        raise ValueError("invalid service lifecycle")
    dispatcher=Dispatcher(database,bindings=bindings,adapter=adapter,
                          account=account,clock=clock)
    if (access_prices is None)!=(on_access_ready is None) or (on_access_ready is not None and not callable(on_access_ready)):
        raise ValueError("invalid process access configuration")
    access=None if access_prices is None else LocalAccess(
        database,account=account,bindings=bindings,prices=access_prices,stop=stop,clock=clock)
    if stop.is_set():
        return {"stopped":True,"passes":0,"laboratory_only":True}
    failures=[]
    passes=0
    invalidate_account(database,account=account)
    try:
        with create_server(database,secret=secret,account=account,port=port,clock=clock) as server:
            server.timeout=0.1
            def receiver():
                try:
                    while not stop.is_set():
                        server.handle_request()
                except Exception:
                    failures.append("receiver-failed")
                    stop.set()
            thread=threading.Thread(target=receiver,name="qryptpath-local-webhook",daemon=True)
            thread.start()
            try:
                if access is not None:
                    access.open()
                    on_access_ready(access)
                if on_ready is not None:
                    on_ready(server.server_address)
                while not stop.is_set():
                    dispatcher.run_pass()
                    passes+=1
                    stop.wait(interval)
            finally:
                stop.set()
                thread.join(timeout=8)
                if thread.is_alive():
                    raise RuntimeError("local receiver did not stop")
            if failures:
                raise RuntimeError("local receiver failed")
    finally:
        if access is not None:access.close()
        invalidate_account(database,account=account)
    return {"stopped":True,"passes":passes,"laboratory_only":True}
