"""Integrated foreground sandbox billing and customer portal lifecycle.

Only trusted operators may supply tenant data sources and enroll sessions.
No public listener, real payment, TLS, daemon installation or remote identity
provider. Both listeners are loopback only. Readiness is socket readiness,
not Stripe qualification or evidence of entitlement. Stop is cooperative.
"""
import threading
import time
from .local_service import run_local
from .customer_sessions import CustomerSessions
from .customer_portal import create_portal
from .msp_portfolio import DurableDelegations

def run_integrated(database,*,secret,account,bindings,adapter,prices,stop,
                   report_source,fleet_source,roster_source,
                   webhook_port=0,portal_port=0,clock=lambda:int(time.time()),
                   interval=1,on_portal_ready=None,on_webhook_ready=None):
    if (not isinstance(stop,threading.Event)
            or not all(callable(f) for f in (report_source,fleet_source,roster_source,clock))
            or any(type(p) is not int or not 0<=p<=65535 for p in (webhook_port,portal_port))
            or (webhook_port!=0 and webhook_port==portal_port)
            or any(f is not None and not callable(f) for f in (on_portal_ready,on_webhook_ready))):
        raise ValueError("invalid integrated laboratory configuration")
    server=None
    sessions=None
    thread=None
    failures=[]
    def access_ready(access):
        nonlocal server,sessions,thread
        sessions=CustomerSessions(access,clock=clock,report_source=report_source,
            fleet_source=fleet_source,roster_source=roster_source,
            delegations=DurableDelegations(database,account=account))
        server=create_portal(sessions,port=portal_port)
        server.timeout=.1
        def receiver():
            try:
                while not stop.is_set():server.handle_request()
            except Exception:
                failures.append("portal receiver failed")
                stop.set()
        worker=threading.Thread(target=receiver,name="qryptpath-local-portal",daemon=True)
        worker.start()
        thread=worker
        if on_portal_ready is not None:
            on_portal_ready(server.server_address,sessions)
    try:
        result=run_local(database,secret=secret,account=account,bindings=bindings,
                         adapter=adapter,stop=stop,port=webhook_port,clock=clock,
                         interval=interval,on_ready=on_webhook_ready,access_prices=prices,
                         on_access_ready=access_ready)
        if failures:raise RuntimeError("local portal failed")
        return result
    finally:
        stop.set()
        if sessions is not None:sessions.close()
        if thread is not None:
            thread.join(timeout=8)
        if server is not None:server.server_close()
        if thread is not None and thread.is_alive():
            raise RuntimeError("local portal did not stop")
