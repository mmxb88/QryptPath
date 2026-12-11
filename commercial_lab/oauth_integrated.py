"""Foreground integration of automatic OAuth portal and sandbox billing.

Trusted operator supplies a dedicated test identity and synthetic sources.
Both listeners remain loopback only. No public service or installation.
"""
import threading
import time
from .local_service import run_local
from .external_identity import ExternalIdentity
from .external_services import ExternalServices
from .oauth_sessions import OAuthSessions
from .oauth_login import LoginAttempt,exchange_access_token
from .automatic_portal import create_automatic_portal
from .msp_portfolio import DurableDelegations

def run_oauth_integrated(database,*,secret,account,bindings,adapter,prices,stop,
        identity,issuer,client_id,scope,report_source,fleet_source,roster_source,
        webhook_port=0,portal_port=8765,clock=lambda:int(time.time()),interval=1,
        on_portal_ready=None,on_webhook_ready=None,exchange=exchange_access_token):
    if (type(identity) is not ExternalIdentity or identity._issuer!=issuer
            or identity._client!=client_id or not isinstance(stop,threading.Event)
            or not all(callable(f) for f in (report_source,fleet_source,roster_source,clock,exchange))
            or type(portal_port) is not int or not 1024<=portal_port<=65535
            or type(webhook_port) is not int or not 0<=webhook_port<=65535
            or portal_port==webhook_port
            or any(f is not None and not callable(f) for f in (on_portal_ready,on_webhook_ready))):
        raise ValueError("invalid integrated OAuth laboratory configuration")
    LoginAttempt(issuer=issuer,client_id=client_id,scope=scope,
        redirect_uri="http://127.0.0.1:"+str(portal_port)+"/callback").cancel()
    server=sessions=worker=None
    failures=[]
    def ready(access):
        nonlocal server,sessions,worker
        services=ExternalServices(identity,access,clock=clock,report_source=report_source,
            fleet_source=fleet_source,roster_source=roster_source,
            delegations=DurableDelegations(database,account=account))
        sessions=OAuthSessions(identity,services)
        server=create_automatic_portal(sessions,issuer=issuer,client_id=client_id,
            scope=scope,port=portal_port,exchange=exchange)
        server.timeout=.1
        def receive():
            try:
                while not stop.is_set():
                    server.handle_request()
            except Exception:
                failures.append("portal receiver failed")
                stop.set()
        worker=threading.Thread(target=receive,name="qryptpath-oauth-portal",daemon=True)
        worker.start()
        if on_portal_ready is not None:
            on_portal_ready(server.server_address)
    try:
        result=run_local(database,secret=secret,account=account,bindings=bindings,
            adapter=adapter,stop=stop,port=webhook_port,clock=clock,interval=interval,
            on_ready=on_webhook_ready,access_prices=prices,on_access_ready=ready)
        if failures:
            raise RuntimeError("integrated OAuth portal failed")
        return result
    finally:
        stop.set()
        if sessions is not None:
            sessions.close()
        if worker is not None:
            worker.join(timeout=25)
        if server is not None:
            server.server_close()
        if worker is not None and worker.is_alive():
            raise RuntimeError("integrated OAuth portal did not stop")
        if server is not None and server.pending is not None:
            server.pending[1].cancel()
            server.pending=None
