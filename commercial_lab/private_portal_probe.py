"""Operator-only read-only Stripe sandbox and local portal smoke qualification.

Requires exactly two independently provisioned active paid synthetic test
subscriptions, one per tier. Uses a disposable private database, real
loopback HTTP, synthetic inventory and no Stripe writes or webhook listener.
No browser, public login, renewal, production or actual webhook qualification.
Only aggregate success counts are printed; all credentials remain private.
"""
import argparse
import http.client
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
from .private_launch import workspace
from .reconciliation_dispatch import Dispatcher
from .provider_worker import reconcile
from .local_access import LocalAccess
from .customer_sessions import CustomerSessions
from .customer_portal import create_portal
from .msp_portfolio import DurableDelegations
from .managed_report import MachineSummary

def qualify(database,*,account,bindings,prices,adapter,clock=lambda:int(time.time())):
    # Validate registry and test mode before any provider read.
    Dispatcher(database,bindings=bindings,adapter=adapter,account=account,clock=clock)
    if (type(prices) is not dict or set(prices)!={"professional","msp"}
            or len(bindings)!=2 or len(set(prices.values()))!=2
            or {b.price for b in bindings}!=set(prices.values())):
        raise ValueError("one paid test subscription per tier required")
    adapter.preflight(bindings)
    for b in bindings:
        if reconcile(database,b,adapter=adapter,expected_account=account,clock=clock)["committed"] is not True:
            raise ValueError("payment chain unresolved")
    stop=threading.Event()
    gate=LocalAccess(database,account=account,bindings=bindings,prices=prices,stop=stop,clock=clock)
    def source(tenant):
        return [MachineSummary(tenant,"synthetic_machine",clock(),5,1,1)]
    sessions=CustomerSessions(gate,clock=clock,report_source=source,fleet_source=source,
        roster_source=lambda t:["synthetic_machine"],delegations=DurableDelegations(database,account=account))
    gate.open()
    try:
        with create_portal(sessions) as server:
            worker=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.05},daemon=True)
            worker.start()
            def request(path,credential):
                conn=http.client.HTTPConnection(*server.server_address,timeout=3)
                try:
                    conn.request("POST",path,body="{}",headers={"Origin":server.origin,
                        "Authorization":"Bearer "+credential,"Content-Type":"application/json"})
                    response=conn.getresponse()
                    return response.status,response.read(65536)
                finally:conn.close()
            result={"paid_bindings":0,"reports":0,"msp_fleet":0,"professional_fleet_refused":0,
                    "logout_refused":0,"laboratory_only":True,"synthetic_inventory":True,
                    "real_webhook_tested":False,"browser_tested":False}
            try:
                for b in bindings:
                    credential=sessions.issue(tenant=b.tenant,ttl=60,authorized=True)
                    result["paid_bindings"]+=1
                    status,body=request("/api/report",credential)
                    if status!=200 or "Inventory observations: 5" not in json.loads(body)["content"]:
                        raise ValueError("report qualification refused")
                    result["reports"]+=1
                    status,body=request("/api/fleet",credential)
                    if b.price==prices["msp"]:
                        if status!=200 or json.loads(body)["fresh_machines"]!=1:
                            raise ValueError("MSP qualification refused")
                        result["msp_fleet"]+=1
                    else:
                        if status!=403 or body:raise ValueError("Professional separation failed")
                        result["professional_fleet_refused"]+=1
                    if request("/api/logout",credential)[0]!=200 or request("/api/report",credential)!=(403,b""):
                        raise ValueError("logout qualification refused")
                    result["logout_refused"]+=1
                return result
            finally:
                stop.set()
                sessions.close()
                server.shutdown()
                worker.join(5)
                if worker.is_alive():raise RuntimeError("portal shutdown incomplete")
    finally:
        sessions.close()
        gate.close()

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace",required=True)
    args=parser.parse_args(argv)
    try:
        with workspace(args.workspace,require_webhook=False,include_prices=True) as cfg:
            with tempfile.TemporaryDirectory(prefix="portal-probe-",dir=cfg["database"].parent) as scratch:
                database=Path(scratch)/"qualification.sqlite"
                fd=os.open(database,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                os.close(fd)
                result=qualify(database,account=cfg["account"],bindings=cfg["bindings"],
                               prices=cfg["prices"],adapter=cfg["adapter"])
        print(json.dumps(result,sort_keys=True),flush=True)
        return 0
    except (OSError,ValueError,TypeError,RuntimeError,sqlite3.Error,KeyError,http.client.HTTPException):
        print("QRYPTPATH_TEST_PORTAL_PROBE_REFUSED",flush=True)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
