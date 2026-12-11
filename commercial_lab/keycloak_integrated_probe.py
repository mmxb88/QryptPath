"""Compose the real disposable IdP with the billing lab; no browser or Stripe."""
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
import json
import threading
import time

from .entitlements import Binding
from .external_identity import ExternalIdentity
from .managed_report import MachineSummary
from .oauth_integrated import run_oauth_integrated
from .test_reconciliation_dispatch import Adapter
from .test_webhook_inbox import ACCOUNT, NOW, SECRET, header, payload
from .webhook_http import PATH

def qualify(*, issuer, resource, client, scope, subject, reader, login):
    stop = threading.Event()
    portal_ready, billing_ready = threading.Event(), threading.Event()
    addresses, failure = {}, []
    adapter = Adapter(lambda: NOW)
    def ready(name, event, address):
        addresses[name] = address
        event.set()
    def source(tenant):
        if tenant != "pro_a":
            raise RuntimeError("INTEGRATED_WRONG_TENANT")
        return [MachineSummary(tenant, "lab_machine", NOW-10, 5, 1, 0)]
    def http(method, path, *, payload_body=None, cookie=None, signed=None):
        name = "billing" if signed else "portal"
        address = addresses[name]
        heads = {"Origin": "http://127.0.0.1:8766", "Content-Type": "application/json"}
        if cookie:
            heads["Cookie"] = cookie
        if signed:
            heads["Stripe-Signature"] = signed
        with closing(HTTPConnection(*address,timeout=5)) as conn:
            conn.request(method,path,body=payload_body,headers=heads)
            response=conn.getresponse()
            return response.status,response.read(262144),response.getheaders()
    def ok(check,label):
        if not check:
            raise RuntimeError(label)
        print(label,flush=True)
    with TemporaryDirectory(prefix="qp-integrated-") as temp:
        def serve():
            try:
                answer = run_oauth_integrated(Path(temp)/"qa.sqlite",
                    secret=SECRET,account=ACCOUNT,adapter=adapter,
                    bindings=[Binding(ACCOUNT,"pro_a","cus_lab","sub_lab","price_pro_lab")],
                    prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
                    stop=stop,clock=lambda:NOW,interval=.05,portal_port=8766,
                    identity=ExternalIdentity(reader,issuer=issuer,audience=resource,
                        client_id=client,subjects={subject:"pro_a"},clock=lambda:int(time.time())),
                    issuer=issuer,client_id=client,scope=scope,
                    report_source=source,fleet_source=source,roster_source=lambda _ : ["lab_machine"],
                    on_portal_ready=lambda a:ready("portal",portal_ready,a),
                    on_webhook_ready=lambda a:ready("billing",billing_ready,a))
                if answer.get("stopped") is not True:
                    failure.append("lifecycle")
            except Exception:
                failure.append("server")
                stop.set()
        worker=threading.Thread(target=serve,daemon=True)
        worker.start()
        try:
            ok(portal_ready.wait(8) and billing_ready.wait(8) and all(a[0]=="127.0.0.1" for a in addresses.values()),"INTEGRATED_LOOPBACK_OK")
            ok(http("POST","/api/report",payload_body=b"{}")[0]==403,"INTEGRATED_ANONYMOUS_DENIED")
            code,body,heads=http("POST","/api/login",payload_body=b"{}")
            ok(code==200,"INTEGRATED_LOGIN_STARTED")
            binding=next(v.split(";",1)[0] for k,v in heads if k=="Set-Cookie" and v.startswith("qpl="))
            callback=login(json.loads(body)["authorization_url"])
            ok(callback.scheme=="http" and callback.netloc=="127.0.0.1:8766" and callback.path=="/callback" and not callback.fragment,"INTEGRATED_EXACT_CALLBACK")
            status,_,heads=http("GET",callback.path+"?"+callback.query,cookie=binding)
            ok(status==303,"INTEGRATED_REAL_KEYCLOAK_CODE_EXCHANGED")
            handle=next(v for k,v in heads if k=="Set-Cookie" and v.startswith("qps="))
            ok("HttpOnly; Secure; SameSite=Strict" in handle,"INTEGRATED_OPAQUE_COOKIE")
            cookie=handle.split(";",1)[0]
            status,body,_=http("POST","/api/report",payload_body=b"{}",cookie=cookie)
            ok(status==200 and b"Inventory observations: 5" in body,"INTEGRATED_REAL_IDP_SYNTHETIC_BILLING_REPORT_OK")
            ok(http("POST","/api/fleet",payload_body=b"{}",cookie=cookie)[0]==403,"INTEGRATED_MSP_BOUNDARY_OK")
            adapter.refunded=True
            raw=payload()
            ok(http("POST",PATH,payload_body=raw,signed=header(raw))[0]==200,"INTEGRATED_LOCAL_SIGNED_FIXTURE_OK")
            ok(http("POST","/api/report",payload_body=b"{}",cookie=cookie)[0]==403,"INTEGRATED_REVOKED_GRANT_REFUSED")
        finally:
            stop.set()
            worker.join(10)
        ok(not worker.is_alive() and not failure,"INTEGRATED_SHUTDOWN_OK")
