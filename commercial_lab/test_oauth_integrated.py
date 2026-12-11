"""Actual loopback listeners and SQLite with fictional identity/billing adapters."""
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlencode, urlsplit
import hashlib
import base64
import json
import socket
import sqlite3
import threading
import time
import unittest

from .entitlements import Binding
from .managed_report import MachineSummary
from .oauth_integrated import run_oauth_integrated
from .test_external_identity import ISSUER, Reader, identity
from .test_reconciliation_dispatch import Adapter
from .test_webhook_inbox import ACCOUNT, NOW, SECRET, header, payload
from .webhook_http import PATH

class OAuthIntegratedTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.database = Path(temp.name) / "billing.sqlite"
        self.reader = Reader()
        self.stop = threading.Event()
        self.portal = self.webhook = None
        self.portal_ready, self.webhook_ready = threading.Event(), threading.Event()
        self.adapter = Adapter(lambda: NOW)
        self.exchanges = []
        self.reads = []
        self.result = None
        self.failure = None

    def config(self, port):
        def capture(which, address):
            setattr(self, which, address)
            getattr(self, which + "_ready").set()

        def source(tenant):
            self.reads.append(tenant)
            return [MachineSummary(tenant, "lab_machine", NOW-10, 5, 1, 0)]

        def exchange(**kw):
            self.exchanges.append(kw)
            return "synthetic-token"

        return dict(secret=SECRET, account=ACCOUNT,
            bindings=[Binding(ACCOUNT,"pro_a","cus_lab","sub_lab","price_pro_lab")],
            adapter=self.adapter, prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
            stop=self.stop, clock=lambda: NOW, interval=.02,
            identity=identity(self.reader, lambda: NOW), issuer=ISSUER,
            client_id="qryptpath-client", scope="qryptpath:services",
            report_source=source, fleet_source=source, roster_source=lambda _:["lab_machine"],
            portal_port=port, exchange=exchange,
            on_portal_ready=lambda addr:capture("portal", addr),
            on_webhook_ready=lambda addr:capture("webhook", addr))

    def start(self):
        with closing(socket.socket()) as port:
            port.bind(("127.0.0.1",0))
            cfg = self.config(port.getsockname()[1])
        def run():
            try:
                self.result = run_oauth_integrated(self.database, **cfg)
            except Exception as exc:
                self.failure = exc
        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        self.addCleanup(self.shutdown)
        self.assertTrue(self.portal_ready.wait(3), type(self.failure).__name__)
        self.assertTrue(self.webhook_ready.wait(3), type(self.failure).__name__)

    def shutdown(self):
        self.stop.set()
        self.thread.join(5)
        self.assertFalse(self.thread.is_alive())

    def request(self, path, *, method="POST", cookie=None):
        heads = {"Origin":"http://127.0.0.1:"+str(self.portal[1]),"Content-Type":"application/json"}
        if cookie:
            heads["Cookie"] = cookie
        with closing(HTTPConnection(*self.portal, timeout=3)) as conn:
            conn.request(method, path, body=b"{}" if method=="POST" else None, headers=heads)
            response = conn.getresponse()
            self.assertEqual(response.getheader("Cache-Control"),"no-store")
            return response.status,response.read(),response.getheaders()

    def test_combined_grant_cookie_tier_and_webhook_revocation(self):
        self.start()
        self.assertEqual((self.portal[0],self.webhook[0]),("127.0.0.1","127.0.0.1"))
        self.assertNotEqual(self.portal[1],self.webhook[1])
        self.assertEqual(self.request("/api/report")[0],403)
        status,body,headers = self.request("/api/login")
        self.assertEqual(status,200)
        q = parse_qs(urlsplit(json.loads(body)["authorization_url"]).query)
        self.assertEqual(q["code_challenge_method"],["S256"])
        binding = next(v.split(";",1)[0] for k,v in headers if k=="Set-Cookie" and v.startswith("qpl="))
        callback = "/callback?"+urlencode({"code":"fictional-code","state":q["state"][0],"iss":ISSUER})
        status,_,headers = self.request(callback,method="GET",cookie=binding)
        self.assertEqual(status,303)
        session = next(v for k,v in headers if k=="Set-Cookie" and v.startswith("qps="))
        self.assertIn("HttpOnly; Secure; SameSite=Strict",session)
        self.assertNotIn("synthetic-token",session)
        proof = base64.urlsafe_b64encode(hashlib.sha256(self.exchanges[0]["verifier"].encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(proof,q["code_challenge"][0])
        cookie = session.split(";",1)[0]
        deadline = time.monotonic()+3
        while True:
            code,body,_ = self.request("/api/report",cookie=cookie)
            if code==200 or time.monotonic()>=deadline:
                break
            time.sleep(.02)
        self.assertEqual(code,200)
        self.assertIn(b"Inventory observations: 5",body)
        self.assertEqual(set(self.reads),{"pro_a"})
        self.assertEqual(self.request("/api/fleet",cookie=cookie)[0],403)
        self.adapter.refunded=True
        raw=payload()
        with closing(HTTPConnection(*self.webhook,timeout=3)) as conn:
            conn.request("POST",PATH,body=raw,headers={"Content-Type":"application/json","Stripe-Signature":header(raw)})
            response=conn.getresponse()
            self.assertEqual(response.status,200)
            response.read()
        self.assertEqual(self.request("/api/report",cookie=cookie)[0],403)
        deadline = time.monotonic()+3
        while True:
            with closing(sqlite3.connect(self.database)) as db:
                row=db.execute("SELECT evidence FROM reconciliation WHERE account=? AND tenant=?",(ACCOUNT,"pro_a")).fetchone()
            if row and row[0] and json.loads(row[0])["refunded"] is True:
                break
            if time.monotonic()>=deadline:
                self.fail("simulated refund was not persisted")
            time.sleep(.02)
        self.assertEqual(self.request("/api/report",cookie=cookie)[0],403)
        self.shutdown()
        with closing(sqlite3.connect(self.database)) as db:
            saved=db.execute("SELECT evidence FROM reconciliation WHERE account=? AND tenant=?",(ACCOUNT,"pro_a")).fetchone()
        self.assertEqual(saved,(None,))
        self.assertIsNone(self.failure)
        self.assertTrue(self.result["stopped"])
        for address in (self.portal,self.webhook):
            with self.assertRaises(OSError), closing(socket.create_connection(address,timeout=.3)):
                pass

    def test_occupied_local_port_fails_closed(self):
        with closing(socket.socket()) as port:
            port.bind(("127.0.0.1",0))
            port.listen()
            with self.assertRaises(OSError):
                run_oauth_integrated(self.database,**self.config(port.getsockname()[1]))
        self.assertTrue(self.stop.is_set())
        self.assertFalse(self.portal_ready.is_set())
        self.assertFalse(self.webhook_ready.is_set())
