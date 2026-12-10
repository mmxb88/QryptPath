"""Native dual loopback service with SQLite and synthetic payment observations."""
import http.client
import socket
import threading
import tempfile
import time
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.integrated_service import run_integrated
from commercial_lab.managed_report import MachineSummary
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_webhook_inbox import ACCOUNT,NOW,SECRET,payload,header
from commercial_lab.webhook_http import PATH

class IntegratedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"billing.sqlite"
        self.stop=threading.Event()
        self.ready=threading.Event()
        self.billing_ready=threading.Event()
        self.binding=Binding(ACCOUNT,"tenant_a","cus_a","sub_a","price_pro_lab")
        self.adapter=Adapter(lambda:NOW)
        self.result=None
        self.error=None
    def source(self,t):
        return [MachineSummary(t,"machine_a",NOW-10,5,1,0)]
    def portal_ready(self,address,sessions):
        self.portal=address
        self.sessions=sessions
        self.ready.set()
    def webhook_ready(self,address):
        self.webhook=address
        self.billing_ready.set()
    def config(self):
        return dict(secret=SECRET,account=ACCOUNT,bindings=[self.binding],
            adapter=self.adapter,prices={"professional":"price_pro_lab","msp":"price_msp_lab"},
            stop=self.stop,clock=lambda:NOW,interval=.02,report_source=self.source,
            fleet_source=self.source,roster_source=lambda t:["machine_a"],
            on_portal_ready=self.portal_ready,on_webhook_ready=self.webhook_ready)
    def start(self):
        def target():
            try:self.result=run_integrated(self.db,**self.config())
            except Exception as e:self.error=e
        self.thread=threading.Thread(target=target,daemon=True)
        self.thread.start()
        self.addCleanup(self.shutdown)
        self.assertTrue(self.ready.wait(3))
        self.assertTrue(self.billing_ready.wait(3))
    def shutdown(self):
        self.stop.set()
        self.thread.join(12)
        self.assertFalse(self.thread.is_alive())
    def issue(self):
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            try:return self.sessions.issue(tenant=self.binding.tenant,ttl=60,authorized=True)
            except PermissionError:time.sleep(.02)
        self.fail("no reconciled entitlement")
    def request(self,session):
        conn=http.client.HTTPConnection(*self.portal,timeout=3)
        try:
            conn.request("POST","/api/report",body="{}",headers={"Origin":"http://127.0.0.1:"+str(self.portal[1]),
                "Authorization":"Bearer "+session,"Content-Type":"application/json"})
            r=conn.getresponse()
            return r.status,r.read()
        finally:conn.close()
    def test_dual_listener_report_and_webhook_revocation(self):
        self.start()
        self.assertEqual(self.portal[0],"127.0.0.1")
        self.assertEqual(self.webhook[0],"127.0.0.1")
        self.assertNotEqual(self.portal[1],self.webhook[1])
        session=self.issue()
        status,body=self.request(session)
        self.assertEqual(status,200)
        self.assertIn(b"Inventory observations: 5",body)
        self.adapter.refunded=True
        raw=payload()
        conn=http.client.HTTPConnection(*self.webhook,timeout=3)
        try:
            conn.request("POST",PATH,body=raw,headers={"Content-Type":"application/json","Stripe-Signature":header(raw)})
            response=conn.getresponse()
            self.assertEqual(response.status,200)
            response.read()
        finally:conn.close()
        self.assertEqual(self.request(session),(403,b""))
        self.shutdown()
        self.assertIsNone(self.error)
        self.assertTrue(self.result["stopped"])
        with self.assertRaises(PermissionError):self.sessions.managed_report(session)
        for address in (self.portal,self.webhook):
            with self.assertRaises(OSError):socket.create_connection(address,timeout=.5)
    def test_portal_bind_failure_stops_service(self):
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1",0))
            occupied.listen()
            with self.assertRaises(OSError):
                run_integrated(self.db,**self.config(),portal_port=occupied.getsockname()[1])
        self.assertTrue(self.stop.is_set())
        self.assertFalse(self.ready.is_set())
    def test_ready_callback_failure_closes_portal(self):
        def fail(address,sessions):
            self.portal_ready(address,sessions)
            raise RuntimeError("test callback failure")
        cfg=self.config()
        cfg["on_portal_ready"]=fail
        with self.assertRaisesRegex(RuntimeError,"test callback failure"):
            run_integrated(self.db,**cfg)
        self.assertTrue(self.stop.is_set())
        with self.assertRaises(OSError):socket.create_connection(self.portal,timeout=.5)
    def test_fatal_provider_failure_closes_both_listeners(self):
        def fail(binding):raise RuntimeError("test fatal provider")
        self.adapter.fetch=fail
        with self.assertRaisesRegex(RuntimeError,"test fatal provider"):
            run_integrated(self.db,**self.config())
        self.assertTrue(self.stop.is_set())
        for address in (self.portal,self.webhook):
            with self.assertRaises(OSError):socket.create_connection(address,timeout=.5)
    def test_already_stopped_no_portal(self):
        self.stop.set()
        result=run_integrated(self.db,**self.config())
        self.assertEqual(result["passes"],0)
        self.assertFalse(self.ready.is_set())
        self.assertFalse(self.billing_ready.is_set())

if __name__=="__main__":unittest.main()
