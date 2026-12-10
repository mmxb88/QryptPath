"""Local foreground service lifecycle with native sockets and SQLite."""
import http.client
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from commercial_lab.entitlements import Binding
from commercial_lab.local_service import run_local
from commercial_lab.reconciliation import authorize
from commercial_lab.test_reconciliation_dispatch import Adapter
from commercial_lab.test_webhook_inbox import SECRET,ACCOUNT,NOW,payload,header
from commercial_lab.webhook_http import PATH

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"billing.sqlite"
        self.binding=Binding(ACCOUNT,"tenant_a","cus_lab","sub_lab","price_pro_lab")
        self.adapter=Adapter(lambda:NOW)
        self.stop=threading.Event()
        self.ready=threading.Event()
        self.address=None
        self.result=None
        self.error=None
    def config(self):
        return dict(secret=SECRET,account=ACCOUNT,bindings=[self.binding],adapter=self.adapter,
                    stop=self.stop,clock=lambda:NOW,interval=0.02)
    def on_ready(self,address):
        self.address=address
        self.ready.set()
    def start(self):
        def target():
            try:self.result=run_local(self.db,**self.config(),on_ready=self.on_ready)
            except Exception as exc:self.error=exc
        self.thread=threading.Thread(target=target,daemon=True)
        self.thread.start()
        self.addCleanup(self.shutdown)
        self.assertTrue(self.ready.wait(3))
    def shutdown(self):
        self.stop.set()
        self.thread.join(10)
        self.assertFalse(self.thread.is_alive())
    def allowed(self):
        return authorize(self.db,self.binding,account=ACCOUNT,tenant=self.binding.tenant,
                         prices={"professional":self.binding.price,"msp":"price_msp_lab"},
                         service="managed-reports",now=NOW)["allowed"]
    def wait_until(self,predicate):
        end=time.monotonic()+3
        while time.monotonic()<end:
            if predicate():return
            time.sleep(0.01)
        self.fail("local service condition not observed")
    def test_local_delivery_and_cooperative_shutdown(self):
        self.start()
        self.assertEqual(self.address[0],"127.0.0.1")
        self.wait_until(self.allowed)
        self.adapter.refunded=True
        raw=payload()
        conn=http.client.HTTPConnection(*self.address,timeout=3)
        try:
            conn.request("POST",PATH,body=raw,headers={"Content-Type":"application/json","Stripe-Signature":header(raw)})
            response=conn.getresponse()
            self.assertEqual(response.status,200)
            self.assertEqual(response.read(),b"")
        finally:conn.close()
        self.wait_until(lambda:len(self.adapter.calls)>=2 and not self.allowed())
        self.shutdown()
        self.assertIsNone(self.error)
        self.assertTrue(self.result["stopped"])
        with self.assertRaises(OSError):
            socket.create_connection(self.address,timeout=0.5)
    def test_preexisting_stop_no_receiver_or_provider(self):
        self.stop.set()
        result=run_local(self.db,**self.config(),on_ready=self.on_ready)
        self.assertEqual(result["passes"],0)
        self.assertFalse(self.ready.is_set())
        self.assertEqual(self.adapter.calls,[])
    def test_callback_failure_closes_listener(self):
        def fail(address):
            self.address=address
            raise ValueError("test readiness callback")
        with self.assertRaisesRegex(ValueError,"test readiness callback"):
            run_local(self.db,**self.config(),on_ready=fail)
        self.assertTrue(self.stop.is_set())
        with self.assertRaises(OSError):
            socket.create_connection(self.address,timeout=0.5)
    def test_dispatch_failure_closes_listener(self):
        def fail(binding):raise RuntimeError("test fatal provider failure")
        self.adapter.fetch=fail
        with self.assertRaisesRegex(RuntimeError,"test fatal provider failure"):
            run_local(self.db,**self.config(),on_ready=self.on_ready)
        self.assertTrue(self.stop.is_set())
        with self.assertRaises(OSError):
            socket.create_connection(self.address,timeout=0.5)
    def test_invalid_interval_refused(self):
        config=self.config()
        config["interval"]=0
        with self.assertRaises(ValueError):
            run_local(self.db,**config,on_ready=self.on_ready)
        self.assertFalse(self.ready.is_set())

    def test_shutdown_revokes_previously_valid_grant(self):
        self.start()
        self.wait_until(self.allowed)
        self.shutdown()
        self.assertIsNone(self.error)
        self.assertFalse(self.allowed())

    def test_startup_clears_old_grants_even_if_listener_fails(self):
        from commercial_lab.reconciliation import begin,finish
        g=begin(self.db,self.binding,now=NOW)
        finish(self.db,self.binding,g,self.adapter.fetch(self.binding),now=NOW)
        self.assertTrue(self.allowed())
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            listener.listen()
            with self.assertRaises(OSError):
                run_local(self.db,**self.config(),port=listener.getsockname()[1])
        self.assertFalse(self.allowed())

    def test_fatal_failure_clears_other_registered_grants(self):
        from commercial_lab.reconciliation import begin,finish
        other=Binding(ACCOUNT,"tenant_b","cus_b","sub_b","price_pro_lab")
        g=begin(self.db,other,now=NOW)
        finish(self.db,other,g,self.adapter.fetch(other),now=NOW)
        def fail(binding):raise RuntimeError("fatal provider failure")
        self.adapter.fetch=fail
        with self.assertRaises(RuntimeError):
            run_local(self.db,**self.config())
        self.assertFalse(authorize(self.db,other,account=ACCOUNT,tenant=other.tenant,
            prices={"professional":other.price,"msp":"price_msp_lab"},
            service="managed-reports",now=NOW)["allowed"])

if __name__=="__main__":unittest.main()
