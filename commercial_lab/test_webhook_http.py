"""Real loopback sockets and SQLite, synthetic signed messages only."""
import http.client
import socket
from contextlib import closing
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from commercial_lab.webhook_http import create_server,PATH
from commercial_lab.test_webhook_inbox import SECRET,ACCOUNT,NOW,payload,header
from commercial_lab.entitlements import Binding,Evidence
from commercial_lab.reconciliation import begin,finish,authorize

class HTTPReceiverTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db=Path(self.temp.name)/"receiver.sqlite"
        self.server=create_server(self.db,secret=SECRET,account=ACCOUNT,clock=lambda:NOW)
        self.port=self.server.server_address[1]
        self.thread=threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":0.01},daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
    def request(self,body=None,signature=None,path=PATH,method="POST",headers=None,header_only=False):
        body=payload() if body is None else body
        h={"Content-Type":"application/json","Stripe-Signature":header(body) if signature is None else signature}
        if headers is not None:h.update(headers)
        conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=4)
        try:
            conn.request(method,path,body=None if header_only else body,headers=h)
            response=conn.getresponse()
            self.assertEqual(response.read(),b"")
            return response.status
        finally:conn.close()
    def test_signed_delivery_and_duplicate(self):
        self.assertEqual(self.server.server_address[0],"127.0.0.1")
        self.assertEqual(self.request(),200)
        self.assertEqual(self.request(),200)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM inbox").fetchone()[0],1)
    def test_bad_signature_and_live_event(self):
        self.assertEqual(self.request(signature="t="+str(NOW)+",v1="+"0"*64),400)
        self.assertEqual(self.request(body=payload(livemode=True)),400)
        self.assertFalse(self.db.exists())
    def test_wrong_path_method_and_encoding(self):
        # These status decisions require only headers. No unread client body.
        self.assertEqual(self.request(body=b"",path=PATH+"?x=1"),404)
        self.assertEqual(self.request(body=b"",method="GET"),501)
        self.assertEqual(self.request(body=b"",headers={"Content-Encoding":"gzip"}),400)
        self.assertEqual(self.request(body=b"",headers={"Content-Type":"text/plain"}),400)
        self.assertFalse(self.db.exists())
    def test_duplicate_content_length_refused(self):
        raw=payload()
        request=("POST "+PATH+" HTTP/1.0\r\nContent-Type: application/json\r\n"
                 "Content-Length: "+str(len(raw))+"\r\nContent-Length: "+str(len(raw))+
                 "\r\nStripe-Signature: "+header(raw)+"\r\n\r\n").encode()+raw
        with socket.create_connection(("127.0.0.1",self.port),timeout=4) as conn:
            conn.sendall(request)
            self.assertIn(b"400",conn.recv(1024).split(b"\r\n")[0])
        self.assertFalse(self.db.exists())
    def test_large_body_and_chunked_refused(self):
        self.assertEqual(self.request(body=b"",headers={"Content-Length":"262145"}),413)
        self.assertEqual(self.request(body=None,headers={"Transfer-Encoding":"chunked"},header_only=True),400)
        self.assertFalse(self.db.exists())
    def test_header_rejection_with_eager_body_does_not_create_state(self):
        try:
            self.assertEqual(self.request(path=PATH+"?x=1"),404)
        except ConnectionAbortedError as error:
            # Windows can abort delivery when closing with unread bytes.
            self.assertEqual(getattr(error,"winerror",None),10053)
        self.assertFalse(self.db.exists())
    def test_storage_failure_not_acknowledged(self):
        self.server.database=Path(self.temp.name)/"missing"/"db.sqlite"
        self.assertEqual(self.request(),503)
    def test_delivery_invalidates_existing_entitlement(self):
        b=Binding(ACCOUNT,"tenant_a","cus_lab","sub_lab","price_pro_lab")
        e=Evidence(ACCOUNT,"tenant_a","cus_lab","sub_lab","price_pro_lab",False,
                   "active",1,NOW-100,NOW+1000,NOW,True,False,False,False)
        g=begin(self.db,b,now=NOW)
        finish(self.db,b,g,e,now=NOW)
        def access():
            return authorize(self.db,b,account=ACCOUNT,tenant=b.tenant,
                             prices={"professional":b.price,"msp":"price_msp_lab"},
                             service="managed-reports",now=NOW)["allowed"]
        self.assertTrue(access())
        self.assertEqual(self.request(),200)
        self.assertFalse(access())

if __name__=="__main__":unittest.main()
