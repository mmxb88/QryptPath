"""Native loopback HTTP with synthetic IdP and billing fixtures."""
import http.client
import json
import threading
import unittest
from .oauth_api import create_oauth_api
from . import test_external_identity as fixtures

class OAuthApiTests(unittest.TestCase):
    def setUp(self):
        self.fixture=fixtures.ExternalServiceTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.server=create_oauth_api(self.fixture.external)
        self.thread=threading.Thread(target=self.server.serve_forever,
            kwargs={"poll_interval":.01},daemon=True)
        self.thread.start()
        self.addCleanup(self.shutdown)
    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)
        self.assertFalse(self.thread.is_alive())
    def request(self,path="/api/report",token="synthetic-token",body="{}",headers=None):
        h={"Origin":self.server.origin,"Authorization":"Bearer "+token,
           "Content-Type":"application/json"}
        if headers:h.update(headers)
        conn=http.client.HTTPConnection(*self.server.server_address,timeout=4)
        try:
            conn.request("POST",path,body=body,headers=h)
            r=conn.getresponse()
            self.assertEqual(r.getheader("Cache-Control"),"no-store")
            return r.status,r.read()
        finally:conn.close()
    def get(self,path,headers=None):
        conn=http.client.HTTPConnection(*self.server.server_address,timeout=4)
        try:
            conn.request("GET",path,headers=headers or {})
            r=conn.getresponse()
            return r.status,r.read(),dict(r.getheaders())
        finally:conn.close()
    def test_portal_static_origin_and_headers(self):
        for path,marker in (("/",b'Espace client OAuth'),("/portal.css",b'box-sizing'),
                            ("/oauth.js",b'AbortController')):
            status,body,headers=self.get(path)
            self.assertEqual(status,200)
            self.assertIn(marker,body)
            self.assertEqual(headers["Cache-Control"],"no-store")
            self.assertEqual(headers["Referrer-Policy"],"no-referrer")
            self.assertIn("connect-src 'self'",headers["Content-Security-Policy"])
            self.assertNotIn("Set-Cookie",headers)
        self.assertEqual(self.get("/",{"Host":"foreign.invalid"})[:2],(403,b""))
        self.assertEqual(self.get("/",{"Authorization":"Bearer synthetic-token"})[:2],(400,b""))
        self.assertEqual(self.get("/",{"Cookie":"test=1"})[:2],(400,b""))
        self.assertEqual(self.get("/?token=synthetic-token")[:2],(404,b""))
        self.assertEqual(self.fixture.calls,[])
        self.assertEqual(self.fixture.reader.reads,0)

    def test_report_and_tier_isolation(self):
        status,body=self.request()
        self.assertEqual(status,200)
        self.assertIn("Inventory observations: 10",json.loads(body)["content"])
        self.assertEqual(self.request("/api/fleet"),(403,b""))
        self.assertEqual(self.request("/api/portfolio",body='{"owners":["owner_a"]}'),(403,b""))
        self.assertEqual(self.fixture.calls,["pro_a"])
    def test_revocation_before_delivery(self):
        self.fixture.hook=lambda:self.fixture.reader.claims.update(active=False)
        self.assertEqual(self.request(),(403,b""))
        prior=list(self.fixture.calls)
        self.assertEqual(self.request(),(403,b""))
        self.assertEqual(self.fixture.calls,prior)
    def test_bad_request_never_reads_data(self):
        for kwargs,expected in [
            ({"headers":{"Origin":"http://foreign.invalid"}},403),
            ({"headers":{"Host":"foreign.invalid"}},403),
            ({"headers":{"Cookie":"test=1"}},400),
            ({"token":"bad token"},401),
            ({"body":'{"tenant":"foreign"}'},400),
            ({"body":'{"x":1,"x":2}'},400),
            ({"path":"/api/logout"},404)]:
            with self.subTest(kwargs=kwargs):
                self.assertEqual(self.request(**kwargs),(expected,b""))
        self.assertEqual(self.fixture.calls,[])
        self.assertEqual(self.fixture.reader.reads,0)


if __name__=="__main__":unittest.main()
