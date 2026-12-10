"""Native loopback portal tests using synthetic customers and real SQLite."""
import http.client
import json
import threading
import unittest
from commercial_lab.customer_portal import create_portal
from commercial_lab.test_customer_sessions import CustomerSessionTests

class PortalTests(CustomerSessionTests):
    def setUp(self):
        super().setUp()
        self.server=create_portal(self.sessions)
        self.thread=threading.Thread(target=self.server.serve_forever,
                                     kwargs={"poll_interval":.02},daemon=True)
        self.thread.start()
        self.addCleanup(self.shutdown_portal)
    def shutdown_portal(self):
        self.server.shutdown()
        self.thread.join(3)
        self.server.server_close()
        self.assertFalse(self.thread.is_alive())
    def request(self,path,*,method="POST",session=None,body="{}",headers=None):
        h={"Origin":self.server.origin,"Content-Type":"application/json"}
        if session is not None:h["Authorization"]="Bearer "+session
        if headers:h.update(headers)
        conn=http.client.HTTPConnection(*self.server.server_address,timeout=3)
        try:
            conn.request(method,path,body=body if method=="POST" else None,headers=h)
            r=conn.getresponse()
            return r.status,dict(r.getheaders()),r.read()
        finally:conn.close()
    def test_local_page_and_security_headers(self):
        self.assertEqual(self.server.server_address[0],"127.0.0.1")
        status,h,body=self.request("/",method="GET")
        self.assertEqual(status,200)
        self.assertIn(b"QryptPath",body)
        self.assertEqual(h["Cache-Control"],"no-store")
        self.assertIn("frame-ancestors 'none'",h["Content-Security-Policy"])
        self.assertNotIn(self.a.encode(),body)
        self.assertEqual(self.request("/portal.js",method="GET")[0],200)
        self.assertEqual(self.request("/portal.css",method="GET")[0],200)
    def test_report_real_http_response(self):
        status,_,raw=self.request("/api/report",session=self.a)
        self.assertEqual(status,200)
        self.assertIn("Inventory observations: 10",json.loads(raw)["content"])
        self.assertEqual(self.calls,["pro_a"])
    def test_tier_and_delegation_scope(self):
        self.assertEqual(self.request("/api/fleet",session=self.a)[0],403)
        self.assertEqual(self.request("/api/fleet",session=self.b)[0],200)
        self.assertEqual(self.request("/api/portfolio",session=self.b,body='{"owners":["owner_a"]}')[0],200)
        self.assertEqual(self.request("/api/portfolio",session=self.b,body='{"owners":["owner_a","other"]}')[0],403)
        self.assertEqual(self.calls,["msp_a","owner_a"])
    def test_wrong_origin_host_and_missing_token(self):
        self.assertEqual(self.request("/api/report",session=self.a,headers={"Origin":"http://foreign.invalid"})[0],403)
        self.assertEqual(self.request("/api/report",session=self.a,headers={"Host":"foreign.invalid"})[0],403)
        self.assertEqual(self.request("/api/report")[0],401)
        self.assertEqual(self.calls,[])
    def test_unexpected_parameters_duplicate_keys_and_query_refused(self):
        self.assertEqual(self.request("/api/report",session=self.a,body='{"tenant":"msp_a"}')[0],400)
        self.assertEqual(self.request("/api/portfolio",session=self.b,body='{"owners":[],"owners":["owner_a"]}')[0],400)
        self.assertEqual(self.request("/api/report?session="+self.a,session=self.a)[0],404)
        self.assertEqual(self.calls,[])
    def test_logout_and_revocation(self):
        self.assertEqual(self.request("/api/logout",session=self.a)[0],200)
        self.assertEqual(self.request("/api/report",session=self.a)[0],403)
        self.assertEqual(self.calls,[])
    def test_token_revoked_during_http_request(self):
        self.hook=lambda:self.sessions.logout(self.a)
        status,_,raw=self.request("/api/report",session=self.a)
        self.assertEqual(status,403)
        self.assertEqual(raw,b"")
    def test_body_bound_and_cookies_refused(self):
        self.assertEqual(self.request("/api/report",session=self.a,body=" "*2049)[0],413)
        self.assertEqual(self.request("/api/report",session=self.a,headers={"Cookie":"session=invalid"})[0],400)
        self.assertEqual(self.calls,[])

for _name in tuple(vars(CustomerSessionTests)):
    if _name.startswith("test_"):setattr(PortalTests,_name,None)
del CustomerSessionTests

if __name__=="__main__":unittest.main()
