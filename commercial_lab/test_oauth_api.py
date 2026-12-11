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



class LoginAttemptTests(unittest.TestCase):
    def setUp(self):
        from .oauth_login import LoginAttempt
        from urllib.parse import parse_qs,urlsplit
        self.now=100
        self.issuer="https://localhost/realms/test"
        self.host="127.0.0.1:8765"
        self.attempt=LoginAttempt(issuer=self.issuer,client_id="test-client",
            scope="qryptpath:services",redirect_uri="http://"+self.host+"/callback",
            clock=lambda:self.now,ttl=10)
        self.query=parse_qs(urlsplit(self.attempt.authorization_url).query)
    def target(self,**changes):
        from urllib.parse import urlencode
        params={"code":"test-code","state":self.query["state"][0],"iss":self.issuer}
        params.update(changes)
        return "/callback?"+urlencode(params)
    def test_single_use_and_pkce(self):
        import hashlib,base64
        code,verifier=self.attempt.consume(self.target(),host=self.host)
        self.assertEqual(code,"test-code")
        expected=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        self.assertEqual(self.query["code_challenge"],[expected])
        self.assertEqual(self.query["code_challenge_method"],["S256"])
        with self.assertRaises(PermissionError):
            self.attempt.consume(self.target(),host=self.host)
    def test_invalid_does_not_consume(self):
        for path,host in [(self.target(state="wrong"),self.host),
                          (self.target(iss="https://foreign.invalid"),self.host),
                          (self.target()+"&state=duplicate",self.host),
                          (self.target()+"&error=denied",self.host),
                          (self.target(),"foreign.invalid"),
                          (self.target().replace("/callback","/other",1),self.host)]:
            with self.assertRaises(PermissionError):
                self.attempt.consume(path,host=host)
        self.assertEqual(self.attempt.consume(self.target(),host=self.host)[0],"test-code")
    def test_expiration_fences_even_after_clock_recovery(self):
        self.now=110
        with self.assertRaises(PermissionError):
            self.attempt.consume(self.target(),host=self.host)
        self.now=101
        with self.assertRaises(PermissionError):
            self.attempt.consume(self.target(),host=self.host)
    def test_concurrent_consumption(self):
        from concurrent.futures import ThreadPoolExecutor
        def consume(_):
            try:
                self.attempt.consume(self.target(),host=self.host)
                return True
            except PermissionError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(consume,range(8))),1)
    def test_cancel_and_clock_rollback(self):
        self.attempt.cancel()
        with self.assertRaises(PermissionError):
            self.attempt.consume(self.target(),host=self.host)
        self.setUp()
        self.now=99
        with self.assertRaises(PermissionError):
            self.attempt.consume(self.target(),host=self.host)
        self.now=100
        with self.assertRaises(PermissionError):
            self.attempt.consume(self.target(),host=self.host)


class OAuthSessionTests(unittest.TestCase):
    def setUp(self):
        from .oauth_sessions import OAuthSessions
        self.fixture=fixtures.ExternalServiceTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.now=100
        self.sessions=OAuthSessions(self.fixture.external._identity,self.fixture.external,
                                    clock=lambda:self.now,ttl=10)
        self.addCleanup(self.sessions.close)
    def issue(self):
        return self.sessions.issue("synthetic-token",authorized=True)
    def test_opaque_handle_and_tier(self):
        handle=self.issue()
        self.assertTrue(handle.startswith("qpo_"))
        self.assertNotIn("synthetic-token",handle)
        self.assertIn("Inventory observations: 10",self.sessions.managed_report(handle)["content"])
        with self.assertRaises(PermissionError):self.sessions.own_fleet(handle)
        self.assertEqual(self.fixture.calls,["pro_a"])
    def test_unapproved_and_unknown(self):
        with self.assertRaises(PermissionError):self.sessions.issue("synthetic-token")
        with self.assertRaises(PermissionError):self.sessions.managed_report("synthetic-token")
        self.assertEqual(self.fixture.calls,[])
    def test_revoked_provider(self):
        handle=self.issue()
        self.fixture.reader.claims.update(active=False)
        with self.assertRaises(PermissionError):self.sessions.managed_report(handle)
        self.assertEqual(self.fixture.calls,[])
    def test_logout_during_read(self):
        handle=self.issue()
        self.fixture.hook=lambda:self.sessions.logout(handle)
        with self.assertRaises(PermissionError):self.sessions.managed_report(handle)
        self.assertEqual(self.fixture.calls,["pro_a"])
        with self.assertRaises(PermissionError):self.sessions.managed_report(handle)
        self.assertEqual(self.fixture.calls,["pro_a"])
    def test_expiry_and_clock_rollback(self):
        handle=self.issue()
        self.now=110
        with self.assertRaises(PermissionError):self.sessions.managed_report(handle)
        self.now=109
        with self.assertRaises(PermissionError):self.issue()
        self.now=111
        with self.assertRaises(PermissionError):self.issue()
        self.assertEqual(self.fixture.calls,[])
    def test_principal_change(self):
        handle=self.issue()
        self.fixture.reader.claims.update(sub="subject_b")
        with self.assertRaises(PermissionError):self.sessions.managed_report(handle)
        self.assertEqual(self.fixture.calls,[])


class AutomaticPortalTests(unittest.TestCase):
    def setUp(self):
        import socket
        from .automatic_portal import create_automatic_portal
        from .oauth_sessions import OAuthSessions
        self.fixture=fixtures.ExternalServiceTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.sessions=OAuthSessions(self.fixture.external._identity,self.fixture.external)
        self.addCleanup(self.sessions.close)
        self.exchanges=0
        def exchange(**kwargs):
            self.exchanges+=1
            return "synthetic-token"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        self.server=create_automatic_portal(self.sessions,issuer="https://localhost/realms/test",
            client_id="test-client",scope="qryptpath:services",port=port,exchange=exchange)
        self.thread=threading.Thread(target=self.server.serve_forever,
            kwargs={"poll_interval":.01},daemon=True)
        self.thread.start()
        self.addCleanup(self.shutdown)
    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)
    def request(self,path,method="POST",cookie=None,origin=None):
        h={}
        if method=="POST":h.update({"Content-Type":"application/json","Origin":origin or self.server.origin})
        if cookie:h["Cookie"]=cookie
        conn=http.client.HTTPConnection(*self.server.server_address,timeout=4)
        try:
            conn.request(method,path,body="{}" if method=="POST" else None,headers=h)
            r=conn.getresponse()
            return r.status,r.read(),r.getheaders()
        finally:conn.close()
    def login(self):
        from urllib.parse import parse_qs,urlsplit,urlencode
        status,body,headers=self.request("/api/login")
        self.assertEqual(status,200)
        binding=next(v for k,v in headers if k=="Set-Cookie" and v.startswith("qpl="))
        self.assertIn("HttpOnly; Secure; SameSite=Lax",binding)
        q=parse_qs(urlsplit(json.loads(body)["authorization_url"]).query)
        target="/callback?"+urlencode({"code":"test-code","state":q["state"][0],"iss":self.server.issuer})
        return target,binding.split(";",1)[0]
    def test_login_report_logout(self):
        target,binding=self.login()
        self.assertEqual(self.request(target,"GET")[0],403)
        self.assertEqual(self.exchanges,0)
        status,body,headers=self.request(target,"GET",binding)
        self.assertEqual((status,body),(303,b""))
        session=next(v for k,v in headers if k=="Set-Cookie" and v.startswith("qps="))
        self.assertIn("HttpOnly; Secure; SameSite=Strict",session)
        self.assertNotIn("synthetic-token",session)
        handle=session.split(";",1)[0]
        self.assertEqual(self.request(target,"GET",binding)[0],403)
        self.assertEqual(self.exchanges,1)
        status,body,_=self.request("/api/report",cookie=handle)
        self.assertEqual(status,200)
        self.assertIn("Inventory observations: 10",json.loads(body)["content"])
        self.assertEqual(self.request("/api/fleet",cookie=handle)[:2],(403,b""))
        self.assertEqual(self.request("/api/report",cookie=handle,origin="http://foreign.invalid")[:2],(403,b""))
        self.assertEqual(self.request("/api/logout",cookie=handle)[0],200)
        self.assertEqual(self.request("/api/report",cookie=handle)[:2],(403,b""))
    def test_cancel_pending_and_no_token_field(self):
        status,body,_=self.request("/","GET")
        self.assertEqual(status,200)
        self.assertNotIn(b'id="token"',body)
        target,binding=self.login()
        self.assertEqual(self.request("/api/logout",cookie=binding)[0],200)
        self.assertEqual(self.request(target,"GET",binding)[0],403)
        self.assertEqual(self.exchanges,0)
        self.assertEqual(self.fixture.calls,[])

if __name__=="__main__":unittest.main()
