"""Contract checks with synthetic identity claims and real SQLite."""
import json
import unittest
from commercial_lab.desktop_subscription import create,PATH
from commercial_lab.test_customer_sessions import CustomerSessionTests
from commercial_lab.test_external_identity import Reader,claims,identity
from commercial_lab.reconciliation import invalidate_account

class DesktopAPITests(unittest.TestCase):
    def setUp(self):
        self.fixture=CustomerSessionTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.reader=Reader()
        self.app=create(identity(self.reader,self.fixture.clock),self.fixture.gate)
    def req(self,**fields):
        env=dict(wsgi_url_scheme="https",PATH_INFO=PATH,QUERY_STRING="",REQUEST_METHOD="GET",
                 HTTP_AUTHORIZATION="Bearer synthetic-test-only")
        env["wsgi.url_scheme"]=env.pop("wsgi_url_scheme")
        env.update(fields); result={}
        def start(status,headers):result.update(status=int(status.split()[0]),headers=dict(headers))
        data=json.loads(b"".join(self.app(env,start)))
        return result["status"],data,result["headers"]
    def test_pro_server_scope_not_request_claim(self):
        self.reader.claims=claims(tenant="msp_a")
        status,d,h=self.req()
        self.assertEqual((status,d["organization"],d["offer"],d["features"]),(200,"pro_a","professional",["managed-reports"]))
        self.assertEqual(self.reader.reads,2)
        self.assertEqual(h["Cache-Control"],"no-store")
        self.assertNotIn("customer",d);self.assertNotIn("subscription",d);self.assertNotIn("generation",d)
    def test_msp_and_invalidation_preserves_identity(self):
        self.reader.claims=claims(sub="subject_b")
        status,d,_=self.req()
        self.assertEqual((status,d["organization"],d["features"]),(200,"msp_a",["managed-reports","fleet-supervision"]))
        invalidate_account(self.fixture.db,account=self.fixture.msp.account)
        status,d,_=self.req()
        self.assertEqual((status,d["state"],d["features"],d["checked_at"]),(200,"unverified",[],None))
    def test_unknown_token_and_url_scope(self):
        self.reader.claims=claims(sub="subject_unknown")
        self.assertEqual(self.req()[0],403)
        self.assertEqual(self.req(QUERY_STRING="organization=msp_a")[0],404)
        self.assertEqual(self.req(**{"wsgi.url_scheme":"http"})[0],400)
    def test_mid_read_revocation_returns_no_stale_projection(self):
        first=self.reader.read
        def reader(raw):
            if self.reader.reads==1:
                invalidate_account(self.fixture.db,account=self.fixture.pro.account)
            return first(raw)
        self.reader.read=reader
        status,d,_=self.req()
        self.assertEqual((status,d),(409,{"reason":"verification-changed"}))
