"""External OAuth boundary tests; fake IdP responses, native billing SQLite."""
import json
import unittest
from unittest.mock import patch
from commercial_lab.external_identity import ExternalIdentity,IntrospectionReader
from commercial_lab.external_services import ExternalServices
from commercial_lab.test_customer_sessions import CustomerSessionTests
from commercial_lab.test_webhook_inbox import NOW

ISSUER="https://identity.example.invalid/realms/qryptpath-test"
ENDPOINT=ISSUER+"/protocol/openid-connect/token/introspect"

def claims(**kw):
    data=dict(active=True,iss=ISSUER,aud="qryptpath-services",client_id="qryptpath-client",
              token_type="Bearer",scope="openid qryptpath:services",sub="subject_a",
              iat=NOW-10,exp=NOW+60)
    data.update(kw)
    return data

class Reader:
    issuer=ISSUER
    def __init__(self):
        self.claims=claims()
        self.reads=0
    def read(self,raw):
        self.reads+=1
        return dict(self.claims)

def identity(reader,clock):
    return ExternalIdentity(reader,issuer=ISSUER,audience="qryptpath-services",
        client_id="qryptpath-client",subjects={"subject_a":"pro_a","subject_b":"msp_a"},clock=clock)

class IdentityTests(unittest.TestCase):
    def test_exact_binding_and_ignored_tenant_claim(self):
        reader=Reader()
        reader.claims=claims(tenant="msp_a")
        self.assertEqual(identity(reader,lambda:NOW).resolve("synthetic-token"),("subject_a","pro_a"))
    def test_fail_closed_claims(self):
        for changes in (dict(active=False),dict(active=1),dict(iss="https://foreign.invalid/"),
                dict(aud=["qryptpath-services","other"]),dict(client_id="other"),
                dict(token_type="refresh_token"),dict(scope="openid"),dict(sub="unknown"),
                dict(exp=NOW),dict(iat=NOW+1),dict(nbf=NOW+1),dict(exp=NOW+3601)):
            reader=Reader()
            reader.claims=claims(**changes)
            with self.subTest(changes=changes),self.assertRaises(PermissionError):
                identity(reader,lambda:NOW).resolve("synthetic-token")
    def test_transport_fixed_https_post_and_no_redirect(self):
        reader=IntrospectionReader(endpoint=ENDPOINT,issuer=ISSUER,client_id="resource_client",
                                   client_secret="synthetic_secret_only",authorized=True)
        with patch("commercial_lab.external_identity.http.client.HTTPSConnection") as factory:
            conn=factory.return_value
            response=conn.getresponse.return_value
            response.status=200
            response.read.return_value=json.dumps(claims()).encode()
            self.assertTrue(reader.read("synthetic-token")["active"])
            self.assertEqual(factory.call_args.args,("identity.example.invalid",443))
            self.assertEqual(conn.request.call_args.args,("POST","/realms/qryptpath-test/protocol/openid-connect/token/introspect"))
            self.assertIn("token=synthetic-token",conn.request.call_args.kwargs["body"])
            response.status=302
            with self.assertRaises(PermissionError):reader.read("synthetic-token")
            self.assertEqual(factory.call_count,2)
    def test_nonprintable_endpoint_and_issuer_refused(self):
        for bad in ("\x00", "\x01", "\x1f", "\x7f", "\t", "\n", " "):
            for endpoint,issuer in ((bad+ENDPOINT,ISSUER),
                                    (ENDPOINT,bad+ISSUER),
                                    (ENDPOINT+bad,ISSUER),
                                    (ENDPOINT,ISSUER+bad)):
                with self.subTest(endpoint=repr(endpoint),issuer=repr(issuer)),self.assertRaises(ValueError):
                    IntrospectionReader(endpoint=endpoint,issuer=issuer,client_id="resource_client",
                        client_secret="synthetic_secret_only",authorized=True)
    def test_ambiguous_https_authorities_and_delimiters_refused(self):
        for old,new in (
                ("identity.example.invalid","identity.example.invalid:"),
                ("identity.example.invalid","identity.example.invalid:0443"),
                ("identity.example.invalid","identity.example.invalid\\other"),
                ("identity.example.invalid","identity%2eexample.invalid"),
                ("identity.example.invalid","[::1]extra"),
                (ISSUER,ISSUER+"?"),(ISSUER,ISSUER+"#")):
            for endpoint,issuer in ((ENDPOINT.replace(old,new),ISSUER),
                                    (ENDPOINT,ISSUER.replace(old,new))):
                with self.subTest(endpoint=endpoint,issuer=issuer),self.assertRaises(ValueError):
                    IntrospectionReader(endpoint=endpoint,issuer=issuer,client_id="resource_client",
                        client_secret="synthetic_secret_only",authorized=True)
        for host in ("IDENTITY.EXAMPLE.INVALID","identity.example.invalid:443"):
            issuer=ISSUER.replace("identity.example.invalid",host)
            endpoint=ENDPOINT.replace("identity.example.invalid",host)
            self.assertEqual(IntrospectionReader(endpoint=endpoint,issuer=issuer,client_id="resource_client",
                client_secret="synthetic_secret_only",authorized=True).issuer,issuer)
    def test_duplicate_response_and_insecure_endpoint_refused(self):
        with self.assertRaises(ValueError):
            IntrospectionReader(endpoint="http://identity.example.invalid/x",issuer=ISSUER,
                client_id="resource_client",client_secret="synthetic_secret_only",authorized=True)
        reader=IntrospectionReader(endpoint=ENDPOINT,issuer=ISSUER,client_id="resource_client",
                                   client_secret="synthetic_secret_only",authorized=True)
        with patch("commercial_lab.external_identity.http.client.HTTPSConnection") as factory:
            response=factory.return_value.getresponse.return_value
            response.status=200
            response.read.return_value=b'{"active":false,"active":true}'
            with self.assertRaises(PermissionError):reader.read("synthetic-token")

class ExternalServiceTests(CustomerSessionTests):
    def setUp(self):
        super().setUp()
        self.reader=Reader()
        self.external=ExternalServices(identity(self.reader,self.clock),self.gate,
            clock=self.clock,report_source=self.source,fleet_source=self.source,
            roster_source=lambda t:["machine_a"],delegations=self.d)
    def test_external_report_and_tier_isolation(self):
        self.assertIn("Inventory observations: 10",self.external.managed_report("synthetic-token")["content"])
        self.assertEqual(self.reader.reads,2)
        with self.assertRaises(PermissionError):self.external.own_fleet("synthetic-token")
        self.reader.claims=claims(sub="subject_b")
        self.assertEqual(self.external.own_fleet("synthetic-token")["fresh_machines"],1)
        self.assertEqual(self.external.delegated_fleet("synthetic-token",owners=["owner_a"])["organizations"],1)
        self.assertEqual(self.calls,["pro_a","msp_a","owner_a"])
    def test_external_revocation_before_delivery(self):
        self.hook=lambda:self.reader.claims.update(active=False)
        with self.assertRaises(PermissionError):self.external.managed_report("synthetic-token")
        self.assertEqual(self.reader.reads,2)
    def test_principal_change_before_delivery(self):
        self.hook=lambda:self.reader.claims.update(sub="subject_b")
        with self.assertRaises(PermissionError):self.external.managed_report("synthetic-token")
    def test_provider_failure_denies_without_source(self):
        def failure(raw):raise PermissionError("provider unavailable")
        self.reader.read=failure
        with self.assertRaises(PermissionError):self.external.managed_report("synthetic-token")
        self.assertEqual(self.calls,[])

for _name in dir(CustomerSessionTests):
    if _name.startswith("test_"):setattr(ExternalServiceTests,_name,None)
del CustomerSessionTests

if __name__=="__main__":unittest.main()
