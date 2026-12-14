import base64
import hashlib
import json
import unittest
import threading
import time
from urllib.request import urlopen
from qryptpath.professional_oauth_consol07 import browser_login
from urllib.parse import parse_qs, urlencode, urlsplit
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from qryptpath.professional_oauth_consol07 import PkceAttempt

def b64(x):
    return base64.urlsafe_b64encode(x).rstrip(b"=").decode()

class Realm:
    issuer = "https://keycloak.example/realms/qp"
    def __init__(self, private):
        self.private = private
        self.orgs = {"tenant-a": ["reviewer", "admin"], "tenant-b": ["msp-operator"]}
        self.mod, self.info_subject, self.calls, self.userinfo_calls = {}, "subject", 0, 0
        self.fail_userinfo = False
    def jwks(self):
        n = self.private.public_key().public_numbers().n
        return {"keys": [{"kid":"kid", "n":b64(n.to_bytes(256, "big")), "e":"AQAB",
                           "kty":"RSA", "alg":"RS256", "use":"sig"}]}
    def exchange(self, fields):
        self.calls += 1
        assert fields["grant_type"] == "authorization_code"
        assert fields["redirect_uri"] == self.query["redirect_uri"][0]
        assert fields["client_id"] == "qp-desktop"
        assert b64(hashlib.sha256(fields["code_verifier"].encode()).digest()) == self.query["code_challenge"][0]
        header = b64(b'{"alg":"RS256","kid":"kid"}')
        claims = dict(iss=self.issuer, aud="qp-desktop", azp="qp-desktop", sub="subject",
                      iat=99, exp=115, nonce=self.query["nonce"][0])
        claims.update(self.mod)
        payload = b64(json.dumps(claims).encode())
        signed = (header + "." + payload).encode()
        sig = self.private.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        if getattr(self, "bad_signature", False):
            sig = bytes([sig[0] ^ 1]) + sig[1:]
        return dict(access_token="access.token", token_type="Bearer", expires_in=30,
                    id_token=signed.decode()+"."+b64(sig))
    def userinfo(self, token):
        assert token == "access.token"
        self.userinfo_calls += 1
        if self.fail_userinfo:
            raise TimeoutError()
        return {"sub": self.info_subject, "qryptpath_organization_roles": self.orgs}

class TestOAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    def setUp(self):
        self.realm = Realm(self.key)
        self.mono = 10
        self.offer, self.org, self.status = "professional", "tenant-a", "active"
        self.attempt = PkceAttempt(self.realm, "qp-desktop", 22121,
                                   mono=lambda: self.mono, wall=lambda:100)
        self.realm.query = parse_qs(urlsplit(self.attempt.authorization_url).query)
        self.q = {"iss": self.realm.issuer, "state": self.realm.query["state"][0], "code": "code"}
        self.after_projection = lambda: None
    def projection(self, token):
        assert token == "access.token"
        self.after_projection()
        return json.dumps(dict(schema="qryptpath-subscription-r23", subject="subject",
                               organization=self.org, offer=self.offer, state=self.status,
                               checked_at=100, period_start=20, period_end=250,
                               cancel_at_period_end=False, features=["managed-reports"]
                               if self.offer == "professional" else ["fleet-supervision"])).encode()
    def complete(self, peer="127.0.0.1", host="127.0.0.1:22121"):
        return self.attempt.complete("/oauth/callback?"+urlencode(self.q), peer=peer, host=host,
                                     projection=self.projection)
    def selected(self):
        s = self.complete()
        s.select("tenant-a")
        return s
    def test_exact_pkce_and_binding(self):
        self.assertEqual(self.realm.query["code_challenge_method"], ["S256"])
        s = self.selected()
        grant = s.guard("managed-reports")
        self.assertEqual(grant.role, "reviewer")
    def test_wrong_state(self):
        self.q["state"] = "bad"
        with self.assertRaises(PermissionError): self.complete()
        self.assertEqual(self.realm.calls, 0)
    def test_wrong_issuer(self):
        self.q["iss"] = "https://wrong.example/realms/qp"
        with self.assertRaises(PermissionError): self.complete()
    def test_wrong_peer_or_host(self):
        with self.assertRaises(PermissionError): self.complete("192.0.2.1")
        with self.assertRaises(PermissionError): self.complete(host="example.test:22121")
    def test_duplicate_callback(self):
        self.complete()
        with self.assertRaises(PermissionError): self.complete()
        self.assertEqual(self.realm.calls, 1)
    def test_id_token_nonce(self):
        self.realm.mod["nonce"] = "bad"
        with self.assertRaises(PermissionError): self.complete()
    def test_bad_signature(self):
        self.realm.bad_signature = True
        with self.assertRaises(PermissionError): self.complete()
    def test_bad_audience(self):
        self.realm.mod["aud"] = "other"
        with self.assertRaises(PermissionError): self.complete()
    def test_unbound_userinfo(self):
        self.realm.info_subject = "other"
        with self.assertRaises(PermissionError): self.complete()
    def test_logout(self):
        s = self.selected()
        s.logout()
        with self.assertRaises(PermissionError): s.guard("managed-reports")
    def test_expiry(self):
        s = self.selected()
        self.mono = 25
        with self.assertRaises(PermissionError): s.guard("managed-reports")
    def test_cancelled_subscription(self):
        s = self.selected()
        self.status = "canceled"
        with self.assertRaises(PermissionError): s.guard("managed-reports")
    def test_org_switch_msp(self):
        s = self.selected()
        s.select("tenant-b")
        self.org, self.offer = "tenant-b", "msp"
        self.assertEqual(s.guard("fleet-supervision").role, "reviewer")
    def test_wrong_org_projection(self):
        s = self.selected()
        self.org = "tenant-b"
        with self.assertRaises(PermissionError): s.guard("managed-reports")
    def test_admin_role_cannot_authorize(self):
        s = self.selected()
        self.realm.orgs["tenant-a"] = ["admin"]
        with self.assertRaises(PermissionError): s.guard("managed-reports")
    def test_revocation_during_projection(self):
        s = self.selected()
        self.after_projection = lambda: self.realm.orgs.clear()
        with self.assertRaises(PermissionError): s.guard("managed-reports")
    def test_authority_down(self):
        s = self.selected()
        self.realm.fail_userinfo = True
        with self.assertRaises(PermissionError): s.guard("managed-reports")
    def test_unassigned(self):
        s = self.selected()
        with self.assertRaises(PermissionError): s.select("tenant-c")
        with self.assertRaises(PermissionError): s.guard("managed-reports")
    def test_real_loopback_transport(self):
        observed, threads = [], []
        now = int(time.time())
        self.realm.mod.update(iat=now, exp=now+15)
        def opener(url):
            self.realm.query = parse_qs(urlsplit(url).query)
            target = self.realm.query["redirect_uri"][0] + "?" + urlencode({
                "state": self.realm.query["state"][0], "iss": self.realm.issuer, "code": "code"})
            def send():
                with urlopen(target, timeout=5) as response:
                    observed.append((response.status, response.headers["Cache-Control"]))
            thread = threading.Thread(target=send)
            threads.append(thread)
            thread.start()
            return True
        s = browser_login(self.realm, "qp-desktop", self.projection, open_browser=opener)
        threads[0].join(5)
        self.assertEqual(observed, [(200, "no-store")])
        self.assertEqual(s.organizations(), ("tenant-a", "tenant-b"))
