"""Loopback test-only Keycloak lab. No production binding, credentials or user data."""
import argparse
import base64
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, ProxyHandler, build_opener

VERSION = "26.6.3"
IMAGE = "quay.io/keycloak/keycloak"
AUD, SOURCE, SHORT = "qp-index", "qp-lab-source", "qp-lab-short"
REALM, ADMIN = "qp-pq05", "pq05-bootstrap"
class Denied(Exception):
    pass

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

HTTP = build_opener(ProxyHandler({}), NoRedirect())

def request(url, data=None, *, bearer=None, method=None):
    assert re.match(r"http://127\.0\.0\.1:[0-9]+/", url)
    headers = {}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    if isinstance(data, dict):
        data = urlencode(data).encode()
    if data and method == "PUT":
        headers["Content-Type"] = "application/json"
    try:
        with HTTP.open(Request(url, data=data, headers=headers, method=method), timeout=4) as r:
            b = r.read(1048577)
            if len(b) > 1048576:
                raise Denied("payload limit")
            return json.loads(b) if b else None
    except HTTPError as e:
        endpoint=url.rsplit("/",1)[-1]
        if e.code in (400,401,403) and endpoint in ("token","introspect"):
            try:
                payload=json.loads(e.read(2048))
                raw=payload.get("error")
                kind=raw if raw in ("invalid_grant","invalid_client","invalid_request","unauthorized_client","access_denied","not_allowed") else "unspecified"
                profile=payload.get("error_description")=="Account is not fully set up"
            except (ValueError,TypeError,AttributeError):
                kind,profile="other",False
            print(f"HTTP {e.code} endpoint={endpoint} category={kind} profile_incomplete={profile}",flush=True)
        raise

def b64(s):
    return base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)

def der(tag, payload):
    n = len(payload)
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([128 + len(lb)]) + lb) + payload

def integer(raw):
    raw = raw.lstrip(b"\0") or b"\0"
    return der(2, (b"\0" if raw[0] & 128 else b"") + raw)

def require(test, kind):
    if not test:
        raise Denied(kind)

def verified_claims(token, jwks, issuer):
    require(isinstance(token, str) and len(token) <= 16384, "token format")
    header, payload, signature = token.split(".")
    hdr = json.loads(b64(header))
    require(hdr.get("alg") == "RS256" and bool(hdr.get("kid")), "token algorithm")
    keys = [k for k in jwks["keys"] if k.get("kid") == hdr["kid"]
            and k.get("kty") == "RSA" and k.get("alg") == "RS256" and k.get("use") == "sig"]
    require(len(keys) == 1, "trusted JWKS key")
    key = keys[0]
    n, e = b64(key["n"]), b64(key["e"])
    require(int.from_bytes(n, "big").bit_length() >= 2048, "key length")
    public = der(48, bytes.fromhex("300d06092a864886f70d0101010500")
                 + der(3, b"\0" + der(48, integer(n) + integer(e))))
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        (p / "public.der").write_bytes(public)
        (p / "sig").write_bytes(b64(signature))
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(p/"public.der"),
                            "-keyform", "DER", "-signature", str(p/"sig")],
                           input=(header+"."+payload).encode(), capture_output=True, timeout=5)
        require(r.returncode == 0, "signature")
    c = json.loads(b64(payload))
    require(c.get("iss") == issuer, "issuer")
    aud = c.get("aud")
    require(aud == AUD or isinstance(aud, list) and AUD in aud, "audience")
    require(c.get("azp") in (SOURCE, SHORT) and c.get("typ") == "Bearer", "authorized client/token type")
    now = int(time.time())
    require(type(c.get("exp")) is int and now < c["exp"] and type(c.get("iat")) is int
            and c["iat"] <= now and type(c.get("nbf", 0)) is int and c.get("nbf", 0) <= now, "freshness")
    return c

def lease(token, endpoint, jwks, secret, org, *, operator=False):
    """Fixture contract: introspect on every protected action; do not expose cached data."""
    try:
        c = verified_claims(token, jwks, endpoint)
        role = "index-write" if operator else "index-read"
        subject = c.get("sub")
        roles = c.get("qp_roles")
        groups = c.get("qp_groups")
        # The mapper may serialize one item as a scalar. Accept only exact
        # recognized singleton scope, never a joined string or multiple orgs.
        if type(roles) is str and roles in ("index-read","index-write"):
            roles=[roles]
        if type(groups) is str and groups in ("org-a","org-b"):
            groups=[groups]
        require(isinstance(subject, str) and subject, "missing subject")
        require(groups == [org], "organization scope")
        require(isinstance(roles,list) and all(isinstance(r,str) for r in roles) and role in roles, "operator scope")
        status = request(endpoint + "/protocol/openid-connect/token/introspect",
                         {"token": token, "client_id": AUD, "client_secret": secret})
        require(status.get("active") is True and status.get("sub") == subject, "inactive")
        # Reject expiration even if its boundary crossed during introspection.
        require(int(time.time()) < c["exp"], "freshness")
        return subject, org
    except (ValueError, TypeError, KeyError, AttributeError, OSError, subprocess.SubprocessError) as exc:
        raise Denied("validation unavailable") from exc

def fixture(admin_secret, client_secret, password):
    mapper = {"name":"index-audience","protocol":"openid-connect","protocolMapper":"oidc-audience-mapper",
              "config":{"included.client.audience": AUD,"access.token.claim":"true","id.token.claim":"false"}}
    org = {"name":"organization-group","protocol":"openid-connect","protocolMapper":"oidc-group-membership-mapper",
           "config":{"claim.name":"qp_groups","full.path":"false","access.token.claim":"true",
                     "id.token.claim":"false","userinfo.token.claim":"false"}}
    roles = {"name":"evidence-roles","protocol":"openid-connect","protocolMapper":"oidc-usermodel-realm-role-mapper",
             "config":{"claim.name":"qp_roles","jsonType.label":"String","access.token.claim":"true",
                       "id.token.claim":"false","userinfo.token.claim":"false","multivalued":"true"}}
    clients = [{"clientId": AUD, "protocol":"openid-connect", "enabled":True,
                "publicClient":False, "secret":client_secret, "standardFlowEnabled":False,
                "directAccessGrantsEnabled":False}]
    for cid in (SOURCE, SHORT, "qp-wrong-aud"):
        clients.append({"clientId":cid, "protocol":"openid-connect", "enabled":True,
                        "publicClient":True, "standardFlowEnabled":False,"directAccessGrantsEnabled":True,
                        "fullScopeAllowed":True,"defaultClientScopes":["basic","roles"],
                        "attributes":{"access.token.lifespan":"8"} if cid == SHORT else {},
                        "protocolMappers":[org,roles] if cid == "qp-wrong-aud" else [org,roles,mapper]})
    ids = {"alice":"eeeeeeee-0000-4000-8000-000000000001", "bob":"eeeeeeee-0000-4000-8000-000000000002"}
    users = [{"id":ids[name],"username":name,"enabled":True,"firstName":"Laboratory","lastName":name.title(),
              "email":name+"@example.invalid","emailVerified":True, "groups":["/"+tenant],
              "credentials":[{"type":"password","value":password,"temporary":False}],
              "realmRoles":["index-read"] + (["index-write"] if name == "alice" else [])}
             for name, tenant in (("alice","org-a"),("bob","org-b"))]
    return {"realm":REALM,"enabled":True,"sslRequired":"none","accessTokenLifespan":60,
            "roles":{"realm":[{"name":"index-read"},{"name":"index-write"}]},
            "groups":[{"name":"org-a"},{"name":"org-b"}], "clients":clients,"users":users}, ids

def run(image_digest=None):
    def docker(*args, **kw):
        return subprocess.check_output(["docker", *args], text=True, timeout=kw.pop("timeout", 45), **kw).strip()

    image = IMAGE + (f"@{image_digest}" if image_digest else f":{VERSION}")
    docker("pull", image, timeout=240)
    image = next(v for v in json.loads(docker("image", "inspect", "--format", "{{json .RepoDigests}}", image))
                 if v.startswith(IMAGE+"@sha256:"))
    print("image=" + image, flush=True)
    admin, service, password = [secrets.token_urlsafe(30) for _ in range(3)]
    realm, ids = fixture(admin, service, password)
    env = dict(os.environ, KC_BOOTSTRAP_ADMIN_USERNAME=ADMIN, KC_BOOTSTRAP_ADMIN_PASSWORD=admin)
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)
        (p / f"{REALM}-realm.json").write_text(json.dumps(realm), encoding="utf8")
        # Unprivileged service can read only this disposable fixture mount.
        p.chmod(0o755)
        cid = docker("run", "-d", "--rm", "--publish", "127.0.0.1::8080/tcp",
                     "--mount", f"type=bind,source={d},target=/opt/keycloak/data/import,readonly",
                     "-e", "KC_BOOTSTRAP_ADMIN_USERNAME", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD",
                     image, "start-dev", "--import-realm", "--hostname-strict=false", env=env)
        try:
            addr = docker("port", cid, "8080/tcp")
            if not re.fullmatch(r"127\.0\.0\.1:\d+", addr):
                raise RuntimeError("Unexpected listener")
            base = "http://"+addr
            root = base + "/realms/" + REALM
            for _ in range(100):
                try:
                    m = request(root + "/.well-known/openid-configuration")
                    require(m["issuer"] == root and m["jwks_uri"] == root+"/protocol/openid-connect/certs", "discovery")
                    break
                except (OSError, HTTPError, URLError):
                    time.sleep(1)
            else:
                raise RuntimeError("fixture didn't become ready")

            jwks = request(m["jwks_uri"])
            def token(name, cid=SOURCE):
                return request(root + "/protocol/openid-connect/token",
                               {"grant_type":"password","username":name,"password":password,"client_id":cid})["access_token"]
            def allowed(t, org, write=False):
                return lease(t, root, jwks, service, org, operator=write)
            def deny(name, call, reason=None):
                try:
                    call()
                except Denied as e:
                    assert not reason or str(e) == reason, name
                    print("PASS " + name, flush=True)
                else:
                    raise AssertionError(name)

            alice, bob = token("alice"), token("bob")
            for name,t,org,role in (("A",alice,"org-a","index-write"),("B",bob,"org-b","index-read")):
                obs=verified_claims(t,jwks,root)
                groups=obs.get("qp_groups")
                roles=obs.get("qp_roles")
                print("fixture",name,"group_match",groups in ([org],org),"role_present",
                      (type(roles) is list and role in roles) or roles==role,
                      "group_type",type(groups).__name__,"role_type",type(roles).__name__,
                      "subject_present",bool(obs.get("sub")),flush=True)
            assert allowed(alice, "org-a", True)[0] == ids["alice"]
            assert allowed(bob, "org-b")[0] == ids["bob"]
            print("PASS distinct organizations and positive grants", flush=True)
            deny("wrong organization", lambda: allowed(alice, "org-b"), "organization scope")
            deny("wrong operator role", lambda: allowed(bob, "org-b", True), "operator scope")
            deny("wrong audience", lambda: allowed(token("alice", "qp-wrong-aud"), "org-a"), "audience")
            deny("wrong issuer", lambda: verified_claims(alice, jwks, root+"/invalid"), "issuer")
            h, pl, s = alice.split(".")
            deny("invalid signature", lambda: allowed(".".join((h, pl, ("A" if s[0] != "A" else "B")+s[1:])), "org-a"), "signature")
            deny("malformed/missing token", lambda: allowed("", "org-a"))
            short = token("bob", SHORT)
            assert allowed(short, "org-b")[0] == ids["bob"]
            expiry = verified_claims(short, jwks, root)["exp"]
            require(0 < expiry-time.time() <= 9, "short fixture lifetime")
            time.sleep(max(0, expiry-time.time())+0.15)
            deny("expired token", lambda: allowed(short, "org-b"), "freshness")

            a = request(base + "/realms/master/protocol/openid-connect/token",
                        {"grant_type":"password","username":ADMIN,"password":admin,"client_id":"admin-cli"})["access_token"]
            account = base + f"/admin/realms/{REALM}/users/" + ids["alice"]
            request(account+"/logout", b"", bearer=a, method="POST")
            deny("logged-out session", lambda: allowed(alice, "org-a"), "inactive")
            assert allowed(bob, "org-b")[0] == ids["bob"]
            fresh = token("alice")
            assert allowed(fresh, "org-a", True)[0] == ids["alice"]
            request(account, b'{"enabled":false}', bearer=a, method="PUT")
            deny("existing token after user disable", lambda: allowed(fresh, "org-a"), "inactive")
            try:
                token("alice")
            except HTTPError as e:
                assert e.code in (400, 401)
                print("PASS disabled user cannot obtain fresh token", flush=True)
            else:
                raise AssertionError("disabled user obtained a token")
            assert allowed(bob, "org-b")[0] == ids["bob"]
            docker("stop", "--time", "5", cid)
            deny("issuer unreachable", lambda: allowed(bob, "org-b"), "validation unavailable")
        finally:
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True, timeout=25)

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--image-digest", default="sha256:9b0330756022422149aa6502eb2def8cd47c6e1b000c7c65cdb13e7c0133e992", type=lambda v: v if re.fullmatch(r"sha256:[a-f0-9]{64}", v) else p.error("Expected image digest"))
    ns = p.parse_args()
    try:
        run(ns.image_digest)
    except Exception as exc:
        # Errors intentionally omit HTTP bodies, credentials, token material and internal identifiers.
        print(f"FAILED {type(exc).__name__}" + (f": {exc}" if isinstance(exc, (Denied, AssertionError)) else ""))
        raise SystemExit(1) from None

