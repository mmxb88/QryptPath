"""Disposable native Keycloak service-account probe; never a production login."""
import base64
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from commercial_lab.external_identity import ExternalIdentity, IntrospectionReader

ISSUER = "https://localhost/realms/qryptpath-lab"
OIDC = ISSUER + "/protocol/openid-connect"
RESOURCE = "qryptpath-services"
CLIENT = "qryptpath-client"
OTHER = "qryptpath-foreign"
MSP = "qryptpath-msp-lab"
SCOPE = "qryptpath:services"
IMAGE = "quay.io/keycloak/keycloak:26.8.2@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43"

def require(condition, label):
    if not condition:
        raise RuntimeError(label)
    print(label, flush=True)

def main():
    name = "qryptpath-keycloak-" + secrets.token_hex(6)
    credentials = {c: secrets.token_urlsafe(32) for c in (RESOURCE, CLIENT, OTHER, MSP)}
    def client(c):
        return {"clientId": c, "protocol": "openid-connect", "enabled": True,
                "publicClient": False, "secret": credentials[c],
                "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": c != RESOURCE,
                "defaultClientScopes": [SCOPE], "optionalClientScopes": [],
                "attributes": {"client_credentials.use_refresh_token": "true"}}
    realm = {"realm": "qryptpath-lab", "enabled": True, "sslRequired": "all",
             "accessTokenLifespan": 120, "clients": [client(c) for c in credentials],
             "clientScopes": [{"name": SCOPE, "protocol": "openid-connect",
                 "attributes": {"include.in.token.scope": "true"},
                 "protocolMappers": [{"name": "qryptpath-subject",
                    "protocol": "openid-connect", "protocolMapper": "oidc-sub-mapper",
                    "config": {"access.token.claim": "true",
                               "introspection.token.claim": "true"}},
                   {"name": "resource-audience",
                    "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                    "config": {"included.client.audience": RESOURCE,
                               "access.token.claim": "true",
                               "introspection.token.claim": "true"}}]}]}
    with tempfile.TemporaryDirectory(prefix="qryptpath-idp-") as tmp:
        root = Path(tmp)
        cert, key = root/"cert.pem", root/"key.pem"
        realmfile = root/"qryptpath-lab-realm.json"
        realmfile.write_text(json.dumps(realm), encoding="utf-8")
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
            "-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost",
            "-keyout",str(key),"-out",str(cert)], check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(root,0o755)
        for path in (cert,key,realmfile):
            os.chmod(path,0o644)
        os.environ["SSL_CERT_FILE"] = str(cert)
        ctx = ssl.create_default_context()
        def request(path, data=None, auth=None):
            headers = {"Accept":"application/json"}
            body = None
            if data is not None:
                body = urlencode(data).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            if auth:
                headers["Authorization"] = "Basic " + base64.b64encode(
                    (auth+":"+credentials[auth]).encode()).decode()
            with urlopen(Request(path,data=body,headers=headers),context=ctx,timeout=5) as response:
                return response.read(65536)
        try:
            subprocess.run(["docker","run","--detach","--rm","--name",name,
                "-p","127.0.0.1:443:8443",
                "-v",str(cert)+":/tmp/qryptpath-cert.pem:ro",
                "-v",str(key)+":/tmp/qryptpath-key.pem:ro",
                "-v",str(realmfile)+":/opt/keycloak/data/import/qryptpath-lab-realm.json:ro",
                IMAGE,"start-dev","--import-realm","--hostname=https://localhost",
                "--http-enabled=false","--https-certificate-file=/tmp/qryptpath-cert.pem",
                "--https-certificate-key-file=/tmp/qryptpath-key.pem"],check=True,
                stdout=subprocess.DEVNULL)
            deadline = time.monotonic()+150
            while True:
                try:
                    discovery = json.loads(request(ISSUER+"/.well-known/openid-configuration"))
                    break
                except (OSError, URLError, ValueError):
                    if time.monotonic()>=deadline:
                        raise RuntimeError("KEYCLOAK_STARTUP_TIMEOUT") from None
                    time.sleep(2)
            require(discovery.get("issuer")==ISSUER,"NATIVE_ISSUER_OK")
            require(discovery.get("introspection_endpoint")==OIDC+"/token/introspect",
                    "NATIVE_DISCOVERY_OK")
            def issue(c):
                return json.loads(request(OIDC+"/token",
                    {"grant_type":"client_credentials","scope":SCOPE},c))
            issued = issue(CLIENT)
            foreign = issue(OTHER)
            reader = IntrospectionReader(endpoint=OIDC+"/token/introspect",issuer=ISSUER,
                client_id=RESOURCE,client_secret=credentials[RESOURCE],authorized=True)
            claims = reader.read(issued["access_token"])
            require(claims.get("active") is True,"NATIVE_INTROSPECTION_ACTIVE_OK")
            # A disposable service-account subject is observed from the trusted test issuer.
            # This is not a production provisioning or enrollment mechanism.
            required = ("sub", "iss", "aud", "client_id", "token_type", "scope", "iat", "exp")
            missing = [name for name in required if name not in claims]
            require(not missing, "NATIVE_REQUIRED_CLAIMS_" + ("MISSING_" + "_".join(missing) if missing else "OK"))
            subject = claims["sub"]
            identity = ExternalIdentity(reader,issuer=ISSUER,audience=RESOURCE,
                client_id=CLIENT,subjects={subject:"test_pro"},clock=lambda:int(time.time()))
            require(identity.resolve(issued["access_token"])==(subject,"test_pro"),
                    "NATIVE_IDENTITY_BINDING_OK")
            def denied(raw,label):
                try:
                    identity.resolve(raw)
                except PermissionError:
                    print(label,flush=True)
                else:
                    raise RuntimeError("UNEXPECTED_AUTHORIZATION")
            denied(foreign["access_token"],"NATIVE_FOREIGN_CLIENT_DENIED")
            denied("invalid-token","NATIVE_INVALID_TOKEN_DENIED")
            request(OIDC+"/revoke",{"token":issued["access_token"],
                    "token_type_hint":"access_token"},CLIENT)
            denied(issued["access_token"],"NATIVE_REVOKED_TOKEN_DENIED")
            print("KEYCLOAK_NATIVE_SERVICE_ACCOUNT_OK",flush=True)
            # Native OAuth plus existing SQLite billing fixtures. Billing evidence
            # remains synthetic; no Stripe endpoint or real customer is involved.
            from commercial_lab.external_services import ExternalServices
            from commercial_lab.test_customer_sessions import CustomerSessionTests
            from commercial_lab.reconciliation import invalidate_account
            from commercial_lab.test_webhook_inbox import ACCOUNT

            fixture = CustomerSessionTests()
            try:
                fixture.setUp()
                paid_identity = ExternalIdentity(reader,issuer=ISSUER,audience=RESOURCE,
                    client_id=CLIENT,subjects={subject:"pro_a"},clock=lambda:int(time.time()))
                services = ExternalServices(paid_identity,fixture.gate,
                    clock=fixture.clock,report_source=fixture.source,
                    fleet_source=fixture.source,roster_source=lambda t:["machine_a"],
                    delegations=fixture.d)
                def refuse(operation,label):
                    try:
                        operation()
                    except PermissionError:
                        print(label,flush=True)
                    else:
                        raise RuntimeError("UNEXPECTED_SERVICE_AUTHORIZATION")

                active = issue(CLIENT)["access_token"]
                require(paid_identity.resolve(active)==(subject,"pro_a"),
                        "NATIVE_FRESH_IDENTITY_OK")
                require("Inventory observations: 10" in services.managed_report(active)["content"],
                        "NATIVE_PAID_REPORT_OK")
                refuse(lambda:services.own_fleet(active),"NATIVE_PRO_MSP_DENIED")
                require(fixture.calls==["pro_a"],"NATIVE_DENIED_SOURCE_NOT_READ_OK")
                def revoke_during_read():
                    request(OIDC+"/revoke",{"token":active,
                        "token_type_hint":"access_token"},CLIENT)
                fixture.hook = revoke_during_read
                refuse(lambda:services.managed_report(active),"NATIVE_REVOKE_DURING_REPORT_DENIED")
                fixture.hook = lambda:None
                require(fixture.calls==["pro_a","pro_a"],"NATIVE_REVOCATION_DURING_READ_OK")
                fresh = issue(CLIENT)["access_token"]
                require(paid_identity.resolve(fresh)==(subject,"pro_a"),
                        "NATIVE_SECOND_FRESH_IDENTITY_OK")
                msp_token = issue(MSP)["access_token"]
                msp_claims = reader.read(msp_token)
                msp_subject = msp_claims["sub"]
                require(msp_subject != subject,"NATIVE_DISTINCT_MSP_SUBJECT_OK")
                msp_identity = ExternalIdentity(reader,issuer=ISSUER,audience=RESOURCE,
                    client_id=MSP,subjects={msp_subject:"msp_a"},clock=lambda:int(time.time()))
                msp_services = ExternalServices(msp_identity,fixture.gate,
                    clock=fixture.clock,report_source=fixture.source,
                    fleet_source=fixture.source,roster_source=lambda t:["machine_a"],
                    delegations=fixture.d)
                before = list(fixture.calls)
                refuse(lambda:services.managed_report(msp_token),"NATIVE_MSP_TOKEN_PRO_BOUNDARY_DENIED")
                refuse(lambda:msp_services.own_fleet(fresh),"NATIVE_PRO_TOKEN_MSP_BOUNDARY_DENIED")
                refuse(lambda:msp_services.own_fleet(foreign["access_token"]),
                       "NATIVE_FOREIGN_TOKEN_MSP_BOUNDARY_DENIED")
                refuse(lambda:msp_services.delegated_fleet(msp_token,owners=["owner_a","owner_b"]),
                       "NATIVE_UNDELEGATED_OWNER_DENIED")
                require(fixture.calls==before,"NATIVE_CROSS_BOUNDARY_NO_READ_OK")
                require(msp_services.own_fleet(msp_token)["fresh_machines"]==1,
                        "NATIVE_MSP_OWN_FLEET_OK")
                require(msp_services.delegated_fleet(msp_token,owners=["owner_a"])["organizations"]==1,
                        "NATIVE_MSP_DELEGATED_FLEET_OK")
                require(fixture.calls==before+["msp_a","owner_a"],"NATIVE_MSP_SOURCE_SCOPE_OK")
                fixture.hook = lambda:invalidate_account(fixture.db,account=ACCOUNT)
                refuse(lambda:services.managed_report(fresh),"NATIVE_BILLING_INVALIDATION_DENIED")
                require(paid_identity.resolve(fresh)==(subject,"pro_a"),
                        "NATIVE_IDENTITY_STILL_ACTIVE_OK")
                fixture.hook = lambda:None
                before = list(fixture.calls)
                refuse(lambda:services.managed_report(fresh),"NATIVE_INVALIDATED_BILLING_DENIED")
                require(fixture.calls==before,"NATIVE_INVALIDATED_SOURCE_NOT_READ_OK")
                refuse(lambda:msp_services.own_fleet(msp_token),"NATIVE_MSP_INVALIDATED_BILLING_DENIED")
                require(fixture.calls==before,"NATIVE_MSP_INVALIDATED_NO_READ_OK")
                print("KEYCLOAK_NATIVE_MSP_SYNTHETIC_BILLING_OK",flush=True)
                print("KEYCLOAK_NATIVE_SYNTHETIC_BILLING_OK",flush=True)
            finally:
                fixture.doCleanups()

        finally:
            subprocess.run(["docker","rm","-f",name],stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,check=False)

if __name__ == "__main__":
    main()
