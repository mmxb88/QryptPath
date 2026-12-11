"""Disposable native Keycloak service-account probe; never a production login."""
import base64
import hashlib
import uuid
from html.parser import HTMLParser
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen, build_opener, HTTPSHandler, HTTPCookieProcessor, HTTPRedirectHandler
from commercial_lab.external_identity import ExternalIdentity, IntrospectionReader

ISSUER = "https://localhost/realms/qryptpath-lab"
OIDC = ISSUER + "/protocol/openid-connect"
RESOURCE = "qryptpath-services"
CLIENT = "qryptpath-client"
OTHER = "qryptpath-foreign"
MSP = "qryptpath-msp-lab"
USER_CLIENT = "qryptpath-user-lab"
CALLBACK = "http://127.0.0.1:8765/callback"
SCOPE = "qryptpath:services"
IMAGE = "quay.io/keycloak/keycloak:26.8.2@sha256:b12c63c23040beff917078db3d32acfefae21383dc96362cd4b47dd7a9e3ec43"

def require(condition, label):
    if not condition:
        raise RuntimeError(label)
    print(label, flush=True)

def main(*,integrated_only=False):
    name = "qryptpath-keycloak-" + secrets.token_hex(6)
    credentials = {c: secrets.token_urlsafe(32) for c in (RESOURCE, CLIENT, OTHER, MSP)}
    def client(c):
        return {"clientId": c, "protocol": "openid-connect", "enabled": True,
                "publicClient": False, "secret": credentials[c],
                "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": c != RESOURCE,
                "defaultClientScopes": [SCOPE], "optionalClientScopes": [],
                "attributes": {"client_credentials.use_refresh_token": "true"}}
    user_id = str(uuid.uuid4())
    user_name = "lab-"+secrets.token_hex(8)
    user_password = secrets.token_urlsafe(32)
    user_client = {"clientId":USER_CLIENT,"protocol":"openid-connect","enabled":True,
        "publicClient":True,"standardFlowEnabled":True,"directAccessGrantsEnabled":False,
        "serviceAccountsEnabled":False,"redirectUris":[CALLBACK,"http://127.0.0.1:8766/callback"],
        "defaultClientScopes":[SCOPE],"optionalClientScopes":[],
        "attributes":{"pkce.code.challenge.method":"S256"}}
    realm = {"realm": "qryptpath-lab", "enabled": True, "sslRequired": "all",
             "accessTokenLifespan": 120, "clients": [client(c) for c in credentials]+[user_client],
             "users":[{"id":user_id,"username":user_name,"enabled":True,
                 "firstName":"Lab","lastName":"User","email":user_name+"@example.invalid",
                 "emailVerified":True,"requiredActions":[],
                 "credentials":[{"type":"password","value":user_password,"temporary":False}]}],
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

            # Real human-user authorization code flow against the test IdP.
            # HTTP form client only: not a browser or application callback server.
            class LoginForm(HTMLParser):
                def __init__(self):
                    super().__init__()
                    self.action=None
                    self.forms=[]
                def handle_starttag(self,tag,attrs):
                    fields=dict(attrs)
                    if tag=="form":
                        self.forms.append(fields.get("id",""))
                    if tag=="form" and fields.get("id")=="kc-form-login":
                        self.action=fields.get("action")
            class StopAtCallback(HTTPRedirectHandler):
                def redirect_request(self,req,fp,code,msg,headers,newurl):
                    target=urlsplit(newurl)
                    if target.scheme=="http" and target.netloc=="127.0.0.1:8765":
                        return None
                    if target.scheme!="https" or target.netloc!="localhost":
                        raise RuntimeError("UNEXPECTED_LOGIN_REDIRECT")
                    return super().redirect_request(req,fp,code,msg,headers,newurl)
            if integrated_only:
                from commercial_lab.keycloak_integrated_probe import qualify
                def complete_login(url):
                    parsed=urlsplit(url)
                    q=parse_qs(parsed.query)
                    if ((parsed.scheme,parsed.netloc,parsed.path)!=("https","localhost","/realms/qryptpath-lab/protocol/openid-connect/auth")
                        or q.get("redirect_uri")!=["http://127.0.0.1:8766/callback"]
                        or q.get("code_challenge_method")!=["S256"]):
                        raise RuntimeError("INTEGRATED_AUTHORIZATION_URL_REFUSED")
                    class StopIntegrated(StopAtCallback):
                        def redirect_request(self,req,fp,code,msg,headers,newurl):
                            t=urlsplit(newurl)
                            if (t.scheme,t.netloc,t.path)==("http","127.0.0.1:8766","/callback"):
                                return None
                            return super().redirect_request(req,fp,code,msg,headers,newurl)
                    opener=build_opener(HTTPSHandler(context=ctx),HTTPCookieProcessor(CookieJar()),StopIntegrated())
                    with opener.open(url,timeout=8) as page:
                        parser=LoginForm()
                        parser.feed(page.read(262144).decode("utf-8"))
                    action=urlsplit(parser.action or "")
                    if ((action.scheme,action.netloc)!=("https","localhost")
                        or not action.path.startswith("/realms/qryptpath-lab/login-actions/")):
                        raise RuntimeError("INTEGRATED_LOGIN_ACTION_REFUSED")
                    try:
                        with opener.open(Request(parser.action,data=urlencode({"username":user_name,
                                "password":user_password}).encode()),timeout=8):
                            raise RuntimeError("INTEGRATED_CALLBACK_NOT_RECEIVED")
                    except HTTPError as response:
                        status=response.code
                        loc=response.headers.get("Location","")
                        response.close()
                        if status not in (302,303):
                            raise RuntimeError("INTEGRATED_CALLBACK_NOT_REDIRECTED") from None
                        return urlsplit(loc)
                qualify(issuer=ISSUER,resource=RESOURCE,client=USER_CLIENT,scope=SCOPE,
                        subject=user_id,reader=reader,login=complete_login)
                return
            def authorize_user():
                verifier=secrets.token_urlsafe(48)
                challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
                state=secrets.token_urlsafe(24)
                opener=build_opener(HTTPSHandler(context=ctx),HTTPCookieProcessor(CookieJar()),
                                    StopAtCallback())
                query=urlencode({"client_id":USER_CLIENT,"response_type":"code",
                    "redirect_uri":CALLBACK,"scope":"openid "+SCOPE,"state":state,
                    "code_challenge":challenge,"code_challenge_method":"S256"})
                with opener.open(OIDC+"/auth?"+query,timeout=8) as page:
                    parser=LoginForm()
                    parser.feed(page.read(262144).decode("utf-8"))
                action=parser.action
                if not action:
                    raise RuntimeError("NATIVE_USER_LOGIN_FORM_MISSING")
                target=urlsplit(action)
                if (target.scheme!="https" or target.netloc!="localhost"
                        or not target.path.startswith("/realms/qryptpath-lab/login-actions/")):
                    raise RuntimeError("NATIVE_USER_LOGIN_ACTION_REFUSED")
                try:
                    with opener.open(Request(action,data=urlencode({"username":user_name,
                            "password":user_password}).encode()),timeout=8) as page:
                        parser=LoginForm()
                        parser.feed(page.read(262144).decode("utf-8"))
                        known={"kc-form-login","kc-update-profile-form","kc-update-profile","kc-verify-email-form","kc-form-options"}
                        forms=sorted(set(parser.forms)&known)
                        raise RuntimeError("NATIVE_USER_CALLBACK_MISSING_"+("_".join(forms) or "UNKNOWN_FORM"))
                except HTTPError as response:
                    location=response.headers.get("Location","")
                    response.close()
                    target=urlsplit(location)
                    if (response.code not in (302,303) or
                        (target.scheme,target.netloc,target.path)!=("http","127.0.0.1:8765","/callback")
                        or target.fragment):
                        raise RuntimeError("NATIVE_USER_CALLBACK_REFUSED") from None
                query=parse_qs(target.query,strict_parsing=True)
                if query.get("state")!=[state] or len(query.get("code",[]))!=1 or "error" in query:
                    raise RuntimeError("NATIVE_USER_STATE_OR_CODE_REFUSED")
                return query["code"][0],verifier
            def exchange(code,verifier):
                data={"grant_type":"authorization_code","client_id":USER_CLIENT,
                      "redirect_uri":CALLBACK,"code":code,"code_verifier":verifier}
                return json.loads(request(OIDC+"/token",data))
            def invalid_grant(code,verifier,label):
                try:
                    exchange(code,verifier)
                except HTTPError as response:
                    try:
                        body=json.loads(response.read(65536))
                        require(response.code==400 and body.get("error")=="invalid_grant",label)
                    finally:
                        response.close()
                else:
                    raise RuntimeError("UNEXPECTED_CODE_EXCHANGE")
            wrong_code,_=authorize_user()
            invalid_grant(wrong_code,secrets.token_urlsafe(48),"NATIVE_USER_WRONG_PKCE_DENIED")
            code,verifier=authorize_user()
            user_tokens=exchange(code,verifier)
            user_raw=user_tokens["access_token"]
            user_identity=ExternalIdentity(reader,issuer=ISSUER,audience=RESOURCE,
                client_id=USER_CLIENT,subjects={user_id:"test_user"},clock=lambda:int(time.time()))
            require(user_identity.resolve(user_raw)==(user_id,"test_user"),
                    "NATIVE_USER_CODE_PKCE_IDENTITY_OK")
            invalid_grant(code,verifier,"NATIVE_USER_CODE_REPLAY_DENIED")
            require(reader.read(user_raw).get("active") is False,
                    "NATIVE_USER_REPLAY_TOKEN_INACTIVE_OK")
            try:
                user_identity.resolve(user_raw)
            except PermissionError:
                print("NATIVE_USER_REPLAY_TOKEN_DENIED",flush=True)
            else:
                raise RuntimeError("UNEXPECTED_REPLAY_TOKEN_AUTHORIZATION")
            fresh_code,fresh_verifier=authorize_user()
            fresh_user_raw=exchange(fresh_code,fresh_verifier)["access_token"]
            require(fresh_user_raw!=user_raw,"NATIVE_USER_FRESH_TOKEN_DISTINCT_OK")
            require(user_identity.resolve(fresh_user_raw)==(user_id,"test_user"),
                    "NATIVE_USER_FRESH_LOGIN_RECOVERY_OK")
            require(reader.read(user_raw).get("active") is False,
                    "NATIVE_USER_OLD_TOKEN_REMAINS_INACTIVE_OK")
            print("KEYCLOAK_NATIVE_USER_HTTP_PKCE_OK",flush=True)

            # Real Chrome login and loopback callback; temporary test certificate
            # pinned by its SPKI only, not a production browser trust configuration.
            import http.client as browser_http
            from http.server import HTTPServer, BaseHTTPRequestHandler
            import shutil
            import socket
            import threading as browser_threading
            chrome = shutil.which("google-chrome") or shutil.which("chromium")
            driver = shutil.which("chromedriver")
            if not chrome or not driver:
                raise RuntimeError("NATIVE_BROWSER_DRIVER_MISSING")
            pub = subprocess.check_output(["openssl","x509","-in",str(cert),"-pubkey","-noout"])
            der = subprocess.check_output(["openssl","pkey","-pubin","-outform","DER"],input=pub)
            spki = base64.b64encode(hashlib.sha256(der).digest()).decode()
            from commercial_lab.oauth_login import LoginAttempt, exchange_access_token
            attempt=LoginAttempt(issuer=ISSUER,client_id=USER_CLIENT,scope=SCOPE,
                                 redirect_uri=CALLBACK)
            state=parse_qs(urlsplit(attempt.authorization_url).query)["state"][0]
            received = []
            accepted = browser_threading.Event()
            class CallbackHandler(BaseHTTPRequestHandler):
                def log_message(self,*args):
                    pass
                def do_GET(self):
                    target = urlsplit(self.path)
                    if target.path=="/done" and not target.query:
                        self.send_response(200)
                        self.send_header("Cache-Control","no-store")
                        self.send_header("Content-Type","text/plain")
                        self.send_header("Referrer-Policy","no-referrer")
                        self.end_headers()
                        self.wfile.write(b"Local lab callback complete")
                        return
                    try:
                        pair=attempt.consume(self.path,host=",".join(self.headers.get_all("Host",[])))
                    except (PermissionError,ValueError):
                        self.send_error(400)
                        return
                    received.append(pair)
                    accepted.set()
                    self.send_response(303)
                    self.send_header("Location","/done")
                    self.send_header("Cache-Control","no-store")
                    self.send_header("Referrer-Policy","no-referrer")
                    self.end_headers()
            server = HTTPServer(("127.0.0.1",8765),CallbackHandler)
            thread = browser_threading.Thread(target=server.serve_forever,
                kwargs={"poll_interval":0.02},daemon=True)
            thread.start()
            proc = None
            session = None
            def callback_probe(params):
                conn=browser_http.HTTPConnection("127.0.0.1",8765,timeout=4)
                try:
                    conn.request("GET","/callback?"+urlencode(params))
                    response=conn.getresponse()
                    response.read()
                    return response.status
                finally:
                    conn.close()
            def command(method,path,data=None):
                conn = browser_http.HTTPConnection("127.0.0.1",driver_port,
                    timeout=60 if method=="POST" and path=="/session" else 15)
                try:
                    conn.request(method,path,body=None if data is None else json.dumps(data),
                                 headers={"Content-Type":"application/json"})
                    resp=conn.getresponse()
                    value=json.loads(resp.read())["value"]
                    if resp.status!=200:
                        raise RuntimeError("NATIVE_BROWSER_COMMAND_REFUSED")
                    return value
                finally:
                    conn.close()
            def browser(method,path,data=None):
                return command(method,"/session/"+session+path,data)
            def element(selector):
                result=browser("POST","/element",{"using":"css selector","value":selector})
                return "/element/"+result["element-6066-11e4-a52e-4f735466cecf"]
            try:
                require(callback_probe({"code":"synthetic","state":"wrong","iss":ISSUER})==400,
                        "NATIVE_BROWSER_WRONG_STATE_DENIED")
                require(callback_probe({"code":"synthetic","state":state,"iss":"https://foreign.invalid"})==400,
                        "NATIVE_BROWSER_FOREIGN_ISSUER_DENIED")
                require(not received and not accepted.is_set(),"NATIVE_BROWSER_INVALID_CALLBACK_NO_CONSUMPTION_OK")
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1",0))
                    driver_port=sock.getsockname()[1]
                proc=subprocess.Popen([driver,"--port="+str(driver_port)],
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
                deadline=time.monotonic()+15
                while True:
                    if proc.poll() is not None:
                        raise RuntimeError("NATIVE_BROWSER_DRIVER_STOPPED")
                    try:
                        if command("GET","/status")["ready"]:
                            break
                    except OSError:
                        pass
                    if time.monotonic()>=deadline:
                        raise RuntimeError("NATIVE_BROWSER_DRIVER_TIMEOUT")
                    time.sleep(.1)
                with tempfile.TemporaryDirectory(prefix="qryptpath-chrome-") as profile:
                    result=command("POST","/session",{"capabilities":{"alwaysMatch":{
                        "browserName":"chrome","acceptInsecureCerts":False,
                        "goog:chromeOptions":{"binary":chrome,"args":[
                            "--headless=new","--no-sandbox","--disable-dev-shm-usage",
                            "--disable-background-networking","--disable-component-update",
                            "--disable-sync","--no-first-run","--no-default-browser-check",
                            "--no-proxy-server","--user-data-dir="+profile,
                            "--ignore-certificate-errors-spki-list="+spki]}}}})
                    session=result["sessionId"]
                    browser("POST","/url",{"url":attempt.authorization_url})
                    require(urlsplit(browser("GET","/url")).netloc=="localhost",
                            "NATIVE_BROWSER_IDP_ORIGIN_OK")
                    browser("POST",element("#username")+"/value",{"text":user_name})
                    browser("POST",element("#password")+"/value",{"text":user_password})
                    browser("POST",element("#kc-login")+"/click",{})
                    deadline=time.monotonic()+10
                    while browser("GET","/url")!="http://127.0.0.1:8765/done":
                        if time.monotonic()>=deadline:
                            raise RuntimeError("NATIVE_BROWSER_CALLBACK_TIMEOUT")
                        time.sleep(.1)
                    require(len(received)==1,"NATIVE_BROWSER_EXACT_CALLBACK_OK")
                    require(browser("GET","/url")=="http://127.0.0.1:8765/done",
                            "NATIVE_BROWSER_CODE_REMOVED_FROM_CURRENT_URL_OK")
                    browser_code,browser_verifier=received.pop()
                    browser_raw=exchange_access_token(issuer=ISSUER,client_id=USER_CLIENT,
                        redirect_uri=CALLBACK,code=browser_code,verifier=browser_verifier)
                    require(bool(browser_raw),"NATIVE_REUSABLE_CODE_EXCHANGE_OK")
                    try:
                        exchange_access_token(issuer=ISSUER,client_id=USER_CLIENT,
                            redirect_uri=CALLBACK,code=browser_code,verifier=browser_verifier+"!")
                    except PermissionError:
                        print("NATIVE_REUSABLE_INVALID_VERIFIER_DENIED",flush=True)
                    else:
                        raise RuntimeError("INVALID_VERIFIER_ACCEPTED")
                    require(callback_probe({"code":"synthetic","state":state,"iss":ISSUER})==400,
                            "NATIVE_BROWSER_SECOND_CALLBACK_DENIED")
                    require(not received and accepted.is_set(),"NATIVE_BROWSER_CALLBACK_REMAINS_CONSUMED_OK")
                    require(user_identity.resolve(browser_raw)==(user_id,"test_user"),
                            "NATIVE_BROWSER_PKCE_IDENTITY_OK")
                    print("KEYCLOAK_NATIVE_BROWSER_PKCE_OK",flush=True)

                    # Complete actual UI path, reusing the browser's IdP session
                    # if Keycloak permits SSO. Separate local billing fixture.
                    from commercial_lab.automatic_portal import create_automatic_portal
                    from commercial_lab.oauth_sessions import OAuthSessions
                    from commercial_lab.external_services import ExternalServices
                    from commercial_lab.test_customer_sessions import CustomerSessionTests
                    portal_fixture=CustomerSessionTests()
                    portal_sessions=None
                    portal=None
                    portal_worker=None
                    try:
                        portal_fixture.setUp()
                        portal_identity=ExternalIdentity(reader,issuer=ISSUER,audience=RESOURCE,
                            client_id=USER_CLIENT,subjects={user_id:"pro_a"},clock=lambda:int(time.time()))
                        portal_services=ExternalServices(portal_identity,portal_fixture.gate,
                            clock=portal_fixture.clock,report_source=portal_fixture.source,
                            fleet_source=portal_fixture.source,roster_source=lambda t:["machine_a"],
                            delegations=portal_fixture.d)
                        portal_sessions=OAuthSessions(portal_identity,portal_services)
                        portal=create_automatic_portal(portal_sessions,issuer=ISSUER,
                            client_id=USER_CLIENT,scope=SCOPE,port=8766)
                        portal_worker=browser_threading.Thread(target=portal.serve_forever,
                            kwargs={"poll_interval":.01},daemon=True)
                        portal_worker.start()
                        def js(script):
                            return browser("POST","/execute/sync",{"script":script,"args":[]})
                        def wait_ui(predicate,label):
                            deadline=time.monotonic()+20
                            while not predicate():
                                if time.monotonic()>=deadline:
                                    raise RuntimeError(label)
                                time.sleep(.1)
                        browser("POST","/url",{"url":portal.origin+"/"})
                        require(js("return !document.querySelector('input[type=password]')"),
                                "NATIVE_AUTO_PORTAL_NO_MANUAL_TOKEN_OK")
                        browser("POST",element("#login")+"/click",{})
                        wait_ui(lambda:browser("GET","/url").startswith("https://localhost/")
                            or (browser("GET","/url")==portal.origin+"/" and any(c["name"]=="qps" for c in browser("GET","/cookie"))),
                            "NATIVE_AUTO_PORTAL_NAVIGATION_TIMEOUT")
                        if browser("GET","/url").startswith("https://localhost/"):
                            if js("return !!document.getElementById('kc-form-login')"):
                                browser("POST",element("#username")+"/value",{"text":user_name})
                                browser("POST",element("#password")+"/value",{"text":user_password})
                                browser("POST",element("#kc-login")+"/click",{})
                        def has_session():
                            if browser("GET","/url")!=portal.origin+"/":
                                return False
                            return any(c["name"]=="qps" for c in browser("GET","/cookie"))
                        wait_ui(has_session,"NATIVE_AUTO_PORTAL_SESSION_TIMEOUT")
                        require(browser("GET","/url")==portal.origin+"/",
                                "NATIVE_AUTO_PORTAL_CLEAN_CALLBACK_OK")
                        cookies=browser("GET","/cookie")
                        require(len(cookies)==1 and cookies[0]["name"]=="qps" and
                                cookies[0]["httpOnly"] and cookies[0]["secure"] and
                                cookies[0]["sameSite"]=="Strict" and cookies[0]["value"].startswith("qpo_"),
                                "NATIVE_AUTO_PORTAL_OPAQUE_COOKIE_OK")
                        require(js("return [document.cookie,localStorage.length,sessionStorage.length]")==["",0,0],
                                "NATIVE_AUTO_PORTAL_NO_SCRIPT_STORAGE_OK")
                        def status_text():
                            return js("return document.getElementById('status').textContent")
                        def result_text():
                            return js("return document.getElementById('result').textContent")
                        browser("POST",element("#report")+"/click",{})
                        wait_ui(lambda:"Inventory observations: 10" in result_text(),
                                "NATIVE_AUTO_PORTAL_REPORT_TIMEOUT")
                        require(portal_fixture.calls==["pro_a"],"NATIVE_AUTO_PORTAL_REPORT_OK")
                        browser("POST",element("#fleet")+"/click",{})
                        wait_ui(lambda:"refus" in status_text(),"NATIVE_AUTO_PORTAL_FLEET_TIMEOUT")
                        require(result_text()=="" and portal_fixture.calls==["pro_a"],
                                "NATIVE_AUTO_PORTAL_MSP_DENIED")
                        browser("POST",element("#logout")+"/click",{})
                        wait_ui(lambda:"fermée" in status_text(),"NATIVE_AUTO_PORTAL_LOGOUT_TIMEOUT")
                        require(not browser("GET","/cookie") and result_text()=="",
                                "NATIVE_AUTO_PORTAL_LOGOUT_OK")
                        browser("POST",element("#report")+"/click",{})
                        wait_ui(lambda:"refus" in status_text(),"NATIVE_AUTO_PORTAL_POST_LOGOUT_TIMEOUT")
                        require(result_text()=="" and portal_fixture.calls==["pro_a"],
                                "NATIVE_AUTO_PORTAL_POST_LOGOUT_DENIED")
                        print("KEYCLOAK_NATIVE_AUTOMATIC_PORTAL_OK",flush=True)
                    finally:
                        if portal_worker is not None:
                            portal.shutdown()
                            portal_worker.join(3)
                        if portal is not None:
                            portal.server_close()
                        if portal_sessions is not None:
                            portal_sessions.close()
                        portal_fixture.doCleanups()
                    browser("DELETE","")
                    session=None
            finally:
                if session is not None:
                    try:
                        browser("DELETE","")
                    except Exception:
                        pass
                if proc is not None:
                    import signal
                    try:
                        os.killpg(proc.pid,signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                    try:
                        os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait(timeout=5)
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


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

                # Link the token obtained by the actual browser to the local
                # paid-service boundary. No production enrollment or payment.
                browser_paid_identity = ExternalIdentity(reader,issuer=ISSUER,audience=RESOURCE,
                    client_id=USER_CLIENT,subjects={user_id:"pro_a"},clock=lambda:int(time.time()))
                browser_services = ExternalServices(browser_paid_identity,fixture.gate,
                    clock=fixture.clock,report_source=fixture.source,
                    fleet_source=fixture.source,roster_source=lambda t:["machine_a"],
                    delegations=fixture.d)
                # Native HTTP boundary with the token obtained from Chrome.
                # Billing remains synthetic; no public endpoint is opened.
                from commercial_lab.oauth_api import create_oauth_api
                def api_request(token,path="/api/report",body="{}",origin=None):
                    with create_oauth_api(browser_services) as api:
                        worker=browser_threading.Thread(target=api.serve_forever,
                            kwargs={"poll_interval":.01},daemon=True)
                        worker.start()
                        try:
                            conn=browser_http.HTTPConnection(*api.server_address,timeout=10)
                            try:
                                conn.request("POST",path,body=body,headers={
                                    "Origin":api.origin if origin is None else origin,
                                    "Authorization":"Bearer "+token,
                                    "Content-Type":"application/json"})
                                response=conn.getresponse()
                                return response.status,response.read(65536),response.getheader("Cache-Control")
                            finally:
                                conn.close()
                        finally:
                            api.shutdown()
                            worker.join(3)
                            if worker.is_alive():
                                raise RuntimeError("NATIVE_API_SHUTDOWN_FAILED")
                status,body,cache=api_request(browser_raw)
                require(status==200 and "Inventory observations: 10" in json.loads(body)["content"],
                        "NATIVE_API_BROWSER_REPORT_OK")
                require(cache=="no-store","NATIVE_API_NO_CACHE_OK")
                require(api_request(browser_raw,"/api/fleet")[:2]==(403,b""),
                        "NATIVE_API_PRO_FLEET_DENIED")
                require(api_request(browser_raw,"/api/portfolio",'{"owners":["owner_a"]}')[:2]==(403,b""),
                        "NATIVE_API_PRO_PORTFOLIO_DENIED")
                require(api_request(browser_raw,origin="http://foreign.invalid")[:2]==(403,b""),
                        "NATIVE_API_FOREIGN_ORIGIN_DENIED")
                require(api_request(foreign["access_token"])[:2]==(403,b""),
                        "NATIVE_API_FOREIGN_CLIENT_DENIED")
                require(fixture.calls==["pro_a"],"NATIVE_API_EXACT_SOURCE_SCOPE_OK")
                fixture.calls.clear()
                require(browser_paid_identity.resolve(browser_raw)==(user_id,"pro_a"),
                        "NATIVE_BROWSER_PAID_IDENTITY_OK")
                require("Inventory observations: 10" in browser_services.managed_report(browser_raw)["content"],
                        "NATIVE_BROWSER_PAID_REPORT_OK")
                refuse(lambda:browser_services.own_fleet(browser_raw),
                       "NATIVE_BROWSER_PRO_FLEET_DENIED")
                refuse(lambda:browser_services.delegated_fleet(browser_raw,owners=["owner_a"]),
                       "NATIVE_BROWSER_PRO_DELEGATION_DENIED")
                require(fixture.calls==["pro_a"],"NATIVE_BROWSER_PAID_SOURCE_SCOPE_OK")
                fixture.hook = lambda:request(OIDC+"/revoke",{"token":browser_raw,
                    "token_type_hint":"access_token","client_id":USER_CLIENT})
                refuse(lambda:browser_services.managed_report(browser_raw),
                       "NATIVE_BROWSER_REVOKE_DURING_REPORT_DENIED")
                fixture.hook=lambda:None
                require(reader.read(browser_raw).get("active") is False,
                        "NATIVE_BROWSER_REVOKED_TOKEN_INACTIVE_OK")
                refuse(lambda:browser_services.managed_report(browser_raw),
                       "NATIVE_BROWSER_REVOKED_REPORT_DENIED")
                require(fixture.calls==["pro_a","pro_a"],"NATIVE_BROWSER_REVOKED_NO_READ_OK")
                require(api_request(browser_raw)[:2]==(403,b""),
                        "NATIVE_API_REVOKED_BROWSER_TOKEN_DENIED")
                require(fixture.calls==["pro_a","pro_a"],"NATIVE_API_REVOKED_NO_READ_OK")
                fixture.calls.clear()
                print("KEYCLOAK_NATIVE_BROWSER_PAID_SERVICES_OK",flush=True)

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

            # Replay previously recorded, sanitized Stripe test-mode observations
            # through the actual reconciliation adapter and a real OAuth boundary.
            # No live Stripe call, no production payment, no new provider evidence.
            import threading
            from commercial_lab.entitlements import Binding
            from commercial_lab.local_access import LocalAccess
            from commercial_lab.managed_report import MachineSummary
            from commercial_lab.msp_portfolio import DurableDelegations
            from commercial_lab.stripe_reader import SandboxAdapter
            from commercial_lab.provider_worker import reconcile
            from commercial_lab.test_observed_sandbox import RecordedReader, FIXTURE

            cases = [json.loads((FIXTURE.parent/n).read_text(encoding="utf-8"))["case"]
                     for n in ("observed_positive_payment.json",
                               "observed_positive_msp_payment.json")]
            cases += json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]
            cases.append(json.loads((FIXTURE.parent/"observed_failed_payment.json")
                                    .read_text(encoding="utf-8"))["case"])
            bindings = [Binding(**c["binding"]) for c in cases]
            prices = {c["tier"]:c["binding"]["price"] for c in cases}
            account = bindings[0].account
            observed_at = cases[0]["observed_at"]
            require(all(b.account==account and c["observed_at"]==observed_at
                        for b,c in zip(bindings,cases)),"NATIVE_REPLAY_FIXTURE_SCOPE_OK")
            observed_clock = lambda:observed_at
            with tempfile.TemporaryDirectory(prefix="qryptpath-stripe-replay-") as billing_root:
                db = Path(billing_root)/"billing.sqlite"
                gate = LocalAccess(db,account=account,bindings=bindings,prices=prices,
                                   stop=threading.Event(),clock=observed_clock)
                gate.open()
                try:
                    for index,(case,binding) in enumerate(zip(cases,bindings)):
                        adapter = SandboxAdapter(reader=RecordedReader(case),account=account,
                            prices=prices,clock=observed_clock,monotonic=lambda:0)
                        result = reconcile(db,binding,adapter=adapter,expected_account=account,
                                           clock=observed_clock)
                        require(result["committed"] is (index!=4),
                                "NATIVE_REPLAY_RECONCILIATION_"+str(index)+"_OK")
                    delegations = DurableDelegations(db,account=account)
                    reads = []
                    def observed_source(tenant):
                        reads.append(tenant)
                        return [MachineSummary(tenant,"machine_a",observed_at-10,10,3,1)]
                    for index,binding in enumerate(bindings):
                        # Each independent test registry is explicitly provisioned
                        # with the disposable identity and a single recorded tenant.
                        # This is not a claim-based enrollment or a shared live registry.
                        raw = issue(CLIENT)["access_token"]
                        ident = ExternalIdentity(reader,issuer=ISSUER,audience=RESOURCE,
                            client_id=CLIENT,subjects={subject:binding.tenant},
                            clock=lambda:int(time.time()))
                        svc = ExternalServices(ident,gate,clock=observed_clock,
                            report_source=observed_source,fleet_source=observed_source,
                            roster_source=lambda t:["machine_a"],delegations=delegations)
                        if index<2:
                            require("Inventory observations: 10" in svc.managed_report(raw)["content"],
                                    "NATIVE_REPLAY_PAID_REPORT_"+str(index)+"_OK")
                            if index==1:
                                require(svc.own_fleet(raw)["fresh_machines"]==1,
                                        "NATIVE_REPLAY_PAID_MSP_FLEET_OK")
                            else:
                                refuse(lambda:svc.own_fleet(raw),"NATIVE_REPLAY_PRO_FLEET_DENIED")
                        else:
                            prior = list(reads)
                            refuse(lambda:svc.managed_report(raw),
                                   "NATIVE_REPLAY_INELIGIBLE_"+str(index)+"_DENIED")
                            require(reads==prior,"NATIVE_REPLAY_NO_READ_"+str(index)+"_OK")
                    require(reads==[bindings[0].tenant,bindings[1].tenant,bindings[1].tenant],
                            "NATIVE_REPLAY_EXACT_SOURCE_SCOPE_OK")
                    print("KEYCLOAK_NATIVE_RECORDED_STRIPE_REPLAY_OK",flush=True)

                    # Real loopback HTTP, ephemeral HMAC secret and synthetic
                    # notification. Recorded billing responses are still offline.
                    import http.client
                    from commercial_lab.webhook_http import create_server, PATH
                    from commercial_lab.test_webhook_inbox import header, payload
                    signing_secret = secrets.token_bytes(32)
                    server = create_server(db,secret=signing_secret,account=account,
                                           clock=observed_clock)
                    thread = threading.Thread(target=server.serve_forever,
                        kwargs={"poll_interval":0.01},daemon=True)
                    thread.start()
                    try:
                        pro = bindings[0]
                        raw_token = issue(CLIENT)["access_token"]
                        ident = ExternalIdentity(reader,issuer=ISSUER,audience=RESOURCE,
                            client_id=CLIENT,subjects={subject:pro.tenant},
                            clock=lambda:int(time.time()))
                        svc = ExternalServices(ident,gate,clock=observed_clock,
                            report_source=observed_source,fleet_source=observed_source,
                            roster_source=lambda t:["machine_a"],delegations=delegations)
                        event = payload(id="evt_native_local_1",account=account,
                            data={"object":{"object":"subscription","id":pro.subscription,
                                            "livemode":False}})
                        signature = header(event,stamp=observed_at,secret=signing_secret)
                        def deliver(body,sign):
                            conn = http.client.HTTPConnection("127.0.0.1",
                                server.server_address[1],timeout=4)
                            try:
                                conn.request("POST",PATH,body=body,headers={
                                    "Content-Type":"application/json","Stripe-Signature":sign})
                                response=conn.getresponse()
                                response.read()
                                return response.status
                            finally:
                                conn.close()
                        require(gate.check(authenticated_tenant=pro.tenant,
                            service="managed-reports")["allowed"] is True,
                            "NATIVE_WEBHOOK_INITIAL_GRANT_OK")
                        require(deliver(event+b" ",signature)==400,"NATIVE_WEBHOOK_TAMPER_DENIED")
                        require(gate.check(authenticated_tenant=pro.tenant,
                            service="managed-reports")["allowed"] is True,
                            "NATIVE_WEBHOOK_BAD_SIGNATURE_NO_INVALIDATION_OK")
                        require(deliver(event,signature)==200,"NATIVE_WEBHOOK_SIGNED_ACK_OK")
                        prior=list(reads)
                        refuse(lambda:svc.managed_report(raw_token),"NATIVE_WEBHOOK_ACCESS_DENIED")
                        require(reads==prior,"NATIVE_WEBHOOK_NO_READ_OK")
                        require(ident.resolve(raw_token)==(subject,pro.tenant),
                                "NATIVE_WEBHOOK_OAUTH_STILL_ACTIVE_OK")
                        require(gate.check(authenticated_tenant=bindings[1].tenant,
                            service="fleet-supervision")["allowed"] is False,
                            "NATIVE_WEBHOOK_ACCOUNT_WIDE_FENCE_OK")
                        adapter=SandboxAdapter(reader=RecordedReader(cases[0]),account=account,
                            prices=prices,clock=observed_clock,monotonic=lambda:0)
                        require(reconcile(db,pro,adapter=adapter,expected_account=account,
                            clock=observed_clock)["committed"] is True,
                            "NATIVE_WEBHOOK_RECONCILE_OK")
                        require("Inventory observations: 10" in svc.managed_report(raw_token)["content"],
                            "NATIVE_WEBHOOK_RESTORED_ACCESS_OK")
                        require(deliver(event,signature)==200,"NATIVE_WEBHOOK_DUPLICATE_ACK_OK")
                        require(gate.check(authenticated_tenant=pro.tenant,
                            service="managed-reports")["allowed"] is True,
                            "NATIVE_WEBHOOK_DUPLICATE_NO_INVALIDATION_OK")
                        require(gate.check(authenticated_tenant=bindings[1].tenant,
                            service="fleet-supervision")["allowed"] is False,
                            "NATIVE_WEBHOOK_OTHER_TENANT_STILL_FENCED_OK")
                        print("KEYCLOAK_NATIVE_SYNTHETIC_SIGNED_WEBHOOK_OK",flush=True)
                    finally:
                        server.shutdown()
                        server.server_close()
                        thread.join(timeout=3)

                finally:
                    gate.close()

        finally:
            subprocess.run(["docker","rm","-f",name],stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,check=False)

if __name__ == "__main__":
    main()
