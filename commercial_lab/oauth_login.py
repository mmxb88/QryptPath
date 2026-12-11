"""Single-use, bounded PKCE transaction for a trusted local test operator.

No browser sessions, cookies, token exchange, storage, public endpoint,
or production enrollment. One instance is owned by one local login flow.
"""
import base64
import hashlib
import hmac
import math
import re
import secrets
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from .external_identity import url
from .entitlements import token

CODE=re.compile(r"[A-Za-z0-9._~-]{1,2048}",re.ASCII)

class LoginAttempt:
    def __init__(self,*,issuer,client_id,scope,redirect_uri,clock=time.monotonic,ttl=180):
        url(issuer)
        if not token(client_id) or type(scope) is not str or not re.fullmatch(r"[A-Za-z0-9:_-]{1,128}",scope,re.ASCII) or not callable(clock):
            raise ValueError("invalid local login configuration")
        target=urlsplit(redirect_uri)
        if (target.scheme!="http" or target.hostname!="127.0.0.1"
                or target.port is None or not 1024<=target.port<=65535
                or target.netloc!="127.0.0.1:"+str(target.port)
                or target.path!="/callback" or target.query or target.fragment
                or redirect_uri!="http://"+target.netloc+"/callback"
                or type(ttl) is not int or not 1<=ttl<=300):
            raise ValueError("invalid local callback")
        self._issuer=issuer
        self._host=target.netloc
        self._clock=clock
        self._started=self._now()
        self._ttl=ttl
        self._lock=threading.Lock()
        self._closed=False
        self._state=secrets.token_urlsafe(32)
        self._verifier=secrets.token_urlsafe(48)
        challenge=base64.urlsafe_b64encode(hashlib.sha256(self._verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
        self.authorization_url=issuer.rstrip("/")+"/protocol/openid-connect/auth?"+urlencode({
            "client_id":client_id,"response_type":"code","redirect_uri":redirect_uri,
            "scope":"openid "+scope,"state":self._state,"code_challenge":challenge,
            "code_challenge_method":"S256"})

    def _now(self):
        value=self._clock()
        if type(value) not in (int,float) or not math.isfinite(value):
            raise ValueError("invalid login clock")
        return value

    def cancel(self):
        with self._lock:
            self._closed=True
            self._verifier=None
            self._state=None

    def consume(self,request_target,*,host):
        """Return code/verifier once, only to the trusted server-side caller.

        Invalid callbacks do not consume the transaction; expiry and accepted
        callbacks do. Exchange failures must initiate a new login.
        """
        with self._lock:
            if self._closed:
                raise PermissionError("local login closed")
            now=self._now()
            if not self._started<=now<self._started+self._ttl:
                self._closed=True
                self._verifier=None
                self._state=None
                raise PermissionError("local login expired")
            if (type(request_target) is not str or not 1<=len(request_target)<=8192
                    or any(not 33<=ord(c)<=126 for c in request_target)
                    or host!=self._host):
                raise PermissionError("local callback refused")
            try:
                target=urlsplit(request_target)
                values=parse_qs(target.query,strict_parsing=True,keep_blank_values=True,
                                max_num_fields=8,errors="strict")
            except ValueError:
                raise PermissionError("local callback refused") from None
            if (target.scheme or target.netloc or target.path!="/callback" or target.fragment
                    or set(values)-{"code","state","iss","session_state"}
                    or any(len(v)!=1 for v in values.values())
                    or values.get("iss")!=[self._issuer]
                    or len(values.get("state",[]))!=1 or not values["state"][0].isascii()
                    or not hmac.compare_digest(values["state"][0],self._state)
                    or not CODE.fullmatch(values.get("code",[""])[0])):
                raise PermissionError("local callback refused")
            code,verifier=values["code"][0],self._verifier
            self._closed=True
            self._verifier=None
            self._state=None
            return code,verifier


def exchange_access_token(*,issuer,client_id,redirect_uri,code,verifier):
    """Exchange a consumed local authorization code over verified HTTPS.

    Dedicated Keycloak test issuer, no redirects, no refresh-token retention.
    Caller must obtain code and verifier from a consumed LoginAttempt.
    This is not an ID-token or production OIDC validation implementation.
    """
    import http.client
    import json
    import ssl
    from .external_identity import access_token
    from .webhook_inbox import pairs,reject_constant
    endpoint=url(issuer)
    if (not token(client_id) or type(code) is not str or not CODE.fullmatch(code)
            or type(verifier) is not str or not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}",verifier,re.ASCII)):
        raise PermissionError("local code exchange refused")
    target=urlsplit(redirect_uri)
    if (target.scheme!="http" or target.hostname!="127.0.0.1"
            or target.port is None or not 1024<=target.port<=65535
            or redirect_uri!="http://127.0.0.1:"+str(target.port)+"/callback"):
        raise PermissionError("local code exchange refused")
    conn=http.client.HTTPSConnection(endpoint.hostname,443,timeout=8,
                                     context=ssl.create_default_context())
    try:
        conn.request("POST",endpoint.path.rstrip("/")+"/protocol/openid-connect/token",
            body=urlencode({"grant_type":"authorization_code","client_id":client_id,
                            "redirect_uri":redirect_uri,"code":code,"code_verifier":verifier}),
            headers={"Content-Type":"application/x-www-form-urlencoded",
                     "Accept":"application/json","Cache-Control":"no-store"})
        response=conn.getresponse()
        if response.status!=200 or (response.getheader("Content-Type") or "").split(";",1)[0].strip().lower()!="application/json":
            raise PermissionError("local code exchange refused")
        raw=response.read(65537)
        if len(raw)>65536:
            raise PermissionError("local code exchange refused")
        data=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=reject_constant)
        if (type(data) is not dict or type(data.get("token_type")) is not str
                or data["token_type"].lower()!="bearer"
                or type(data.get("expires_in")) is not int or not 1<=data["expires_in"]<=3600):
            raise PermissionError("local code exchange refused")
        return access_token(data.get("access_token"))
    except (OSError,http.client.HTTPException,ValueError,RecursionError):
        raise PermissionError("local code exchange refused") from None
    finally:
        conn.close()
