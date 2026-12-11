"""Strict OAuth access-token introspection boundary for a dedicated test IdP.

RFC 7662 JSON introspection, not browser login or ID-token validation.
The operator fixes an HTTPS endpoint, issuer, resource audience, public
client ID and verified subject-to-tenant registry. Never trust tenant
claims or discover endpoints from tokens. No positive cache, raw-token
storage, logs, redirects or production configuration. Provider support
for the required claims and revocation semantics must be qualified.
"""
import base64
import http.client
import json
import re
import ssl
from urllib.parse import urlsplit,urlencode,quote_plus
from .entitlements import token
from .msp_portfolio import valid_time
from .webhook_inbox import pairs,reject_constant

MAX_RESPONSE=65536
ACCESS=re.compile(r"[A-Za-z0-9._~+/-]{1,8192}={0,2}",re.ASCII)

def access_token(raw):
    if type(raw) is not str or not ACCESS.fullmatch(raw):
        raise PermissionError("external token refused")
    return raw

def url(value):
    if type(value) is not str or not 1<=len(value)<=1024 or any(not 33 <= ord(c) <= 126 for c in value):
        raise ValueError("invalid identity endpoint")
    if any(c in value for c in ("?", "#", "\\")):
        raise ValueError("invalid identity endpoint")
    u=urlsplit(value)
    host=u.hostname
    authority=("["+host+"]" if ":" in host else host) if host else ""
    if (not host or "%" in host or u.netloc.lower() not in (authority,authority+":443")):
        raise ValueError("invalid identity authority")
    if (u.scheme!="https" or not u.hostname or u.username is not None
            or u.password is not None or u.query or u.fragment
            or u.port not in (None,443) or not u.path.startswith("/")
            or not re.fullmatch(r"/[A-Za-z0-9_./-]*",u.path,re.ASCII)
            or any(p in (".","..") for p in u.path.split("/"))):
        raise ValueError("invalid identity endpoint")
    return u

class IntrospectionReader:
    def __init__(self,*,endpoint,issuer,client_id,client_secret,authorized=False):
        if authorized is not True:raise PermissionError("dedicated test IdP approval required")
        e,i=url(endpoint),url(issuer)
        if (e.hostname!=i.hostname or e.port!=i.port or not e.path.startswith(i.path.rstrip("/")+"/")
                or not token(client_id) or type(client_secret) is not str
                or not 16<=len(client_secret)<=512 or not client_secret.isascii()
                or any(c.isspace() for c in client_secret)):
            raise ValueError("invalid introspection configuration")
        self.issuer=issuer
        self._host=e.hostname
        self._path=e.path
        self._authorization="Basic "+base64.b64encode(
            (quote_plus(client_id)+":"+quote_plus(client_secret)).encode("ascii")).decode("ascii")

    def read(self,raw):
        raw=access_token(raw)
        conn=http.client.HTTPSConnection(self._host,443,timeout=5,context=ssl.create_default_context())
        try:
            conn.request("POST",self._path,body=urlencode({"token":raw,"token_type_hint":"access_token"}),
                         headers={"Authorization":self._authorization,"Content-Type":"application/x-www-form-urlencoded",
                                  "Accept":"application/json","Cache-Control":"no-store"})
            response=conn.getresponse()
            if response.status!=200:raise PermissionError("introspection refused")
            data=response.read(MAX_RESPONSE+1)
            if len(data)>MAX_RESPONSE:raise PermissionError("introspection refused")
            obj=json.loads(data.decode("utf-8"),object_pairs_hook=pairs,parse_constant=reject_constant)
            if type(obj) is not dict:raise PermissionError("introspection refused")
            return obj
        except (OSError,http.client.HTTPException,ValueError,RecursionError):
            raise PermissionError("introspection unavailable") from None
        finally:conn.close()

class ExternalIdentity:
    def __init__(self,reader,*,issuer,audience,client_id,subjects,clock):
        url(issuer)
        if (getattr(reader,"issuer",None)!=issuer or not callable(getattr(reader,"read",None))
                or not token(audience) or not token(client_id) or not callable(clock)
                or type(subjects) is not dict or not 1<=len(subjects)<=64
                or not all(token(s) and token(t) for s,t in subjects.items())):
            raise ValueError("invalid external identity binding")
        self._reader=reader
        self._issuer=issuer
        self._audience=audience
        self._client=client_id
        self._subjects=dict(subjects)
        self._clock=clock

    def resolve(self,raw):
        access_token(raw)
        before=self._clock()
        if not valid_time(before):raise PermissionError("invalid identity time")
        claims=self._reader.read(raw)
        now=self._clock()
        if not valid_time(now) or not before<=now<=before+10 or type(claims) is not dict:
            raise PermissionError("identity verification unavailable")
        aud=claims.get("aud")
        scope=claims.get("scope")
        subject=claims.get("sub")
        issued=claims.get("iat")
        expires=claims.get("exp")
        not_before=claims.get("nbf",issued)
        if (claims.get("active") is not True or claims.get("iss")!=self._issuer
                or not (aud==self._audience or aud==[self._audience])
                or claims.get("client_id")!=self._client or claims.get("token_type")!="Bearer"
                or type(scope) is not str or "qryptpath:services" not in scope.split(" ")
                or not token(subject) or subject not in self._subjects
                or not all(valid_time(t) for t in (issued,expires,not_before))
                or not issued<=now<expires or not not_before<=now
                or expires-issued>3600):
            raise PermissionError("external identity refused")
        return (subject,self._subjects[subject])
