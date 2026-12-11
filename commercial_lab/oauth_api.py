"""Loopback-only OAuth service API candidate; not a production web service.

Accept externally issued access tokens, never locally issued sessions.
No public login, cookie, token persistence, remote logout, or live billing.
Existing portal and local-session authentication are deliberately untouched.
"""
import json
import sqlite3
from .customer_portal import Handler, PortalServer, LENGTH, MAX_BODY
from .external_identity import access_token
from .external_services import ExternalServices
from .webhook_inbox import pairs, reject_constant

ROUTES={"/api/report","/api/fleet","/api/portfolio"}

class OAuthHandler(Handler):
    def do_GET(self):
        self.reply(404)

    def do_POST(self):
        if not self.host_ok() or self.headers.get_all("Origin",[])!=[self.server.origin]:
            return self.reply(403)
        if self.path not in ROUTES:
            return self.reply(404)
        if any(self.headers.get_all(k) for k in
               ("Transfer-Encoding","Content-Encoding","Expect","Cookie")):
            return self.reply(400)
        auth=self.headers.get_all("Authorization",[])
        if len(auth)!=1 or not auth[0].startswith("Bearer "):
            return self.reply(401)
        try:
            raw_token=access_token(auth[0][7:])
        except PermissionError:
            return self.reply(401)
        lengths=self.headers.get_all("Content-Length",[])
        if (len(lengths)!=1 or not LENGTH.fullmatch(lengths[0])
                or self.headers.get_all("Content-Type",[])!=["application/json"]):
            return self.reply(400)
        size=int(lengths[0])
        if not 1<=size<=MAX_BODY:
            return self.reply(413)
        try:
            raw=self.rfile.read(size)
            if len(raw)!=size:
                return self.reply(400)
            data=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,
                            parse_constant=reject_constant)
            expected={"owners"} if self.path=="/api/portfolio" else set()
            if type(data) is not dict or set(data)!=expected:
                return self.reply(400)
            if expected and type(data["owners"]) is not list:
                return self.reply(400)
            services=self.server.services
            if self.path=="/api/report":
                result=services.managed_report(raw_token)
            elif self.path=="/api/fleet":
                result=services.own_fleet(raw_token)
            else:
                result=services.delegated_fleet(raw_token,owners=data["owners"])
            output=json.dumps(result,ensure_ascii=True,allow_nan=False,
                              separators=(",",":")).encode("ascii")
        except PermissionError:
            return self.reply(403)
        except (ValueError,TypeError,RecursionError):
            return self.reply(400)
        except (OSError,sqlite3.Error,RuntimeError):
            return self.reply(503)
        self.reply(200,output)

def create_oauth_api(services,*,port=0):
    if type(services) is not ExternalServices or type(port) is not int or not 0<=port<=65535:
        raise ValueError("invalid OAuth API scope")
    server=PortalServer(("127.0.0.1",port),OAuthHandler)
    server.services=services
    server.host_header="127.0.0.1:"+str(server.server_port)
    server.origin="http://"+server.host_header
    return server
