"""Automatic local OAuth portal candidate, trusted loopback laboratory only.

The browser receives an opaque local session cookie, never the OAuth token.
Login uses a single pending transaction bound to a short-lived browser
cookie. No public listener, live billing, refresh or remote IdP logout.
HTTP loopback and trusted local processes are explicit lab assumptions.
"""
import json
import re
import secrets
import sqlite3
from .customer_portal import Handler,PortalServer,CSS,LENGTH,MAX_BODY
from .oauth_login import LoginAttempt,exchange_access_token
from .oauth_sessions import OAuthSessions,HANDLE
from .webhook_inbox import pairs,reject_constant

LOGIN=re.compile(r"[A-Za-z0-9_-]{43}",re.ASCII)
HTML="""<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>QryptPath | Connexion locale</title><link rel="stylesheet" href="/portal.css"></head>
<body><main><header><p class="eyebrow">QRYPTPATH / LABORATOIRE LOCAL</p>
<h1>Espace client</h1><p>Données fictives uniquement.</p></header>
<section><div class="actions"><button id="login">Se connecter avec Keycloak</button>
<button id="report">Rapport Professional</button><button id="fleet">Mon parc MSP</button></div>
<label for="owners">Organisations déléguées</label><input id="owners" maxlength="1031" autocomplete="off">
<div class="actions"><button id="portfolio">Portefeuille MSP</button><button id="logout">Déconnexion locale</button></div>
<p>La déconnexion locale ne ferme pas la session Keycloak.</p></section>
<section><p id="status" role="status">Aucune requête effectuée.</p><pre id="result"></pre></section>
</main><script src="/client.js" defer></script></body></html>"""
JS="""'use strict';
const $=id=>document.getElementById(id);
let generation=0,pending=null;
function clear(){generation++;if(pending)pending.abort();pending=null;$('result').textContent='';}
async function call(path,body){
 clear();const current=generation,controller=new AbortController();pending=controller;
 $('status').textContent='Vérification en cours…';
 try{
  const r=await fetch(path,{method:'POST',credentials:'same-origin',cache:'no-store',
    redirect:'error',signal:controller.signal,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(!r.ok)throw new Error('refused');
  const data=await r.json();if(current!==generation)return;
  if(path==='/api/login'){location.assign(data.authorization_url);return;}
  $('result').textContent=path==='/api/logout'?'':(data.content||JSON.stringify(data,null,2));
  $('status').textContent=path==='/api/logout'?'Session locale fermée.':'Réponse locale de qualification.';
 }catch(e){if(current===generation)$('status').textContent='Requête refusée ou service indisponible.';}
 finally{if(current===generation)pending=null;}
}
$('login').onclick=()=>call('/api/login',{});
$('report').onclick=()=>call('/api/report',{});
$('fleet').onclick=()=>call('/api/fleet',{});
$('portfolio').onclick=()=>call('/api/portfolio',{owners:$('owners').value.split(',').map(s=>s.trim()).filter(Boolean)});
$('logout').onclick=()=>{$('owners').value='';call('/api/logout',{});};
$('owners').addEventListener('input',clear);
window.addEventListener('pagehide',clear);
"""
STATIC={"/":("text/html; charset=utf-8",HTML),"/portal.css":("text/css; charset=utf-8",CSS),
        "/client.js":("text/javascript; charset=utf-8",JS)}
ROUTES={"/api/login","/api/logout","/api/report","/api/fleet","/api/portfolio"}

def cookie(name,value,age,same_site):
    return name+"="+value+"; Path=/; HttpOnly; Secure; SameSite="+same_site+"; Max-Age="+str(age)

class AutomaticHandler(Handler):
    def reply(self,code,body=b"",kind="application/json",*,cookies=(),location=None):
        self.close_connection=True
        self.send_response_only(code)
        self.send_header("Content-Type",kind)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Connection","close")
        self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","no-referrer")
        self.send_header("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        for item in cookies:self.send_header("Set-Cookie",item)
        if location is not None:self.send_header("Location",location)
        self.end_headers()
        if body:self.wfile.write(body)

    def cookies(self):
        headers=self.headers.get_all("Cookie",[])
        if len(headers)>1 or (headers and len(headers[0])>1024):
            raise ValueError("invalid cookie")
        result={}
        for part in headers[0].split(";") if headers else ():
            name,sep,value=part.strip().partition("=")
            if not sep or name in result or name not in ("qpl","qps"):
                raise ValueError("invalid cookie")
            if not (LOGIN if name=="qpl" else HANDLE).fullmatch(value):
                raise ValueError("invalid cookie")
            result[name]=value
        return result

    def do_GET(self):
        if not self.host_ok():return self.reply(403)
        if any(self.headers.get_all(k) for k in ("Authorization","Transfer-Encoding","Content-Length")):
            return self.reply(400)
        if self.path.startswith("/callback?"):
            try:
                cookies=self.cookies()
                binding=cookies.get("qpl","")
                pending=self.server.pending
                if pending is None or not secrets.compare_digest(binding,pending[0]):
                    raise PermissionError("login refused")
                code,verifier=pending[1].consume(self.path,host=self.server.host_header)
                self.server.pending=None
                raw=self.server.exchange(issuer=self.server.issuer,client_id=self.server.client_id,
                    redirect_uri=self.server.redirect_uri,code=code,verifier=verifier)
                handle=self.server.sessions.issue(raw,authorized=True)
                if "qps" in cookies:self.server.sessions.logout(cookies["qps"])
            except (PermissionError,ValueError,RuntimeError,OSError):
                return self.reply(403)
            return self.reply(303,cookies=(cookie("qpl","",0,"Lax"),
                cookie("qps",handle,120,"Strict")),location="/")
        if self.path not in STATIC:return self.reply(404)
        kind,body=STATIC[self.path]
        return self.reply(200,body.encode("utf-8"),kind)

    def do_POST(self):
        if not self.host_ok() or self.headers.get_all("Origin",[])!=[self.server.origin]:
            return self.reply(403)
        if self.path not in ROUTES:return self.reply(404)
        if any(self.headers.get_all(k) for k in ("Authorization","Transfer-Encoding","Content-Encoding","Expect")):
            return self.reply(400)
        lengths=self.headers.get_all("Content-Length",[])
        if (len(lengths)!=1 or not LENGTH.fullmatch(lengths[0])
                or self.headers.get_all("Content-Type",[])!=["application/json"]):
            return self.reply(400)
        size=int(lengths[0])
        if not 1<=size<=MAX_BODY:return self.reply(413)
        try:
            cookies=self.cookies()
            raw=self.rfile.read(size)
            if len(raw)!=size:return self.reply(400)
            data=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=reject_constant)
            expected={"owners"} if self.path=="/api/portfolio" else set()
            if type(data) is not dict or set(data)!=expected:return self.reply(400)
            if expected and type(data["owners"]) is not list:return self.reply(400)
            out_cookies=()
            if self.path=="/api/login":
                if "qps" in cookies:self.server.sessions.logout(cookies["qps"])
                if self.server.pending is not None:self.server.pending[1].cancel()
                attempt=LoginAttempt(issuer=self.server.issuer,client_id=self.server.client_id,
                    scope=self.server.scope,redirect_uri=self.server.redirect_uri)
                binding=secrets.token_urlsafe(32)
                self.server.pending=(binding,attempt)
                result={"authorization_url":attempt.authorization_url}
                out_cookies=(cookie("qpl",binding,180,"Lax"),cookie("qps","",0,"Strict"))
            elif self.path=="/api/logout":
                if self.server.pending is not None and secrets.compare_digest(
                    cookies.get("qpl",""),self.server.pending[0]):
                    self.server.pending[1].cancel()
                    self.server.pending=None
                result={"closed":self.server.sessions.logout(cookies["qps"]) if "qps" in cookies else False}
                out_cookies=(cookie("qps","",0,"Strict"),cookie("qpl","",0,"Lax"))
            else:
                handle=cookies.get("qps","")
                if self.path=="/api/report":result=self.server.sessions.managed_report(handle)
                elif self.path=="/api/fleet":result=self.server.sessions.own_fleet(handle)
                else:result=self.server.sessions.delegated_fleet(handle,owners=data["owners"])
            output=json.dumps(result,ensure_ascii=True,allow_nan=False,separators=(",",":")).encode("ascii")
        except PermissionError:return self.reply(403)
        except (ValueError,TypeError,RecursionError):return self.reply(400)
        except (OSError,sqlite3.Error,RuntimeError):return self.reply(503)
        self.reply(200,output,cookies=out_cookies)

def create_automatic_portal(sessions,*,issuer,client_id,scope,port=8765,exchange=exchange_access_token):
    if (type(sessions) is not OAuthSessions or type(port) is not int
            or not 1024<=port<=65535 or not callable(exchange)):
        raise ValueError("invalid local portal scope")
    redirect="http://127.0.0.1:"+str(port)+"/callback"
    LoginAttempt(issuer=issuer,client_id=client_id,scope=scope,redirect_uri=redirect).cancel()
    server=PortalServer(("127.0.0.1",port),AutomaticHandler)
    server.sessions=sessions
    server.issuer=issuer
    server.client_id=client_id
    server.scope=scope
    server.redirect_uri=redirect
    server.exchange=exchange
    server.pending=None
    server.host_header="127.0.0.1:"+str(port)
    server.origin="http://"+server.host_header
    return server
