"""Loopback-only customer portal laboratory. No public deployment or login.

A trusted operator supplies an already configured CustomerSessions instance.
Only a manually issued short-lived test session can access data. No cookies,
URL credentials, browser persistence, external assets, CORS or telemetry.
Plain HTTP is limited to loopback; this is not a production TLS boundary.
Trusted local processes and the browser are assumed. Socket timeouts are not
hard request deadlines, and this sequential service is not DoS resistant.
"""
import json
import re
import sqlite3
from http.server import BaseHTTPRequestHandler,HTTPServer
from .customer_sessions import CustomerSessions
from .webhook_inbox import pairs,reject_constant

HTML="""<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>QryptPath | Portail de qualification</title><link rel="stylesheet" href="/portal.css"></head>
<body><main><header><p class="eyebrow">QRYPTPATH / LABORATOIRE LOCAL</p>
<h1>Votre espace client</h1><p>Rapports cryptographiques et supervision de parc. Données de test uniquement.</p></header>
<section><h2>Session de qualification</h2><label for="session">Identifiant de session fourni par l’opérateur</label>
<input id="session" type="password" autocomplete="off" spellcheck="false" maxlength="47">
<div class="actions"><button id="report">Rapport administré</button><button id="fleet">Mon parc MSP</button></div>
<label for="owners">Organisations déléguées (alias séparés par des virgules)</label>
<input id="owners" autocomplete="off" maxlength="1031" spellcheck="false">
<div class="actions"><button id="portfolio">Portefeuille MSP</button><button id="logout">Fermer la session</button></div></section>
<section><h2>Résultat</h2><p id="status" role="status">Aucune requête effectuée.</p><pre id="result"></pre></section>
<footer>Professional : 29 CAD/mois · MSP : 99 CAD/mois. Offres en préparation, aucun achat possible.</footer>
</main><script src="/portal.js" defer></script></body></html>"""
CSS="""*{box-sizing:border-box}body{margin:0;background:#101722;color:#e7eef8;font:16px system-ui,sans-serif}main{max-width:840px;margin:auto;padding:32px 20px}header{padding:10px 0 20px}.eyebrow{letter-spacing:.14em;font-size:12px;color:#9eb9d3}h1{font-size:32px;margin:10px 0}h2{font-size:20px;margin-top:0}section{background:#192332;border:1px solid #34465e;border-radius:12px;padding:24px;margin-bottom:16px}label{display:block;margin:14px 0 6px}input{width:100%;padding:12px;background:#0f1826;border:1px solid #59718a;color:#e7eef8;border-radius:6px}button{background:#d2e3f3;color:#122236;border:0;border-radius:6px;padding:10px 14px;font:inherit;cursor:pointer}button:disabled{opacity:.5}.actions{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere}footer{font-size:13px;color:#a9bdd2}"""
JS="""'use strict';
const $=id=>document.getElementById(id);
const buttons=['report','fleet','portfolio','logout'].map($);
let generation=0;
function clearResult(){
  generation++;
  $('result').textContent='';
  $('status').textContent='Aucune requête effectuée.';
}
$('session').addEventListener('input',clearResult);
$('owners').addEventListener('input',clearResult);
async function request(path,body){
  const current=++generation;
  const secret=$('session').value;
  $('result').textContent=''; $('status').textContent='Vérification en cours…';
  buttons.forEach(b=>b.disabled=true);
  $('session').disabled=true; $('owners').disabled=true;
  try{
    const response=await fetch(path,{method:'POST',cache:'no-store',credentials:'omit',
      redirect:'error',headers:{'Authorization':'Bearer '+secret,'Content-Type':'application/json'},
      body:JSON.stringify(body)});
    if(!response.ok)throw new Error('refused');
    const result=await response.json();
    if(current!==generation)return;
    $('result').textContent=typeof result.content==='string'?result.content:JSON.stringify(result,null,2);
    $('status').textContent='Réponse locale de qualification.';
  }catch(e){if(current===generation)$('status').textContent='Requête refusée ou service indisponible.';}
  finally{if(path==='/api/logout'){$('session').value='';$('owners').value='';}
    $('session').disabled=false; $('owners').disabled=false; buttons.forEach(b=>b.disabled=false);}
}
$('report').onclick=()=>request('/api/report',{});
$('fleet').onclick=()=>request('/api/fleet',{});
$('portfolio').onclick=()=>request('/api/portfolio',{owners:$('owners').value.split(',').map(s=>s.trim()).filter(Boolean)});
$('logout').onclick=()=>request('/api/logout',{});
window.addEventListener('pagehide',()=>{$('session').value='';$('owners').value='';clearResult();});
"""
STATIC={"/":("text/html; charset=utf-8",HTML),"/portal.css":("text/css; charset=utf-8",CSS),
        "/portal.js":("text/javascript; charset=utf-8",JS)}
ROUTES={"/api/report","/api/fleet","/api/portfolio","/api/logout"}
LENGTH=re.compile(r"[0-9]{1,4}",re.ASCII)
AUTH=re.compile(r"Bearer (qpc_[A-Za-z0-9_-]{43})",re.ASCII)
MAX_BODY=2048

class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    def setup(self):
        self.request.settimeout(2)
        super().setup()
    def log_message(self,*args):pass
    def send_error(self,code,message=None,explain=None):self.reply(code)
    def reply(self,code,body=b"",kind="application/json"):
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
        self.end_headers()
        if body:self.wfile.write(body)
    def host_ok(self):
        return self.headers.get_all("Host",[])==[self.server.host_header]
    def do_GET(self):
        if not self.host_ok():return self.reply(403)
        if self.path not in STATIC:return self.reply(404)
        if self.headers.get_all("Authorization") or self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Length"):
            return self.reply(400)
        kind,body=STATIC[self.path]
        self.reply(200,body.encode("utf-8"),kind)
    def do_POST(self):
        if not self.host_ok() or self.headers.get_all("Origin",[])!=[self.server.origin]:
            return self.reply(403)
        if self.path not in ROUTES:return self.reply(404)
        if any(self.headers.get_all(k) for k in ("Transfer-Encoding","Content-Encoding","Expect","Cookie")):
            return self.reply(400)
        auth=self.headers.get_all("Authorization",[])
        match=AUTH.fullmatch(auth[0]) if len(auth)==1 else None
        if match is None:return self.reply(401)
        lengths=self.headers.get_all("Content-Length",[])
        if (len(lengths)!=1 or not LENGTH.fullmatch(lengths[0])
                or self.headers.get_all("Content-Type",[])!=["application/json"]):
            return self.reply(400)
        size=int(lengths[0])
        if not 1<=size<=MAX_BODY:return self.reply(413)
        try:
            raw=self.rfile.read(size)
            if len(raw)!=size:return self.reply(400)
            data=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=reject_constant)
            if type(data) is not dict:return self.reply(400)
            expected={"owners"} if self.path=="/api/portfolio" else set()
            if set(data)!=expected:return self.reply(400)
            if expected and type(data["owners"]) is not list:return self.reply(400)
            session=match.group(1)
            sessions=self.server.sessions
            if self.path=="/api/report":result=sessions.managed_report(session)
            elif self.path=="/api/fleet":result=sessions.own_fleet(session)
            elif self.path=="/api/portfolio":result=sessions.delegated_fleet(session,owners=data["owners"])
            else:result={"closed":sessions.logout(session),"laboratory_only":True}
            output=json.dumps(result,ensure_ascii=True,allow_nan=False,separators=(",",":")).encode("ascii")
        except PermissionError:return self.reply(403)
        except (ValueError,TypeError,RecursionError):return self.reply(400)
        except (OSError,sqlite3.Error,RuntimeError):return self.reply(503)
        self.reply(200,output)

class PortalServer(HTTPServer):
    allow_reuse_address=False
    request_queue_size=4
    def handle_error(self,*args):pass

def create_portal(sessions,*,port=0):
    if type(sessions) is not CustomerSessions or type(port) is not int or not 0<=port<=65535:
        raise ValueError("invalid portal scope")
    server=PortalServer(("127.0.0.1",port),Handler)
    server.sessions=sessions
    server.host_header="127.0.0.1:"+str(server.server_port)
    server.origin="http://"+server.host_header
    return server
