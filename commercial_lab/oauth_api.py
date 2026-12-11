"""Loopback-only OAuth service API candidate; not a production web service.

Accept externally issued access tokens, never locally issued sessions.
Manual test-token entry only. No public login, cookie, token persistence,
remote logout, or live billing.
Existing portal and local-session authentication are deliberately untouched.
"""
import json
import sqlite3
from .customer_portal import Handler, PortalServer, LENGTH, MAX_BODY, CSS
from .external_identity import access_token
from .external_services import ExternalServices
from .webhook_inbox import pairs, reject_constant

ROUTES={"/api/report","/api/fleet","/api/portfolio"}

HTML="""<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>QryptPath | Espace OAuth local</title><link rel="stylesheet" href="/portal.css"></head>
<body><main><header><p class="eyebrow">QRYPTPATH / LABORATOIRE LOCAL</p>
<h1>Espace client OAuth</h1><p>Inventaire cryptographique et supervision MSP. Données fictives uniquement.</p></header>
<section><h2>Accès de qualification</h2><label for="token">Jeton OAuth de test fourni par l’opérateur</label>
<input id="token" type="password" autocomplete="off" spellcheck="false" maxlength="8194">
<div class="actions"><button id="report">Rapport Professional</button><button id="fleet">Mon parc MSP</button></div>
<label for="owners">Organisations déléguées (alias séparés par des virgules)</label>
<input id="owners" autocomplete="off" maxlength="1031" spellcheck="false">
<div class="actions"><button id="portfolio">Portefeuille MSP</button><button id="clear">Effacer l’accès local</button></div>
<p>Effacer l’accès ne révoque pas le jeton auprès de Keycloak.</p></section>
<section><h2>Résultat</h2><p id="status" role="status">Aucune requête effectuée.</p><pre id="result"></pre></section>
<footer>Professional : 29 CAD/mois · MSP : 99 CAD/mois. Offres en préparation, aucun achat possible.</footer>
</main><script src="/oauth.js" defer></script></body></html>"""
JS="""'use strict';
const $=id=>document.getElementById(id);
const buttons=['report','fleet','portfolio'].map($);
let generation=0;
let pending=null;
function reset(){
  generation++;
  if(pending)pending.abort();
  pending=null;
  $('result').textContent='';
  $('status').textContent='Aucune requête effectuée.';
  buttons.forEach(b=>b.disabled=false);
}
function clear(){
  reset();
  $('token').value='';
  $('owners').value='';
}
$('token').addEventListener('input',reset);
$('owners').addEventListener('input',reset);
$('clear').onclick=clear;
async function request(path,body){
  reset();
  const current=generation;
  const controller=new AbortController();
  pending=controller;
  $('status').textContent='Vérification en cours…';
  buttons.forEach(b=>b.disabled=true);
  try{
    const response=await fetch(path,{method:'POST',cache:'no-store',credentials:'omit',
      redirect:'error',signal:controller.signal,
      headers:{'Authorization':'Bearer '+$('token').value,'Content-Type':'application/json'},
      body:JSON.stringify(body)});
    if(!response.ok)throw new Error('refused');
    const result=await response.json();
    if(current!==generation)return;
    $('result').textContent=typeof result.content==='string'?result.content:JSON.stringify(result,null,2);
    $('status').textContent='Réponse locale de qualification.';
  }catch(e){if(current===generation)$('status').textContent='Requête refusée ou service indisponible.';}
  finally{if(current===generation){pending=null;buttons.forEach(b=>b.disabled=false);}}
}
$('report').onclick=()=>request('/api/report',{});
$('fleet').onclick=()=>request('/api/fleet',{});
$('portfolio').onclick=()=>request('/api/portfolio',{owners:$('owners').value.split(',').map(s=>s.trim()).filter(Boolean)});
window.addEventListener('pagehide',clear);
"""
STATIC={"/":("text/html; charset=utf-8",HTML),"/portal.css":("text/css; charset=utf-8",CSS),
        "/oauth.js":("text/javascript; charset=utf-8",JS)}

class OAuthHandler(Handler):
    def do_GET(self):
        if not self.host_ok():
            return self.reply(403)
        if self.path not in STATIC:
            return self.reply(404)
        if any(self.headers.get_all(k) for k in ("Authorization","Transfer-Encoding","Content-Length","Cookie")):
            return self.reply(400)
        kind,body=STATIC[self.path]
        return self.reply(200,body.encode("utf-8"),kind)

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
