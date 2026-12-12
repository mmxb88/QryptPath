"""Local bilingual aggregate dashboard; never renders certificate identities."""
import argparse,datetime as dt,hashlib,hmac,html,json,sqlite3,os
from collections import Counter
from contextlib import closing
from pathlib import Path
from .msp_windows_dpapi import load_protected_key
from .offline_inventory_ledger_r3 import Ledger

LABEL={
 "fr":("Inventaire cryptographique","Dernier relevé complet","Certificats uniques",
       "Expirés","Expirent sous 30 jours","Collectes incomplètes dans l’historique",
       "Génération","Observé à","Statut","Ajouts","Non réobservés","Complet","Incomplet",
       "Aucune identité de certificat n’est exportée. Le risque post-quantique n’a pas été évalué ici."),
 "en":("Cryptographic inventory","Last complete observation","Unique certificates",
       "Expired","Expire within 30 days","Incomplete observations in history",
       "Generation","Observed at","Status","Added","Not reobserved","Complete","Incomplete",
       "No certificate identities are exported. Post-quantum risk was not assessed in this view.")
}
def aggregate(s,now):
    if len(s["head"])!=1:raise ValueError("exactly one approved scope required")
    scope,value=next(iter(s["head"].items()))
    rows=value["snapshot"]["evidence"]["rows"]
    if any(r.get("status")!="parsed" for r in rows) or len({r["sha256"] for r in rows})!=len(rows):
        raise ValueError("invalid authenticated inventory")
    dates=Counter()
    for r in rows:
        until=dt.datetime.fromisoformat(r["not_after"])
        if until.tzinfo is None:raise ValueError("certificate time zone missing")
        if until<now:dates["expired"]+=1
        elif until<=now+dt.timedelta(days=30):dates["soon"]+=1
    history=[v for v in s["history"] if v["scope"]==scope]
    ok=next((x["observed_utc"] for x in reversed(history) if x["complete"]),None)
    return {"unique":len(rows),"expired":dates["expired"],"soon":dates["soon"],
            "latest_sequence":value["sequence"],"last":ok,
            "incomplete":sum(not x["complete"] for x in history),
            "history":[{k:x[k] for k in ("sequence","observed_utc","complete","added","not_reobserved")} for x in history[-12:]]}

def page(d,lang):
    title,last,total,expired,soon,incomplete,gen,when,status,add,miss,good,bad,limit=LABEL[lang]
    def esc(x):return html.escape(str(x)) if x is not None else "—"
    cards=[(total,d["unique"]),(expired,d["expired"]),(soon,d["soon"]),(incomplete,d["incomplete"])]
    boxes="".join(f"<div class=tile><strong>{esc(x)}</strong>{esc(k)}</div>" for k,x in cards)
    cols="".join("<th scope=col>"+esc(x)+"</th>" for x in (gen,when,status,add,miss))
    rows="".join("<tr>"+"".join("<td>"+esc(v)+"</td>" for v in (x["sequence"],x["observed_utc"],good if x["complete"] else bad,x["added"],x["not_reobserved"]))+"</tr>" for x in reversed(d["history"]))
    other="en" if lang=="fr" else "fr"
    return f'''<!doctype html><html lang="{lang}"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>{esc(title)} • QryptPath</title>
<style>body{{background:#f2f5f4;margin:0;font:16px system-ui;color:#213b33}}main{{margin:auto;max-width:980px;padding:clamp(16px,5vw,60px)}}h1{{font-size:clamp(31px,5vw,52px);letter-spacing:-.04em;line-height:1.08}}.brand{{color:#305d4c;letter-spacing:.15em;text-transform:uppercase;font-weight:700}}.tiles{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:14px;margin:28px 0}}.tile,section{{background:#fff;border:1px solid #dbe5e0;border-radius:15px;padding:18px}}strong{{font-size:30px;display:block}}section{{overflow:auto}}table{{border-collapse:collapse;width:100%}}th,td{{padding:11px;text-align:left;border-bottom:1px solid #ecf1ee}}a{{color:#235d48}}</style>
<main><p class="brand">QryptPath · R3</p><a href="index-{other}.html" lang="{other}">{other.upper()}</a>
<h1>{esc(title)}</h1><p>{esc(last)} : {esc(d["last"])} · {esc(gen)} {d["latest_sequence"]}</p>
<div class=tiles>{boxes}</div><section><table><thead><tr>{cols}</tr></thead><tbody>{rows}</tbody></table></section><p>{esc(limit)}</p></main></html>'''

def main():
    a=argparse.ArgumentParser()
    a.add_argument("--directory",type=Path,required=True)
    a.add_argument("--new-output-dir",type=Path,required=True)
    a.add_argument("--authorized-read-only",action="store_true")
    p=a.parse_args()
    if not p.authorized_read_only or os.name!="nt":raise PermissionError("Windows read-only authorization required")
    root=p.directory.resolve(strict=True)
    db=root/"inventory-r3.sqlite3"
    key=hmac.digest(load_protected_key(root/"secure-key.dpapi"),b"qryptpath-r3/ledger","sha256")
    ledger=Ledger(db,key,authorized=True)
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=2)) as con:
        data=aggregate(ledger._open(con),dt.datetime.now(dt.timezone.utc))
    p.new_output_dir.mkdir()
    for lang in ("fr","en"):
        with (p.new_output_dir/f"index-{lang}.html").open("x",encoding="utf-8") as f:f.write(page(data,lang))
    print(json.dumps({k:v for k,v in data.items() if k!="history"},ensure_ascii=True))

if __name__=="__main__":main()
