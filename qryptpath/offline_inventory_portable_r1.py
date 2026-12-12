"""Packaged Windows first scan and read-only view; separate state from Inventory R3."""
import datetime as dt
import hashlib
import hmac
import json
import msvcrt
import os
from pathlib import Path
import subprocess
import sys

from .msp_windows_dpapi import load_protected_key, protect_key
from .offline_inventory_dashboard_r4 import load
from .offline_scheduler_status_r7 import status
from .offline_crypto_observations_r7 import collect_local
from .loopback_tls_observation_r8 import observe_tls
from .offline_inventory_ledger_r3 import Ledger
from .offline_update_admission_r11 import admitted_application
from .offline_inventory_scope import windows_store_scope
from .offline_inventory_windows_r3 import PS_SHA, STORES, read_verified, run_store

def base():
    p=Path(sys.executable).resolve(strict=True)
    if sys.platform!="win32" or not sys.flags.isolated or p.name.lower()!="python.exe" or p.parent.name!="runtime":
        raise PermissionError("packaged interpreter required")
    return p.parent.parent.resolve(strict=True)

def first(root,folder,tls=None):
    ps=root/"collector"/"msp_windows_certificates_v2.ps1"
    script=read_verified(ps,PS_SHA,12000).decode("utf-8-sig")
    folder.mkdir(exist_ok=True,parents=True)
    if folder.resolve(strict=True)!=folder or folder.parent.resolve(strict=True)!=folder.parent:
        raise PermissionError("unexpected state location")
    with (folder/"single-run.lock").open("a+b") as f:
        f.seek(0)
        if not f.read(1):f.write(b"0");f.flush()
        f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        db=folder/"inventory-r3.sqlite3"
        key=folder/"secure-key.dpapi"
        if not db.exists() and not key.exists():
            protect_key(os.urandom(32),key)
            Ledger(db,hmac.digest(load_protected_key(key),b"qryptpath-r3/ledger","sha256"),authorized=True).initialize()
        if not db.is_file() or not key.is_file():raise ValueError("incomplete setup; do not reset")
        if db.resolve().parent!=folder or key.resolve().parent!=folder:raise ValueError("state redirected")
        material=load_protected_key(key)
        ledger=Ledger(db,hmac.digest(material,b"qryptpath-r3/ledger","sha256"),authorized=True)
        scope=windows_store_scope(STORES,key=hmac.digest(material,b"qryptpath-r3/scope","sha256"),provider_sha256=PS_SHA,authorized=True)
        ticket=ledger.begin(scope)
        by={}
        errors=0
        for item in STORES:
            try:
                for row in run_store(script,item):
                    r=by.setdefault(row["sha256"],dict(row,status="parsed",stores=[]))
                    if any(r[k]!=v for k,v in row.items()):raise ValueError("metadata disagreement")
                    r["stores"].append(item)
            except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):errors+=1
        evidence={"rows":list(by.values()),"complete":not errors and bool(by)}
        if evidence["complete"]:evidence["crypto_observations"]=collect_local(authorized=True)
        if evidence["complete"] and tls is not None:evidence["tls_loopback_verified"]=tls
        event=ledger.publish(ticket,{"scope_id":scope,"evidence":evidence})
        print(json.dumps(dict(sequence=event["sequence"],complete=event["complete"],count=len(by),errors=errors)))
        return 0 if event["complete"] else 3

def main():
    try:
        root=base()
        with admitted_application(root):return observe(root)
    except Exception:
        print('{"state":"not_ready"}')
        return 4

def observe(root):
        folder=root.with_name(root.name+"-data")
        if sys.argv[1:]==["--collect"]:return first(root,folder)
        if (len(sys.argv)==4 and sys.argv[1]=="--observe-explicit-loopback-lab"
            and root.parent.name=="QryptPath-Installer-R5-Export-Lab"):
            path=(root.parent/"tls-lab-ca.pem").resolve(strict=True)
            if path.parent!=root.parent:raise ValueError("invalid loopback lab trust path")
            with path.open("rb") as f:trust=f.read(65537)
            if len(trust)>65536 or b"PRIVATE KEY" in trust:raise ValueError("public CA only")
            seen=[observe_tls("127.0.0.1",int(port),trust.decode("ascii"),protocol=ver,authorized=True)
                 for port,ver in zip(sys.argv[2:],("TLSv1.2","TLSv1.3"))]
            if any(row["state"]!="observed" for row in seen):return 4
            return first(root,folder,seen)
        if sys.argv[1:]:return 2
        data=load(folder,dt.datetime.now(dt.timezone.utc))
        details=status(root)
        data["schedule_details"]=details
        data["scheduler"]=dict(state=details["state"].capitalize(),next_utc=details["next_utc"],last_utc=details["last_collection_utc"],last_result=details["exit_code"])
        print(json.dumps(data,ensure_ascii=True,separators=(",",":")))
        return 0
if __name__=="__main__":raise SystemExit(main())
