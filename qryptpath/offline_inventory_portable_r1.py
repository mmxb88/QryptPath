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
from .offline_inventory_ledger_r3 import Ledger
from .offline_inventory_scope import windows_store_scope
from .offline_inventory_windows_r3 import PS_SHA, STORES, read_verified, run_store

def base():
    p=Path(sys.executable).resolve(strict=True)
    if sys.platform!="win32" or not sys.flags.isolated or p.name.lower()!="python.exe" or p.parent.name!="runtime":
        raise PermissionError("packaged interpreter required")
    return p.parent.parent.resolve(strict=True)

def first(root,folder):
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
        event=ledger.publish(ticket,{"scope_id":scope,"evidence":evidence})
        print(json.dumps(dict(sequence=event["sequence"],complete=event["complete"],count=len(by),errors=errors)))
        return 0 if event["complete"] else 3

def main():
    try:
        root=base()
        folder=root.with_name(root.name+"-data")
        if sys.argv[1:]==["--collect"]:return first(root,folder)
        if sys.argv[1:]:return 2
        data=load(folder,dt.datetime.now(dt.timezone.utc))
        details=status(root)
        data["schedule_details"]=details
        data["scheduler"]=dict(state=details["state"].capitalize(),next_utc=details["next_utc"],last_utc=details["last_collection_utc"],last_result=details["exit_code"])
        print(json.dumps(data,ensure_ascii=True,separators=(",",":")))
        return 0
    except Exception:
        print('{"state":"not_ready"}')
        return 4

if __name__=="__main__":raise SystemExit(main())
