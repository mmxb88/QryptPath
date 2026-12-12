"""Read-only Windows collection into the R3 ledger. No private-key collection."""
import argparse,base64,hashlib,hmac,json,os,re,subprocess,sys,time
from importlib.metadata import version
from pathlib import Path
from statistics import median

from .msp_windows_dpapi import load_protected_key,protect_key
from .offline_inventory_ledger_r3 import Ledger
from .offline_inventory_scope import windows_store_scope

PS_SHA="e25a3fadc92bc228181e9a25be3bc6eb4b1ba0d4b308aa3b1805388d1c1dc584"
STORES=("CurrentUser/CA","CurrentUser/Root","LocalMachine/CA","LocalMachine/Root")
LOCK_SHA="075af8a43ec970ab840526c876e85adc41ac5e8ce8973fb1a014ebfe265b35fe"


def read_verified(p,expected,limit):
    with p.open("rb") as f:b=f.read(limit+1)
    if len(b)>limit or hashlib.sha256(b).hexdigest()!=expected:
        raise ValueError("pinned artifact hash mismatch")
    return b


def run_store(script,store):
    location,name=store.split("/")
    ps=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    # Execute the exact bytes already verified, rather than reopening a mutable file.
    code="& {\n"+script+"\n} -Location "+location+" -Store "+name+" -AuthorizeReadOnly -ExtendedMetadata"
    arg=base64.b64encode(code.encode("utf-16-le")).decode("ascii")
    p=subprocess.run([str(ps),"-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",arg],
                     capture_output=True,timeout=18,creationflags=subprocess.CREATE_NO_WINDOW)
    if p.returncode or len(p.stdout)>5_000_000:
        raise ValueError("store collection failed")
    data=json.loads(p.stdout.decode("ascii"))
    rows=data["rows"]
    if (data.get("schema")!="qryptpath-windows-pki-1" or data.get("location")!=location or
        data.get("store")!=name or not isinstance(rows,list) or
        type(data.get("total")) is not int or len(rows)!=data["total"] or len(rows)>4096):
        raise ValueError("incomplete store response")
    seen=set()
    for row in rows:
        f=row.get("sha256")
        if not isinstance(f,str) or re.fullmatch("[0-9a-f]{64}",f) is None or f in seen:
            raise ValueError("invalid certificate metadata")
        seen.add(f)
    return rows


def main():
    import msvcrt
    p=argparse.ArgumentParser()
    for n in ("directory","interpreter","collector","lock"):
        p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--initialize",action="store_true")
    a=p.parse_args()
    if (not a.authorized or sys.platform!="win32" or sys.prefix==sys.base_prefix or
        Path(sys.executable).resolve()!=a.interpreter.resolve(strict=True)):
        raise PermissionError("exact authorized Windows interpreter required")
    exe_sha=hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
    wheel_lock=read_verified(a.lock,LOCK_SHA,4096).decode("ascii")
    for line in wheel_lock.splitlines():
        n,v=re.fullmatch(r"([a-z]+)==([0-9.]+) --hash=sha256:[a-f0-9]{64}",line).groups()
        if version(n)!=v:raise ValueError("pinned dependency version mismatch")
    if len(wheel_lock.splitlines())!=3:raise ValueError("unexpected dependency list")
    script=read_verified(a.collector,PS_SHA,12000).decode("utf-8-sig")
    folder=a.directory.resolve(strict=True)
    keyfile=folder/"secure-key.dpapi"
    db=folder/"inventory-r3.sqlite3"
    with (folder/"single-run.lock").open("a+b") as gate:
        gate.seek(0)
        if not gate.read(1):
            gate.write(b"0");gate.flush()
        gate.seek(0)
        try:msvcrt.locking(gate.fileno(),msvcrt.LK_NBLCK,1)
        except OSError:
            print('{"status":"overlap_refused"}');return 4
        if a.initialize:
            if db.exists() or keyfile.exists():raise ValueError("refused initialization of existing state")
            protect_key(os.urandom(32),keyfile)
        root=load_protected_key(keyfile)
        def derive(label):
            return hmac.digest(root,b"qryptpath-r3/"+label,"sha256")
        ledger=Ledger(db,derive(b"ledger"),authorized=True)
        if a.initialize:ledger.initialize()
        scope=windows_store_scope(STORES,key=derive(b"scope"),provider_sha256=PS_SHA,authorized=True)
        t=time.perf_counter()
        ticket=ledger.begin(scope)
        by={}
        errors=[]
        for store in STORES:
            try:
                for record in run_store(script,store):
                    digest=record["sha256"]
                    r=by.setdefault(digest,dict(record,status="parsed",stores=[]))
                    if any(r[k]!=v for k,v in record.items()):
                        raise ValueError("inconsistent same-fingerprint metadata")
                    r["stores"].append(store)
            except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
                errors.append(store)
        s={"scope_id":scope,"evidence":{"complete":not errors and bool(by),"rows":list(by.values())}}
        event=ledger.publish(ticket,s)
        event.pop("scope")
        print(json.dumps(dict(event,venv_binary_sha256=exe_sha,lock_sha256=LOCK_SHA,collector_sha256=PS_SHA,
                        elapsed_ms=round((time.perf_counter()-t)*1000,3),certificates=len(by),
                        incomplete_store_count=len(errors),status="recorded")))
        return 0 if event["complete"] else 3


if __name__=="__main__":
    raise SystemExit(main())
