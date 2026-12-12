"""Exact Windows installation actions + transactional slot switch, isolated lab only."""
import ctypes as C
from contextlib import contextmanager
import hashlib
import hmac
import json
import msvcrt
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

ROOT_PIN=Path.home()/"QryptPath-R10-native-20261212"
NAMES=("inventory-r3.sqlite3","secure-key.dpapi")
PINS={
 "R8":(270,"85203305de558f5dcbc458531e747d739081d266b4cf0642c89cf1faa9f1b96b"),
 "R9":(272,"ad6718dc033ddcf32f92b70aae8f4962e9e84ba9c2e3094e5a860027ecd8bddf"),
 "R10":(272,"85cf6871ea01616beafB20942337a68a969a9ddaf15e662424b6064c3b3a1ead".lower()),
}
ARTIFACT_PINS={
 "R8":"7aaad082385e6c648c436653ac99cba163112572dda6e92c828ee61e13a3c798",
 "R9":"59c0c1c09cd45b332c207586af3e68bf79753b91b948d86575510b4fb646e032",
 "R10":"ac4ec758d966240ad1baa661132eb082d515513dc0593157c41faff17bdd84f7",
}
MANIFEST_PINS={
 "R8":"551ebe478e114ef0e7c8e5fdc5065dd62a822850e62e0f1ac962d35410b6b45a",
 "R9":"19bbddceb622e6375bcb46fb2b9158930a72c1382ca603dff2e8d3c88f9305fe",
 "R10":"46dcbe12312093108cf625ee3ec56989efa8e3a775544b2714ea3a3206e05210",
}
AT=r"[0-9a-f]{64}"
MOVE=C.WinDLL("kernel32",use_last_error=True).MoveFileExW
MOVE.argtypes=(C.c_wchar_p,C.c_wchar_p,C.c_uint32); MOVE.restype=C.c_int
from qryptpath.msp_windows_dpapi import load_protected_key

def shape(path, directory):
    s=path.lstat()
    if (path.resolve(strict=True)!=path or s.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or not (stat.S_ISDIR if directory else stat.S_ISREG)(s.st_mode)
        or (not directory and s.st_nlink!=1)):
        raise ValueError("unsafe lab path")
    return s

def root():
    if os.name!="nt":raise OSError("Windows required")
    r=ROOT_PIN
    shape(r,True)
    if r.parent!=Path.home() or read(r/".qryptpath-isolated",64)!=b"no-shortcuts-no-scheduler":
        raise ValueError("lab boundary")
    return r

def read(p,limit):
    if shape(p,False).st_size>limit:raise ValueError("oversize file")
    with p.open("rb") as f:data=f.read(limit+1)
    if len(data)>limit:raise ValueError("oversize file")
    return data

def digest(value):return hashlib.sha256(value).hexdigest()
def wire(value):return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")

def flush_new(p,data):
    with p.open("xb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())

def move(src,dst):
    # No replacement. Exact targets under the marked lab and one NTFS volume.
    if os.path.lexists(dst):raise ValueError("target exists")
    if not MOVE(str(src),str(dst),0x8):raise C.WinError(C.get_last_error())

def manifest(app,release):
    shape(app,True)
    if read(app/".qryptpath-installer-r1",64).decode("ascii")!=PINS[release][1]:
        raise ValueError("installer payload pin")
    raw=read(app/"SHA256SUMS",62000)
    if digest(raw)!=MANIFEST_PINS[release]:raise ValueError("manifest pin")
    lines=raw.decode("ascii").splitlines()
    if len(lines)!=PINS[release][0]:raise ValueError("manifest size")
    expected={".qryptpath-installer-r1","SHA256SUMS"}
    for line in lines:
        sha,sep,name=line.partition("  ")
        if (not sep or not re.fullmatch(AT,sha) or name in expected or len(name)>220
            or any(not re.fullmatch(r"[a-zA-Z0-9_. +@-]+",p) or p.endswith((".", " ")) for p in name.split("/"))):
            raise ValueError("manifest entry")
        f=app.joinpath(*name.split("/"))
        if digest(read(f,16*1024**2))!=sha:raise ValueError("package file changed")
        expected.add(name)
    observed=set()
    for p in app.rglob("*"):
        s=p.lstat()
        shape(p,stat.S_ISDIR(s.st_mode))
        if stat.S_ISREG(s.st_mode):observed.add(p.relative_to(app).as_posix())
    if observed!=expected:raise ValueError("package file set differs")
    return release

def which(app):
    marker=read(app/".qryptpath-installer-r1",64).decode("ascii")
    for name,(_,pin) in PINS.items():
        if marker==pin:return manifest(app,name)
    raise ValueError("app not in allowed releases")

def run(app,*args):
    env={k:v for k,v in os.environ.items() if k.upper() not in ("PYTHONHOME","PYTHONPATH","VIRTUAL_ENV")}
    start=time.perf_counter()
    p=subprocess.run([str(app/"runtime"/"python.exe"),"-I","-B","-m","qryptpath.offline_inventory_portable_r1",*args],
                     cwd=app,env=env,capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
    if p.returncode:raise ValueError("inventory CLI exit "+str(p.returncode))
    return json.loads(p.stdout), round((time.perf_counter()-start)*1000,2)

@contextmanager
def guard(r):
    p=r/"active"/"app-data"/"single-run.lock"
    shape(p,False)
    with p.open("r+b") as f:
        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        try:yield
        finally:f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)

def state_hash(folder):
    return {name:digest(read(folder/name,16*1024**2)) for name in NAMES}

def key(folder):
    return hmac.digest(load_protected_key(folder/NAMES[1]),b"QryptPath R10 lab backup v1","sha256")

def no_sidecars(folder):
    if any(os.path.lexists(folder/(NAMES[0]+ext)) for ext in ("-wal","-shm","-journal")):
        raise ValueError("incomplete SQLite snapshot")

def check_backup(folder,k):
    no_sidecars(folder)
    state=json.loads(read(folder/"receipt.json",3000))
    signature=read(folder/"receipt.mac",32)
    if not hmac.compare_digest(hmac.digest(k,wire(state),"sha256"),signature):
        raise ValueError("authenticated backup receipt mismatch")
    if type(state.get("sequence")) is not int or state.get("files")!=state_hash(folder):
        raise ValueError("authenticated backup content mismatch")
    return state

def backup(r,active,src,tgt):
    data=active.parent/"app-data"
    no_sidecars(data)
    view,_=run(active)
    seq=view["latest_sequence"]
    if type(seq) is not int or seq<1:raise ValueError("no complete generation")
    stem="backup-"+src+"-"+tgt+"-"+str(seq)
    dest=r/stem
    k=key(data)
    if dest.exists():
        known=check_backup(dest,k)
        if known!={"from":src,"to":tgt,"sequence":seq,"files":state_hash(data)}:
            raise ValueError("backup already exists for different inputs")
        return dest,known
    pending=r/(stem+".pending")
    pending.mkdir()
    copied={name:read(data/name,16*1024**2) for name in NAMES}
    for name,blob in copied.items():flush_new(pending/name,blob)
    no_sidecars(data)
    if state_hash(data)!={n:digest(v) for n,v in copied.items()}:raise ValueError("concurrent snapshot mutation")
    value={"from":src,"to":tgt,"sequence":seq,"files":state_hash(pending)}
    flush_new(pending/"receipt.json",wire(value))
    flush_new(pending/"receipt.mac",hmac.digest(k,wire(value),"sha256"))
    move(pending,dest)
    return dest,check_backup(dest,k)

def journal(r,body,k):
    intent=r/"transition.json"
    tmp=r/"transition.pending"
    if os.path.lexists(intent) or os.path.lexists(tmp):raise ValueError("previous transition incomplete")
    flush_new(tmp,wire({"body":body,"mac":hmac.digest(k,wire(body),"sha256").hex()}))
    move(tmp,intent)

def switch(r,target,interrupt="none"):
    active=r/"active"/"app"
    data=active.parent/"app-data"
    stage=r/target/"app"
    with guard(r):
        if any(os.path.lexists(r/x) for x in ("transition.pending","transition.json")):
            raise ValueError("recovery required before switch")
        src=which(active)
        if (src,target) not in (("R8","R9"),("R9","R10")):raise ValueError("no write-enabled downgrade")
        manifest(stage,target)
        prev=r/("previous-"+src)
        if prev.exists():raise ValueError("previous code slot exists")
        b,receipt=backup(r,active,src,target)
        # Run the target's actual reader on a separate copy before any code
        # switch. The target does not see the canonical data until compatible.
        sd=stage.parent/"app-data"
        sd.mkdir(exist_ok=True)
        for name in NAMES:
            item=sd/name;blob=read(b/name,16*1024**2)
            if item.exists():
                if read(item,16*1024**2)!=blob:raise ValueError("target data already exists")
            else:flush_new(item,blob)
        target_view,_=run(stage)
        source_view,_=run(active)
        if (target_view["latest_sequence"]!=receipt["sequence"] or
           target_view["history"]!=source_view["history"] or target_view["unique"]!=source_view["unique"]):
            raise ValueError("target reader cannot interpret authenticated state")
        journal(r,receipt|{"backup":b.name},key(data))
        if interrupt=="prepared":os._exit(91)
        move(active,prev)
        if interrupt=="old-moved":os._exit(92)
        move(stage,active)
        if interrupt=="new-moved":os._exit(93)
    return recover(r)

def recover(r):
    active=r/"active"/"app"
    data=active.parent/"app-data"
    with guard(r):
        if os.path.lexists(r/"transition.pending"):raise ValueError("ambiguous journal")
        intent=r/"transition.json"
        if not intent.exists():return "clean"
        doc=json.loads(read(intent,4096))
        if type(doc) is not dict or set(doc)!={"body","mac"}:raise ValueError("bad journal")
        body=doc["body"];k=key(data)
        if not isinstance(doc["mac"],str) or not hmac.compare_digest(hmac.digest(k,wire(body),"sha256").hex(),doc["mac"]):
            raise ValueError("unauthenticated journal")
        src,tgt=body.get("from"),body.get("to")
        if (src,tgt) not in (("R8","R9"),("R9","R10")):raise ValueError("transition not authorized")
        seq=body["sequence"]
        if type(seq) is not int or seq<=0 or body.get("backup")!="backup-"+src+"-"+tgt+"-"+str(seq):
            raise ValueError("invalid backup path")
        receipt=check_backup(r/body["backup"],k)
        if receipt!={kk:vv for kk,vv in body.items() if kk!="backup"}:raise ValueError("journal and backup differ")
        old=r/("previous-"+src); new=r/tgt/"app"
        # This operation is only code recovery. No backup is ever restored.
        if not active.exists() and old.exists() and new.exists():
            manifest(old,src);manifest(new,tgt);move(old,active)
            decision="aborted"
        elif active.exists() and new.exists() and not old.exists() and which(active)==src:
            manifest(new,tgt)
            decision="aborted"
        elif active.exists() and old.exists() and not new.exists() and which(active)==tgt:
            manifest(old,src)
            decision="committed"
        else:raise ValueError("ambiguous slot arrangement")
        view,_=run(active)
        if view["latest_sequence"]<seq:raise ValueError("generation decreased")
        # Keep the journal as a distinct retired record, with write-through.
        retired=r/("resolved-"+str(time.time_ns())+".json")
        move(intent,retired)
        return decision

if __name__=="__main__":
    r=root()
    if len(sys.argv)==4 and sys.argv[1]=="switch" and sys.argv[2] in ("R9","R10") and sys.argv[3] in ("none","prepared","old-moved","new-moved"):
        print(switch(r,sys.argv[2],sys.argv[3]))
    elif sys.argv[1:]==["recover"]:
        print(recover(r))
    else:raise SystemExit(2)
