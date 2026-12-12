"""MSP R2 pilot: TLS transport with explicit roles and a sealed SQLite register."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import stat
import sys
import time
from contextlib import closing

sys.path.insert(0,str(Path(__file__).resolve().parent))
from msp_native_aggregate_r12 import canonical, pin, pin_file, receive, send, tls, debian_count

SCHEMA="qryptpath-msp-aggregate-v2"
AAD=b"QryptPath MSP R2 protected register v1"
CAP=2000000
MAX_AGE=300
ORDER=("windows","debian","reader","other")
PEERS={
   "windows":("lab-a","collector","windows-store"),
   "debian":("lab-a","collector","debian-ca"),
   "reader":("lab-a","reader",None),
   "other":("lab-b","reader",None),
}

def cipher(k):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(k)

def protected_key(path, state_dir):
    if os.name!="posix":raise PermissionError("WSL2 lab server required")
    parent=path.parent
    st=parent.lstat()
    if (parent==state_dir or state_dir in parent.parents or parent.resolve(strict=True)!=parent
        or not stat.S_ISDIR(st.st_mode) or st.st_mode&0o077 or st.st_uid!=os.getuid()):
        raise PermissionError("separate private key directory required")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_size!=32 or st.st_uid!=os.getuid() or st.st_mode&0o077 or st.st_nlink!=1:
            raise PermissionError("invalid key custody")
        raw=f.read(33)
    if len(raw)!=32:raise ValueError("invalid storage key")
    return raw

def seal(s,key):
    raw=canonical(s)
    if len(raw)>CAP:raise ValueError("register capacity")
    n=os.urandom(12)
    return n+cipher(key).encrypt(n,raw,AAD)

def state(c,key):
    rows=c.execute("SELECT body FROM sealed WHERE id=1").fetchall()
    if len(rows)!=1 or not 28<=len(rows[0][0])<=CAP+28:raise ValueError("invalid sealed register")
    b=rows[0][0];d=json.loads(cipher(key).decrypt(b[:12],b[12:],AAD))
    if type(d) is not dict or set(d)!={"version","roster","history"} or d["version"]!=1:raise ValueError("invalid register version")
    return d

def provision(db,folder,key):
    fd=os.open(db,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600);os.close(fd)
    roster={}
    for name in ORDER:
        org,role,scope=PEERS[name]
        who=pin_file(folder/(name+".pem"))
        if who in roster:raise ValueError("duplicate enrolled identity")
        roster[who]=dict(agent=name,org=org,role=role,scope=scope,active=True)
    first={"version":1,"roster":roster,"history":{}}
    with closing(sqlite3.connect(db)) as c,c:
        c.execute("PRAGMA synchronous=FULL")
        c.execute("CREATE TABLE sealed(id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL)")
        c.execute("INSERT INTO sealed VALUES(1,?)",(seal(first,key),))

def report(d,org):
    peers={r["agent"]:r for r in d["roster"].values() if r["org"]==org and r["role"]=="collector"}
    out=[]
    for name,r in sorted(peers.items()):
        attempts=d["history"].get(name,[])
        last=attempts[-1] if attempts else None
        complete=next((a for a in reversed(attempts) if a["status"]=="complete"),None)
        out.append({"agent":name,"active":r["active"],"latest_attempt":last,"latest_complete":complete})
    return {"outcome":"report","machines":out}

def route(db,key,who,data,*,clock=time.time):
    with closing(sqlite3.connect(db.as_uri()+"?mode=rw",uri=True,timeout=2)) as c,c:
        c.execute("PRAGMA synchronous=FULL")
        c.execute("BEGIN IMMEDIATE")
        d=state(c,key);peer=d["roster"].get(who)
        if not peer or peer["active"] is not True:return {"outcome":"refused"}
        if data=={"schema":SCHEMA,"op":"read"}:
            return report(d,peer["org"]) if peer["role"]=="reader" else {"outcome":"refused"}
        if (peer["role"]!="collector" or set(data)!={"schema","op","scope","sequence","observed_at","status","count","groups"}
            or data["schema"]!=SCHEMA or data["op"]!="upload" or data["scope"]!=peer["scope"]
            or type(data["sequence"]) is not int or not 1<=data["sequence"]<=2**31-1):
            return {"outcome":"refused"}
        n,ts,status,count,groups=(data[k] for k in ("sequence","observed_at","status","count","groups"))
        if type(ts) is not int or not -MAX_AGE<=ts-int(clock())<=5:return {"outcome":"stale"}
        if not isinstance(status,str) or status not in ("complete","partial","failed"):return {"outcome":"refused"}
        if status=="complete":
            if type(count) is not int or not 0<=count<=50000 or type(groups) is not dict or len(groups)>16:
                return {"outcome":"refused"}
            allow={"RSA","RSA-PSS","EC","DSA","Ed25519","Ed448","X25519","X448","Other/unknown"}
            if (set(groups)-allow or any(type(v) is not int or not 1<=v<=count for v in groups.values())
               or (groups and sum(groups.values())!=count)):
                return {"outcome":"refused"}
        elif count is not None or groups is not None:return {"outcome":"refused"}
        rows=d["history"].setdefault(peer["agent"],[])
        if n!=(rows[-1]["sequence"] if rows else 0)+1:return {"outcome":"sequence-refused"}
        if rows and ts<rows[-1]["observed_at"]:return {"outcome":"stale"}
        if len(rows)>=4096:return {"outcome":"capacity"}
        rows.append(dict(sequence=n,status=status,count=count,groups=groups,observed_at=ts,
                         received_at=int(clock()),scope=peer["scope"]))
        c.execute("UPDATE sealed SET body=? WHERE id=1",(seal(d,key),))
        return {"outcome":"committed","sequence":n}

def backup(db,dest,key):
    if os.path.lexists(dest):raise ValueError("backup already exists")
    fd=os.open(dest,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600);os.close(fd)
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as src, closing(sqlite3.connect(dest)) as dst:
        state(src,key)
        src.backup(dst)
        state(dst,key)
    # Same key authenticates content, not recency relative to an independent authority.

def server(folder,key,num):
    db=folder/"r2-sealed.sqlite"
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as c:state(c,key)
    context=tls("server",folder,"server")
    with socket.socket() as l:
        l.bind(("127.0.0.1",0));l.listen(8);l.settimeout(55)
        tmp=folder/"r2-ready.pending"
        with tmp.open("x",encoding="ascii") as f:f.write(str(l.getsockname()[1]))
        os.replace(tmp,folder/"r2-ready")
        for _ in range(num):
            raw,_=l.accept()
            with raw:
                raw.settimeout(5)
                try:
                    with context.wrap_socket(raw,server_side=True) as s:
                        result=route(db,key,pin(s),receive(s))
                        send(s,result)
                        print(f"{s.version()} {result['outcome']}",flush=True)
                except (ssl.SSLError,OSError,EOFError,ValueError,PermissionError):
                    print("connection-refused",flush=True)

def request(folder,name,data):
    port=int((folder/"r2-ready").read_text())
    ctx=tls("client",folder,name)
    with socket.create_connection(("127.0.0.1",port),timeout=5) as raw,ctx.wrap_socket(raw,server_hostname="127.0.0.1") as s:
        if pin(s)!=pin_file(folder/"server.pem"):raise PermissionError("server pin")
        send(s,data)
        return dict(receive(s),tls=s.version())

def windows(inventory):
    from qryptpath.offline_inventory_dashboard_r4 import load
    v=load(inventory,dt.datetime.now(dt.timezone.utc))
    groups={}
    for g in v["groups"]:groups[g["algorithm"]]=groups.get(g["algorithm"],0)+g["count"]
    t=dt.datetime.fromisoformat(v["last"])
    if t.utcoffset() is None or sum(groups.values())!=v["unique"]:raise ValueError("unqualified authenticated local projection")
    return int(t.timestamp()),v["unique"],groups

def main():
    p=argparse.ArgumentParser()
    p.add_argument("mode",choices=("provision","serve","client","backup"))
    p.add_argument("folder",type=Path)
    p.add_argument("--key",type=Path)
    p.add_argument("--connections",type=int,default=1)
    p.add_argument("--agent",choices=ORDER)
    p.add_argument("--read",action="store_true")
    p.add_argument("--backup",type=Path)
    p.add_argument("--inventory",type=Path)
    p.add_argument("--sequence",type=int,default=1)
    a=p.parse_args()
    folder=a.folder.resolve(strict=True)
    if a.mode!="client":
        k=protected_key(a.key,folder)
        db=folder/"r2-sealed.sqlite"
        if a.mode=="provision":provision(db,folder,k)
        elif a.mode=="backup":backup(db,a.backup,k)
        else:server(folder,k,a.connections)
        return
    if a.read: row={"schema":SCHEMA,"op":"read"}
    else:
        if a.agent=="windows":ts,n,g=windows(a.inventory)
        elif a.agent=="debian":ts,n,g=int(time.time()),debian_count(),{}
        else:raise PermissionError("reader has no collector")
        row=dict(schema=SCHEMA,op="upload",scope=PEERS[a.agent][2],sequence=a.sequence,
                 observed_at=ts,status="complete",count=n,groups=g)
    print(json.dumps(request(folder,a.agent,row),sort_keys=True))

if __name__=="__main__":main()
