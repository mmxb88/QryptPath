"""One-host two-environment R12 pilot: local TLS1.3, pin-bound aggregate ingestion."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import struct
import sys
from contextlib import closing
from datetime import datetime,timezone

LIMIT=4096
SCHEMA="qryptpath-msp-aggregate-v1"
def canonical(d):
    return json.dumps(d,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")

def exact(s,n):
    data=bytearray()
    while len(data)<n:
        chunk=s.recv(n-len(data))
        if not chunk:raise EOFError("truncated message")
        data.extend(chunk)
    return bytes(data)

def receive(s):
    count=struct.unpack("!I",exact(s,4))[0]
    if not 1<=count<=LIMIT:raise ValueError("frame size")
    raw=exact(s,count)
    obj=json.loads(raw)
    if type(obj) is not dict or canonical(obj)!=raw:raise ValueError("noncanonical frame")
    return obj

def send(s,obj):
    raw=canonical(obj)
    if len(raw)>LIMIT:raise ValueError("oversize response")
    s.sendall(struct.pack("!I",len(raw))+raw)

def tls(role,folder,name):
    server=role=="server"
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version=c.maximum_version=ssl.TLSVersion.TLSv1_3
    c.verify_mode=ssl.CERT_REQUIRED
    c.load_verify_locations(cafile=str(folder/"ca.pem"))
    c.load_cert_chain(str(folder/(name+".pem")),str(folder/(name+".key")))
    c.options|=ssl.OP_NO_TICKET
    if server:c.num_tickets=0
    return c

def pin(s):
    data=s.getpeercert(binary_form=True)
    if not data:raise PermissionError("peer certificate required")
    return hashlib.sha256(data).hexdigest()

def pin_file(p):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(p.read_text(encoding="ascii"))).hexdigest()

def provision(db,folder):
    if db.exists():raise ValueError("fresh laboratory registry only")
    with closing(sqlite3.connect(db)) as c,c:
        c.execute("PRAGMA synchronous=FULL")
        c.execute("CREATE TABLE roster (pin TEXT PRIMARY KEY, org TEXT NOT NULL, machine TEXT NOT NULL UNIQUE, scope TEXT NOT NULL, active INTEGER NOT NULL)")
        c.execute("CREATE TABLE reports (org TEXT, machine TEXT, seq INTEGER, scope TEXT, n INTEGER, receipt_utc TEXT, PRIMARY KEY(org,machine,seq))")
        for name,org,scope in (("windows","lab-a","windows-store"),("debian","lab-a","debian-ca"),("other","lab-b","debian-ca")):
            c.execute("INSERT INTO roster VALUES(?,?,?,?,1)",(pin_file(folder/(name+".pem")),org,name,scope))

def route(db,who,data):
    with closing(sqlite3.connect(db,timeout=2)) as c,c:
        c.execute("PRAGMA synchronous=FULL");c.execute("BEGIN IMMEDIATE")
        found=c.execute("SELECT org,machine,scope,active FROM roster WHERE pin=?",(who,)).fetchone()
        if not found or not found[3]:return {"outcome":"refused"}
        org,machine,scope,_=found
        if data=={"schema":SCHEMA,"op":"read"}:
            rows=c.execute("SELECT machine,max(seq),n FROM reports WHERE org=? GROUP BY machine ORDER BY machine",(org,)).fetchall()
            return {"outcome":"report","machines":[{"agent":r[0],"sequence":r[1],"count":r[2]} for r in rows]}
        if (set(data)!={"schema","op","scope","sequence","complete","count"} or data["schema"]!=SCHEMA or
          data["op"]!="upload" or data["scope"]!=scope or type(data["sequence"]) is not int or not 1<=data["sequence"]<=1000000
          or type(data["count"]) is not int or not 1<=data["count"]<=50000 or data["complete"] is not True):
            return {"outcome":"refused"}
        n=data["sequence"]; count=data["count"]
        previous=c.execute("SELECT max(seq) FROM reports WHERE org=? AND machine=?",(org,machine)).fetchone()[0]
        if n!=(previous or 0)+1:return {"outcome":"sequence-refused"}
        now=datetime.now(timezone.utc).isoformat()
        c.execute("INSERT INTO reports VALUES(?,?,?,?,?,?)",(org,machine,n,scope,count,now))
        return {"outcome":"committed","sequence":n}

def server(folder,num):
    db=folder/"aggregate.sqlite"
    if not db.exists():provision(db,folder)
    context=tls("server",folder,"server")
    with socket.socket() as l:
        l.bind(("127.0.0.1",0));l.listen(4);l.settimeout(45)
        (folder/"ready").write_text(str(l.getsockname()[1]),encoding="ascii")
        for _ in range(num):
            raw,_=l.accept()
            with raw:
                raw.settimeout(5)
                try:
                    with context.wrap_socket(raw,server_side=True) as s:
                        result=route(db,pin(s),receive(s))
                        send(s,result)
                        print(f"{s.version()} {result['outcome']}",flush=True)
                except (ssl.SSLError,OSError,EOFError,ValueError,PermissionError):
                    print("connection-refused",flush=True)

def request(folder,name,port,data):
    ctx=tls("client",folder,name)
    with socket.create_connection(("127.0.0.1",port),timeout=5) as raw:
        with ctx.wrap_socket(raw,server_hostname="127.0.0.1") as s:
            if pin(s)!=pin_file(folder/"server.pem"):raise PermissionError("server pin")
            send(s,data)
            result=receive(s)
            return dict(result,tls=s.version())

def debian_count():
    path=Path("/etc/ssl/certs/ca-certificates.crt")
    raw=path.read_text(encoding="ascii")
    certs=re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",raw,re.S)
    identities={hashlib.sha256(ssl.PEM_cert_to_DER_cert(x)).digest() for x in certs}
    if not identities:raise ValueError("empty public CA bundle")
    return len(identities)

if __name__=="__main__":
    folder=Path(sys.argv[2])
    if sys.argv[1]=="serve":server(folder,int(sys.argv[3]))
    else:
        name,op=sys.argv[3:5];port=int((folder/"ready").read_text())
        row={"schema":SCHEMA,"op":op}
        if op=="upload":
            scope="windows-store" if name=="windows" else "debian-ca"
            n=int(sys.argv[5])
            count=int(sys.argv[6]) if name=="windows" else debian_count()
            row|=dict(scope=scope,sequence=n,count=count,complete=True)
        print(json.dumps(request(folder,name,port,row),sort_keys=True))
