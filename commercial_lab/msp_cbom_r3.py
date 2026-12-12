"""R3 local MSP certificate CBOM: narrow projection, bound receipts, separate reader."""
import argparse, base64, collections, datetime as dt, hashlib, hmac, json, os, re
import socket, sqlite3, ssl, stat, struct, sys, time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
sys.path.insert(0,str(Path(__file__).resolve().parent))
from msp_native_aggregate_r12 import canonical, exact, pin, pin_file, tls
from msp_native_aggregate_r2 import provision, protected_key, seal, state

from commercial_lab.local_access import LocalAccess

SCHEMA="qryptpath-msp-cbom-v3"
LEVELS={"aggregate","pseudonymized","detailed"}
LIMIT=512*1024
OID=re.compile(r"[0-2](?:\.[0-9]{1,10}){1,26}\Z",re.ASCII)
HEX=re.compile(r"[0-9a-f]{64}\Z",re.ASCII)
DOMAIN=b"qryptpath-msp-cbom-r3/sealed-certificate-projection/v1"
LEGACY={"1.2.840.113549.1.1.2","1.2.840.113549.1.1.4","1.2.840.113549.1.1.5",
        "1.2.840.10040.4.3","1.2.840.10045.4.1","1.3.14.3.2.29"}

def frame(s,msg=None):
    if msg is not None:
        b=canonical(msg)
        if not 1<=len(b)<=LIMIT:raise ValueError("frame limit")
        s.sendall(struct.pack("!I",len(b))+b); return
    n=struct.unpack("!I",exact(s,4))[0]
    if not 1<=n<=LIMIT:raise ValueError("frame limit")
    b=exact(s,n); value=json.loads(b)
    if type(value) is not dict or canonical(value)!=b:raise ValueError("frame structure")
    return value

def date(value):
    t=dt.datetime.fromisoformat(value)
    if t.tzinfo is None:raise ValueError("timezone required")
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")

def timestamp(value):
    return dt.datetime.fromtimestamp(value,dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=DOMAIN)

def wrap(pub,header,rows):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    public=serialization.load_pem_public_key(pub)
    if not isinstance(public,rsa.RSAPublicKey) or public.key_size!=3072:raise ValueError("RSA transport profile")
    k=os.urandom(32); n=os.urandom(12)
    sealed=n+AESGCM(k).encrypt(n,canonical(rows),DOMAIN+canonical(header))
    return dict(header, wrapped=base64.b64encode(public.encrypt(k,oaep())).decode("ascii"),
                body=base64.b64encode(sealed).decode("ascii"))

def unwrap(prv,wire):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    header={k:v for k,v in wire.items() if k not in {"body","wrapped"}}
    wrapped=base64.b64decode(wire["wrapped"],validate=True)
    b=base64.b64decode(wire["body"],validate=True)
    if len(wrapped)!=384 or not 28<=len(b)<=LIMIT:raise ValueError("sealed projection size")
    k=prv.decrypt(wrapped,oaep())
    raw=AESGCM(k).decrypt(b[:12],b[12:],DOMAIN+canonical(header))
    rows=json.loads(raw)
    if type(rows) is not list or len(rows)>2048 or canonical(rows)!=raw:raise ValueError("row limits")
    return rows

def valid_row(r):
    return (type(r) is dict and set(r)=={"fp","key","sig","bits","before","after","serial"}
            and type(r["fp"]) is str and HEX.fullmatch(r["fp"])
            and all(type(r[k]) is str and OID.fullmatch(r[k]) for k in ("key","sig"))
            and (r["bits"] is None or type(r["bits"]) is int and 1<=r["bits"]<=65536)
            and all(type(r[k]) is str and date(r[k])==r[k] for k in ("before","after"))
            and r["before"]<=r["after"] and r["serial"] in ("positive","zero","negative","unknown"))

def project_windows(inventory):
    from qryptpath.offline_inventory_cbom_r8 import from_directory
    def project(d):
        if len(d["head"])!=1:raise ValueError("inventory scope")
        h=next(iter(d["head"].values()))
        snap=h["snapshot"]; ev=snap["evidence"]
        if ev["complete"] is not True:raise ValueError("incomplete authenticated source")
        rows=[]
        for r in ev["rows"]:
            if r["status"]!="parsed": raise ValueError("incomplete authenticated observation")
            rows.append(dict(fp=r["sha256"],key=r["public_key_oid"],sig=r["signature_oid"],
                bits=r.get("key_bits"),before=date(r["not_before"]),after=date(r["not_after"]),
                serial=r.get("serial_class","unknown")))
        # R4 authenticated projection identifies the actual recorded timestamp.
        from qryptpath.offline_inventory_dashboard_r4 import projection
        when=projection(d,dt.datetime.now(dt.timezone.utc))["last"]
        return int(dt.datetime.fromisoformat(when).timestamp()),h["sequence"],rows
    return from_directory(inventory,builder=project)

def project_debian():
    import warnings
    from cryptography.utils import CryptographyDeprecationWarning
    bundle=Path("/etc/ssl/certs/ca-certificates.crt").read_bytes()
    certs=re.findall(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",bundle,re.S)
    rows={}
    with warnings.catch_warnings(record=True):
        # Row serial status is preserved; certificate or metadata errors are not suppressed.
        warnings.simplefilter("always",CryptographyDeprecationWarning)
        for pem in certs:
            cert=x509.load_pem_x509_certificate(pem)
            fp=cert.fingerprint(hashes.SHA256()).hex()
            serial=cert.serial_number
            rows[fp]=dict(fp=fp,key=cert.public_key_algorithm_oid.dotted_string,
                sig=cert.signature_algorithm_oid.dotted_string,bits=getattr(cert.public_key(),"key_size",None),
                before=date(cert.not_valid_before_utc.isoformat()),after=date(cert.not_valid_after_utc.isoformat()),
                serial="zero" if serial==0 else "negative" if serial<0 else "positive")
    if not rows:raise ValueError("no public CA observations")
    return int(time.time()),1,list(rows.values())

def prop(name,value):
    return {"name":"qryptpath:"+name,"value":str(value)}

def consolidated(d,org,now):
    peers=sorted((r for r in d["roster"].values() if r["org"]==org and r["role"]=="collector"),
                 key=lambda r:r["agent"])
    groups={}; machines=[]; attempts=0
    for p in peers:
        name=p["agent"]
        hist=d["history"].get(name,[])
        last=hist[-1] if hist else None
        complete=next((a for a in reversed(hist) if a["status"]=="complete"),None)
        machines.append(dict(id=name,enrolled=p["active"],latest_status=last["status"] if last else None,
            last_contact=timestamp(last["received_at"]) if last else None,
            last_complete=timestamp(complete["observed_at"]) if complete else None,
            observations=complete["count"] if complete else None))
        if not complete or complete["level"]!="pseudonymized":continue
        observed=complete["observed_at"]; fresh="recent" if 0<=now-observed<=300 else "historical"
        for row in complete["records"]:
            identity=row["id"]
            metadata={k:v for k,v in row.items() if k!="id"}
            old,sources=groups.setdefault(identity,(metadata,[]))
            for k in ("key","sig","before","after"):
                if old[k]!=metadata[k]:raise ValueError("inconsistent certificate metadata")
            for k,missing in (("bits",None),("serial","unknown")):
                if old[k]==missing:old[k]=metadata[k]
                elif metadata[k]!=missing and old[k]!=metadata[k]:
                    raise ValueError("contradictory certificate metadata")
            sources.append(dict(agent=name,source=complete["scope"],observed=timestamp(observed),
                                generation=complete["local_generation"],freshness=fresh,
                                serial=metadata["serial"],key_bits=metadata["bits"]))
            attempts+=1
    components=[]; signatures=set()
    for ref,(row,sources) in sorted(groups.items()):
        sig="signature-"+row["sig"]
        if sig not in signatures:
            signatures.add(sig)
            components.append({"type":"cryptographic-asset","bom-ref":sig,"name":"Signature OID "+row["sig"],
                "cryptoProperties":{"assetType":"algorithm","oid":row["sig"],"algorithmProperties":{"primitive":"signature"}}})
        ps=[prop("public-key-oid",row["key"]),prop("usage","not-observed"),prop("serial-class",row["serial"]),
            prop("classic-legacy-signature",str(row["sig"] in LEGACY).lower()),
            prop("observed-validity","expired" if row["after"]<timestamp(now) else
                 "not-yet-valid" if row["before"]>timestamp(now) else "within-validity-period")]
        if row["bits"] is not None:ps.append(prop("public-key-bits",row["bits"]))
        for source in sources: ps.append(prop("observation",canonical(source).decode("ascii")))
        components.append({"type":"cryptographic-asset","bom-ref":"certificate-"+ref,"name":"Pseudonymized X.509 certificate",
            "cryptoProperties":{"assetType":"certificate","certificateProperties":{"certificateFormat":"X.509",
            "notValidBefore":row["before"],"notValidAfter":row["after"],"signatureAlgorithmRef":sig}},
            "properties":ps})
    return {"outcome":"report","certificate_count":len(groups),"certificate_observations":attempts,"machines":machines,
            "cbom":{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                  "metadata":{"timestamp":timestamp(now),"tools":{"components":[{"type":"application","name":"QryptPath"}]},
                  "properties":[prop("scope","organization-certificate-inventory"),prop("privacy","pseudonymized"),
                                prop("usage","not-observed"),prop("missing-categories","ssh,tls,dependencies")]},
                  "components":components}}

def _msp_allowed(access, org):
    if type(access) is not LocalAccess:
        return False
    decision = access.check(authenticated_tenant=org, service="fleet-supervision")
    return decision.get("allowed") is True and decision.get("tier") == "msp"


def dispatch(db,key,prv,who,data,*,access,clock=time.time):
    read=data==dict(schema=SCHEMA,op="read")
    with closing(sqlite3.connect(db.as_uri()+"?mode=rw",uri=True,timeout=3)) as c,c:
        c.execute("PRAGMA synchronous=FULL")
        if not read:c.execute("BEGIN IMMEDIATE")
        d=state(c,key); peer=d["roster"].get(who)
        if not peer or peer["active"] is not True:return {"outcome":"refused"}
        org=peer["org"]  # tenant originates in the authenticated roster, never the frame
        if read:
            if not _msp_allowed(access,org) or peer["role"]!="reader":return {"outcome":"refused"}
            response=consolidated(d,org,int(clock()))
            return response if _msp_allowed(access,org) else {"outcome":"refused"}
        if type(access) is not LocalAccess:return {"outcome":"refused"}
        authorization=access.in_commit(c,authenticated_tenant=org,service="fleet-supervision")
        epoch=authorization.get("generation")
        if (authorization.get("allowed") is not True or authorization.get("tier")!="msp"
                or type(epoch) is not int or epoch<1):return {"outcome":"refused"}
        def still_admitted():
            current=access.in_commit(c,authenticated_tenant=org,service="fleet-supervision")
            return current.get("allowed") is True and current.get("generation")==epoch
        if peer["role"]!="collector" or data.get("schema")!=SCHEMA:return {"outcome":"refused"}
        hist=d["history"].get(peer["agent"],[])
        if (set(data)=={"schema","op","sequence","receipt"} and data["op"]=="status"
            and type(data["sequence"]) is int and type(data["receipt"]) is str and HEX.fullmatch(data["receipt"])):
            old=next((v for v in hist if v["sequence"]==data["sequence"]),None)
            if not still_admitted():return {"outcome":"refused"}
            return {"outcome":"committed","sequence":old["sequence"]} if old and hmac.compare_digest(old["receipt"],data["receipt"]) else {"outcome":"unknown"}
        header={"schema","op","scope","sequence","observed_at","status","level","local_generation"}
        if not header<=set(data) or data["op"]!="upload" or data["scope"]!=peer["scope"]:return {"outcome":"refused"}
        seq,obs,status,level,generation=(data[x] for x in ("sequence","observed_at","status","level","local_generation"))
        if (type(seq) is not int or not 1<=seq<2**31
            or type(obs) is not int or not -300<=obs-int(clock())<=5
            or type(generation) is not int or not 1<=generation<2**63 or
            not isinstance(level,str) or level not in LEVELS or level=="detailed" or
            status not in ("complete","partial","failed")):return {"outcome":"refused"}
        if seq!=(hist[-1]["sequence"] if hist else 0)+1:return {"outcome":"sequence-refused"}
        if hist and (obs<hist[-1]["observed_at"] or generation<hist[-1]["local_generation"]):
            return {"outcome":"stale"}
        if len(hist)>=4096:return {"outcome":"capacity"}
        records=[]; count=None
        if status!="complete":
            if set(data)!=header:return {"outcome":"refused"}
        elif level=="aggregate":
            if set(data)!=header|{"count"} or type(data["count"]) is not int or not 0<=data["count"]<=50000:
                return {"outcome":"refused"}
            count=data["count"]
        else:
            if set(data)!=header|{"body","wrapped"}:return {"outcome":"refused"}
            rows=unwrap(prv,data)
            if any(not valid_row(row) for row in rows) or len({v["fp"] for v in rows})!=len(rows):
                return {"outcome":"refused"}
            orgkey=hmac.digest(key,b"qryptpath-r3/org-id\x00"+peer["org"].encode("ascii"),"sha256")
            records=[dict({k:v for k,v in row.items() if k!="fp"},
                     id=hmac.digest(orgkey,b"x509-der-sha256\x00"+bytes.fromhex(row["fp"]),"sha256").hex()) for row in rows]
            count=len(records)
        receipt=hashlib.sha256(canonical(data)).hexdigest()
        d["history"][peer["agent"]]=hist+[dict(sequence=seq,observed_at=obs,status=status,level=level,
            local_generation=generation,scope=peer["scope"],received_at=int(clock()),records=records,count=count,receipt=receipt)]
        body=seal(d,key)
        if not still_admitted():return {"outcome":"refused"}
        c.execute("UPDATE sealed SET body=? WHERE id=1",(body,))
        return {"outcome":"committed","sequence":seq}

def endpoint(db,key,prv,pki,marker,number,*,access):
    from threading import BoundedSemaphore
    if type(access) is not LocalAccess:
        raise ValueError("trusted commercial composition required")
    access.prepare_colocated(db)
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as c:state(c,key)
    cx=tls("server",pki,"server")
    slots=BoundedSemaphore(8)
    def handle(raw):
        try:
            with raw:
                raw.settimeout(4)
                with cx.wrap_socket(raw,server_side=True) as s:
                    try:
                        result=dispatch(db,key,prv,pin(s),frame(s),access=access)
                    except (InvalidTag,sqlite3.Error):
                        result={"outcome":"registry-unavailable"}
                    except (ValueError,TypeError,KeyError,OverflowError):
                        result={"outcome":"refused"}
                    frame(s,result); print(result["outcome"],flush=True)
        except (OSError,EOFError,PermissionError):
            print("client-closed",flush=True)
        finally:slots.release()
    with socket.socket() as listener, ThreadPoolExecutor(max_workers=4) as workers:
        listener.bind(("127.0.0.1",0));listener.listen(8);listener.settimeout(55)
        with marker.open("x",encoding="ascii") as f:f.write(str(listener.getsockname()[1]))
        for _ in range(number):
            raw,_=listener.accept()
            if not slots.acquire(blocking=False):raw.close();continue
            workers.submit(handle,raw)

def client(pki,name,port,data):
    cx=tls("client",pki,name)
    with socket.create_connection(("127.0.0.1",port),timeout=5) as raw, cx.wrap_socket(raw,server_hostname="127.0.0.1") as s:
        if pin(s)!=pin_file(pki/"server.pem"):raise PermissionError("server pin")
        frame(s,data)
        return dict(frame(s),tls=s.version())

def private_ingest(path,state_dir):
    base=path.parent
    meta=base.lstat()
    if (not base.is_absolute() or base.resolve(strict=True)!=base or not stat.S_ISDIR(meta.st_mode)
        or meta.st_uid!=os.getuid() or meta.st_mode&0o077 or base==state_dir or state_dir in base.parents):
        raise PermissionError("isolated ingest key custody")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        disk=os.fstat(stream.fileno())
        if (not stat.S_ISREG(disk.st_mode) or disk.st_uid!=os.getuid() or disk.st_mode&0o077
            or disk.st_nlink!=1 or not 1000<=disk.st_size<=4096):
            raise PermissionError("invalid ingest key custody")
        raw=stream.read(4097)
    if len(raw)!=disk.st_size:raise ValueError("unstable ingest key")
    private=serialization.load_pem_private_key(raw,password=None)
    if not isinstance(private,rsa.RSAPrivateKey) or private.key_size!=3072:raise ValueError("ingest profile")
    return private

def main():
    p=argparse.ArgumentParser();p.add_argument("mode",choices=("provision","serve","windows","debian","reader","other","read-denial","reader-denial"))
    p.add_argument("pki",type=Path);p.add_argument("state",type=Path);p.add_argument("--key",type=Path)
    p.add_argument("--ingest-key",type=Path);p.add_argument("--inventory",type=Path)
    p.add_argument("--port",type=int);p.add_argument("--connections",type=int,default=1)
    a=p.parse_args()
    if a.mode=="serve":
        p.error("serve requires a trusted in-process commercial composition")
    if a.mode=="provision":
        key=protected_key(a.key,a.state)
        provision(a.state/"r3-sealed.sqlite",a.pki,key)
        return
    if a.mode in {"windows","debian"}:
        begin=time.monotonic_ns()
        stamp,generation,rows=project_windows(a.inventory) if a.mode=="windows" else project_debian()
        projected=time.monotonic_ns()
        header=dict(schema=SCHEMA,op="upload",scope="windows-store" if a.mode=="windows" else "debian-ca",
           sequence=1,observed_at=stamp,status="complete",level="pseudonymized",local_generation=generation)
        wire=wrap((a.pki/"ingest.pub").read_bytes(),header,rows)
        ready=time.monotonic_ns()
        response=client(a.pki,a.mode,a.port,wire)
        end=time.monotonic_ns()
        assert response["outcome"]=="committed"
        receipt=hashlib.sha256(canonical(wire)).hexdigest()
        status=client(a.pki,a.mode,a.port,dict(schema=SCHEMA,op="status",sequence=1,receipt=receipt))
        assert status["outcome"]=="committed"
        result=dict(response,rows=len(rows),sealed_bytes=len(canonical(wire)),projection_ms=(projected-begin)/1e6,
                    seal_ms=(ready-projected)/1e6,request_ms=(end-ready)/1e6,status_confirmed=True)
    elif a.mode=="reader-denial":
        result=client(a.pki,"reader",a.port,dict(schema=SCHEMA,op="upload"))
    else:
        result=client(a.pki,"windows" if a.mode=="read-denial" else a.mode,a.port,dict(schema=SCHEMA,op="read"))
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":main()