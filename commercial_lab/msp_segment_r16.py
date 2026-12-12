"""Offline exact R3 reader and detached segmented candidate. Not the live listener."""
import base64,hashlib,hmac,json,os,sqlite3,time
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from msp_native_aggregate_r12 import canonical
from msp_native_aggregate_r2 import state

DOMAIN=b"qryptpath-msp-segment-r16\x00"
def mac(k,tag,b):return hmac.digest(k,DOMAIN+tag+b"\x00"+b,"sha256")
def key32(k):
    if type(k) is not bytes or len(k)!=32:raise ValueError("independent 32-byte keys")
    return k

def split(document):
    for pin,peer in sorted(document["roster"].items()):
        yield ("agent:"+pin,peer)
    for agent,history in sorted(document["history"].items()):
        for attempt in history:
            seq=attempt["sequence"]
            yield (f"attempt:{agent}:{seq}",{k:v for k,v in attempt.items() if k!="records"})
            for index,row in enumerate(attempt["records"]):
                yield (f"certificate:{agent}:{seq}:{index}",row)

def join(items):
    d={"version":1,"roster":{},"history":{}}
    attempts={}; rows=[]
    for record,v in items:
        kind,*ids=record.split(":")
        if kind=="agent" and len(ids)==1:
            d["roster"][ids[0]]=v
        elif kind=="attempt" and len(ids)==2:
            ident,seq=ids
            if v["sequence"]!=int(seq):raise ValueError("sequence binding")
            attempts[(ident,int(seq))]=dict(v,records=[])
        elif kind=="certificate" and len(ids)==3:
            rows.append((ids[0],int(ids[1]),int(ids[2]),v))
        else:raise ValueError("record type")
    for ident,seq,index,r in sorted(rows,key=lambda v:v[:3]):
        row=attempts[(ident,seq)]["records"]
        if index!=len(row):raise ValueError("omitted certificate row")
        row.append(r)
    for (ident,seq),v in sorted(attempts.items()):
        d["history"].setdefault(ident,[]).append(v)
    return d

def aad(uuid,ix):return DOMAIN+b"row\x00"+uuid+ix
def manifest(k,uuid,rows):
    h=hashlib.sha256()
    for ix,n,b in rows:h.update(ix+n+hashlib.sha256(b).digest())
    return mac(k,b"manifest",uuid+len(rows).to_bytes(8,"big")+h.digest())

def write_detached(path,data,storage,index):
    aes=AESGCM(key32(storage));key32(index)
    if storage==index:raise ValueError("separate storage and index keys required")
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
    uuid=os.urandom(16);rows=[]
    for label,value in split(data):
        ix=mac(index,b"blind-index",label.encode("ascii"));n=os.urandom(12)
        rows.append((ix,n,aes.encrypt(n,canonical([label,value]),aad(uuid,ix))))
    rows.sort(key=lambda row:row[0])
    with closing(sqlite3.connect(path)) as c,c:
        c.execute("PRAGMA synchronous=FULL")
        c.execute("BEGIN IMMEDIATE")
        c.execute("CREATE TABLE sealed(ix BLOB PRIMARY KEY, nonce BLOB NOT NULL, body BLOB NOT NULL) WITHOUT ROWID")
        c.execute("CREATE TABLE meta(id INTEGER PRIMARY KEY CHECK(id=1),uuid BLOB NOT NULL,amount INTEGER NOT NULL,manifest BLOB NOT NULL)")
        c.executemany("INSERT INTO sealed VALUES(?,?,?)",rows)
        c.execute("INSERT INTO meta VALUES(1,?,?,?)",(uuid,len(rows),manifest(storage,uuid,rows)))

def read_detached(path,storage,index):
    aes=AESGCM(key32(storage));key32(index)
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as c,c:
        c.execute("BEGIN")
        uuid,n,tag=c.execute("SELECT uuid,amount,manifest FROM meta WHERE id=1").fetchone()
        rows=c.execute("SELECT ix,nonce,body FROM sealed ORDER BY ix LIMIT 100001").fetchall()
    if len(uuid)!=16 or n!=len(rows) or n>100000 or not hmac.compare_digest(manifest(storage,uuid,rows),tag):
        raise ValueError("incomplete or altered snapshot")
    out=[]
    for ix,nonce,body in rows:
        label,val=json.loads(aes.decrypt(nonce,body,aad(uuid,ix)))
        if not hmac.compare_digest(ix,mac(index,b"blind-index",label.encode("ascii"))):
            raise ValueError("blind index binding")
        out.append((label,val))
    return join(out),uuid.hex()+":"+tag.hex()

def legacy_copy(source,key):
    with closing(sqlite3.connect(source.as_uri()+"?mode=ro",uri=True)) as c,c:
        c.execute("BEGIN")
        return state(c,key32(key))

def org_pseudonym_root(source_key,org):
    return hmac.digest(key32(source_key),b"qryptpath-r3/org-id\x00"+org.encode("ascii"),"sha256")

def cursor(secret,tenant,reader,revision,after,expires):
    message=canonical(dict(tenant=tenant,reader=reader,revision=revision,after=after,expires=expires))
    return base64.urlsafe_b64encode(message+mac(key32(secret),b"cursor",message)).decode("ascii")

def page(certificates,secret,*,tenant,reader,revision,now,token=None,limit=50):
    # Callers must authenticate account and reader generation outside this function.
    if type(limit) is not int or not 1<=limit<=100:raise ValueError("page size")
    after=""
    if token is not None:
        if not isinstance(token,str) or len(token)>2048:raise ValueError("cursor size")
        body=base64.b64decode(token,altchars=b"-_",validate=True);msg=body[:-32]
        if not hmac.compare_digest(mac(key32(secret),b"cursor",msg),body[-32:]):
            raise ValueError("cursor authentication")
        d=json.loads(msg)
        if (d["tenant"],d["reader"],d["revision"])!=(tenant,reader,revision) or not now<d["expires"]:
            raise ValueError("expired or wrong cursor scope")
        after=d["after"]
    ordered=sorted(certificates,key=lambda c:c["bom-ref"])
    ids=[c["bom-ref"] for c in ordered]
    if len(set(ids))!=len(ids):raise ValueError("duplicate component")
    batch=[r for r in ordered if r["bom-ref"]>after][:limit+1]
    next_token=cursor(secret,tenant,reader,revision,batch[limit-1]["bom-ref"],now+60) if len(batch)>limit else None
    return batch[:limit],next_token