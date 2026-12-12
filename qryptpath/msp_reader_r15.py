"""Loopback pilot reader for the WinForms MSP view; never uploads."""
import hashlib,hmac,json,os,re,socket,ssl,struct,sys
from pathlib import Path

LIMIT=512*1024
FAMILIES={"1.2.840.113549.1.1.1":"RSA","1.2.840.113549.1.1.10":"RSA",
          "1.2.840.10045.2.1":"ECC"}
ALIAS=re.compile(r"[a-z0-9-]{1,32}\Z")
def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError("duplicate value")
        out[k]=v
    return out
def exact(s,n):
    data=bytearray()
    while len(data)<n:
        x=s.recv(n-len(data))
        if not x:raise OSError("short response")
        data.extend(x)
    return data
def trusted_file(base,name,limit):
    p=base/name
    if p.is_symlink() or p.resolve(strict=True).parent!=base or not p.is_file() or p.stat().st_size>limit:
        raise PermissionError("reader profile file")
    return p

def receive(base):
    base=base.resolve(strict=True)
    if set(p.name for p in base.iterdir())!={"profile.json","ca.pem","reader.pem","reader.key"}:
        raise PermissionError("reader-only profile expected")
    cfg=json.loads(trusted_file(base,"profile.json",1024).read_bytes(),object_pairs_hook=unique)
    if (set(cfg)!={"port","server_sha256","label"} or type(cfg["port"]) is not int
        or not 1024<=cfg["port"]<=65535 or not re.fullmatch(r"[0-9a-f]{64}",cfg["server_sha256"])
        or not ALIAS.fullmatch(cfg["label"])):raise PermissionError("reader enrollment")
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ctx.maximum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(str(trusted_file(base,"ca.pem",16384)))
    ctx.load_cert_chain(str(trusted_file(base,"reader.pem",16384)),str(trusted_file(base,"reader.key",16384)))
    req=b'{"op":"read","schema":"qryptpath-msp-cbom-v3"}'
    with socket.create_connection(("127.0.0.1",cfg["port"]),timeout=2.0) as tcp:
        with ctx.wrap_socket(tcp,server_hostname="127.0.0.1") as channel:
            if channel.version()!="TLSv1.3" or not hmac.compare_digest(
               hashlib.sha256(channel.getpeercert(binary_form=True)).hexdigest(),cfg["server_sha256"]):
                raise PermissionError("MSP server pin")
            channel.sendall(struct.pack("!I",len(req))+req)
            n=struct.unpack("!I",exact(channel,4))[0]
            if not 1<=n<=LIMIT:raise ValueError("response length")
            body=json.loads(exact(channel,n),object_pairs_hook=unique)
    if body.get("outcome")!="report":raise PermissionError("MSP reader denied")
    return cfg["label"],cfg["server_sha256"],body

def project(label,body):
    doc=body["cbom"]
    if doc["bomFormat"]!="CycloneDX" or doc["specVersion"]!="1.6":raise ValueError("CBOM version")
    machines=body["machines"]
    if type(machines) is not list or len(machines)>256:raise ValueError("agent population")
    names=set()
    for v in machines:
        if (set(v)!={"id","enrolled","latest_status","last_contact","last_complete","observations"}
            or not ALIAS.fullmatch(v["id"]) or type(v["enrolled"]) is not bool or v["id"] in names
            or v["latest_status"] not in (None,"complete","partial","failed")):raise ValueError("agent")
        names.add(v["id"])
    refs=set();rows=[]
    for c in doc["components"]:
        ref=c["bom-ref"]
        if ref in refs:raise ValueError("duplicate CBOM component")
        refs.add(ref)
        if c["cryptoProperties"]["assetType"]!="certificate":continue
        if not re.fullmatch("certificate-[0-9a-f]{64}",ref):raise ValueError("certificate alias")
        props=c["properties"]
        vals={p["name"]:p["value"] for p in props if p["name"]!="qryptpath:observation"}
        sightings=[json.loads(p["value"],object_pairs_hook=unique) for p in props if p["name"]=="qryptpath:observation"]
        hosts=[p["agent"] for p in sightings]
        if not hosts or len(set(hosts))!=len(hosts) or not set(hosts)<=names:raise ValueError("association")
        for q in sightings:
            if q["freshness"] not in ("recent","historical") or type(q["generation"]) is not int:raise ValueError("freshness")
        serial=vals["qryptpath:serial-class"]
        if serial not in ("positive","zero","negative","unknown"):raise ValueError("serial classification")
        sig=c["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]
        if not sig.startswith("signature-") or not re.fullmatch(r"[0-2](?:\.[0-9]{1,10}){1,26}",sig[10:]):
            raise ValueError("signature provenance")
        rows.append(dict(alias=ref[-10:],id=ref[12:],signature=sig[10:],algo=FAMILIES.get(vals["qryptpath:public-key-oid"],"Other"),
            bits=int(vals["qryptpath:public-key-bits"]) if "qryptpath:public-key-bits" in vals else None,
            serial=serial,expired=vals["qryptpath:observed-validity"]=="expired",
            legacy=vals["qryptpath:classic-legacy-signature"]=="true",sightings=sightings))
    if len(rows)!=body["certificate_count"] or sum(len(r["sightings"]) for r in rows)!=body["certificate_observations"]:
        raise ValueError("certificate counters")
    return {"schema":"qryptpath-msp-reader-r15","org":label,"machines":machines,"certificates":rows,"cbom":doc}

def local_project(root):
    from .msp_windows_dpapi import load_protected_key
    from .offline_inventory_cbom_r8 import from_directory, FP
    from .offline_inventory_dashboard_r4 import projection, LEGACY_SIGNATURE
    import datetime as dt
    root=root.resolve(strict=True)
    key=load_protected_key(root/"secure-key.dpapi")
    now=dt.datetime.now(dt.timezone.utc)
    def parse(d):
        info=projection(d,now);h=next(iter(d["head"].values()))
        evidence=h["snapshot"]["evidence"]
        stamp=info["last"]
        observed=dt.datetime.fromisoformat(stamp)
        recent=0<=(now-observed).total_seconds()<=300
        if evidence["complete"] is not True:raise ValueError("incomplete local inventory")
        rows=[]
        for row in evidence["rows"]:
            fp=row["sha256"]
            if not FP.fullmatch(fp) or row["status"]!="parsed":raise ValueError("certificate provenance")
            alias=hmac.digest(key,b"qryptpath-local-pq-r16\x00"+bytes.fromhex(fp),"sha256").hex()
            after=dt.datetime.fromisoformat(row["not_after"])
            if after.tzinfo is None:raise ValueError("validity timestamp")
            rows.append(dict(alias=alias[-10:],id=alias,signature=row["signature_oid"],
                algo=FAMILIES.get(row["public_key_oid"],"Other"),bits=row.get("key_bits"),
                serial=row.get("serial_class","unknown"),expired=after<now,legacy=row["signature_oid"] in LEGACY_SIGNATURE,
                sightings=[dict(agent="local-windows",source="windows-store",observed=stamp,generation=h["sequence"],
                    freshness="recent" if recent else "historical")]))
        return dict(schema="qryptpath-pq-local-r16",org="local",authority="local-dpapi:"+hmac.digest(key,b"qryptpath-r18-reading-authority","sha256").hex(),certificates=rows)
    return from_directory(root,builder=parse)

def main():
    if sys.platform!="win32" or sys.argv[1:] not in (["--read-enrolled-msp"],["--read-local-pq"]):return 2
    try:
        root=Path(sys.executable).resolve(strict=True).parent.parent
        profile=root.with_name(root.name+"-data")/"msp-reader"
        if profile.is_symlink():raise PermissionError("reader profile location")
        if sys.argv[1:]==["--read-local-pq"]:out=local_project(root.with_name(root.name+"-data"))
        else:
            label,authority,body=receive(profile)
            out=dict(project(label,body),authority=authority)
        raw=json.dumps(out,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")
        if len(raw)>768*1024:raise ValueError("bounded local projection")
        sys.stdout.buffer.write(raw)
        return 0
    except Exception:
        return 4

if __name__=="__main__":raise SystemExit(main())