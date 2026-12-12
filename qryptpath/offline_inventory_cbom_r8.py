"""Anonymized CycloneDX 1.6 CBOM from the local authenticated Windows inventory."""
import datetime as dt
import hmac
import json
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from .msp_windows_dpapi import load_protected_key
from .offline_inventory_ledger_r3 import Ledger
from .offline_inventory_portable_r1 import base
from .offline_pq_context_r8 import certificate_assessment

OID=re.compile(r"(?:[0-2][.])(?:\d{1,9}[.])*\d{1,9}\Z",re.ASCII)
FP=re.compile(r"[a-f0-9]{64}\Z",re.ASCII)
SCHEMA="http://cyclonedx.org/schema/bom-1.6.schema.json"
MAX_REPORT_BYTES=512*1024
SIG={ "1.2.840.113549.1.1.5":"RSA with SHA-1","1.2.840.113549.1.1.11":"RSA with SHA-256",
      "1.2.840.113549.1.1.12":"RSA with SHA-384","1.2.840.113549.1.1.13":"RSA with SHA-512",
      "1.2.840.10045.4.3.2":"ECDSA with SHA-256","1.2.840.10045.4.3.3":"ECDSA with SHA-384" }

def prop(k,v):
    return {"name":"qryptpath:"+k,"value":str(v)}

def date(s):
    t=dt.datetime.fromisoformat(s)
    if t.tzinfo is None:raise ValueError("invalid timestamp")
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")

def build_anonymous_cbom(s, *, at=None):
    """Use certificate snapshots, not the packaged software dependency manifest."""
    if type(s.get("head")) is not dict or len(s["head"])!=1:
        raise ValueError("exactly one authenticated inventory scope required")
    value=next(iter(s["head"].values()))
    ev=value["snapshot"]["evidence"]
    if ev.get("complete") is not True:raise ValueError("complete inventory required")
    rows=ev["rows"]
    if not 1<=len(rows)<=4096:raise ValueError("bounded certificate inventory required")
    at=dt.datetime.now(dt.timezone.utc) if at is None else at
    out=[]; algorithms={}
    for index,r in enumerate(rows,1):
        fp=r.get("sha256")
        if type(fp) is not str or not FP.fullmatch(fp) or r.get("status")!="parsed":
            raise ValueError("invalid authenticated certificate record")
        signature,key = r.get("signature_oid"),r.get("public_key_oid")
        if any(type(x) is not str or len(x)>80 or not OID.fullmatch(x) for x in (signature,key)):
            raise ValueError("invalid algorithm OID")
        ar=algorithms.get(signature)
        if ar is None:
            ar=f"signature-{len(algorithms)+1}"
            algorithms[signature]=ar
            out.append({"type":"cryptographic-asset","bom-ref":ar,"name":SIG.get(signature,"Signature OID "+signature),
                "cryptoProperties":{"assetType":"algorithm","oid":signature,"algorithmProperties":{"primitive":"signature"}}})
        before,after=date(r["not_before"]),date(r["not_after"])
        if before>after:raise ValueError("invalid certificate validity")
        props=[prop("source","windows-certificate-store"),prop("public-key-oid",key),
               prop("usage","not-observed"),prop("trust-chain","not-assessed")]
        review=certificate_assessment(r,at)
        props.extend([prop("review-priority",review["priority"]),prop("observed-validity",review["validity"]),
                      prop("classical-review",",".join(review["classical_review"]) or "none-from-collected-fields"),
                      prop("pq-relevance",",".join(review["pq_inventory_indicators"]) or "not-assessed"),
                      prop("automatic-migration","not-authorized")])
        bits=r.get("key_bits")
        if type(bits) is int and 0<bits<=65536:props.append(prop("public-key-bits",bits))
        out.append({"type":"cryptographic-asset","bom-ref":f"certificate-{index}","name":f"Local X.509 certificate #{index}",
                    "cryptoProperties":{"assetType":"certificate","certificateProperties":{"certificateFormat":"X.509",
                         "notValidBefore":before,"notValidAfter":after,"signatureAlgorithmRef":ar}},
                    "properties":props})
    if len({r["sha256"] for r in rows})!=len(rows):raise ValueError("duplicate authenticated certificate")
    tls=ev.get("tls_loopback_verified",[])
    if type(tls) is not list or len(tls)>2:raise ValueError("unexpected TLS observation count")
    for i,row in enumerate(tls,1):
        v=row.get("protocol");suite=row.get("cipher_suite")
        if (row.get("schema")!="qryptpath-loopback-tls-r8" or row.get("state")!="observed"
            or v not in ("TLSv1.2","TLSv1.3") or type(suite) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}",suite)):
            raise ValueError("invalid negotiation record")
        out.append({"type":"cryptographic-asset","bom-ref":f"localhost-negotiation-{i}","name":f"Laboratory TLS observation #{i}",
                    "cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":v.removeprefix("TLSv"),
                                       "cipherSuites":[{"name":suite}]}},
                    "properties":[prop("source","authorized-local-synthetic-service"),prop("usage","handshake-observed-only")]})
    return {"$schema":SCHEMA,"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "metadata":{"tools":{"components":[{"type":"application","name":"QryptPath"}]},
                "properties":[prop("document","infrastructure-cbom-not-software-sbom"),
                              prop("scope","one local Windows inventory"),prop("generation",value["sequence"]),
                              prop("certificate-identifiers","redacted"),prop("scope-usage","not assessed")]},
            "components":out}

def from_directory(folder, *, builder=build_anonymous_cbom):
    root=Path(folder).resolve(strict=True)
    db=(root/"inventory-r3.sqlite3").resolve(strict=True)
    key=(root/"secure-key.dpapi").resolve(strict=True)
    if db.parent!=root or key.parent!=root:raise ValueError("redirected storage")
    material=hmac.digest(load_protected_key(key),b"qryptpath-r3/ledger","sha256")
    reader=Ledger(db,material,authorized=True)
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=1)) as con:
        con.execute("PRAGMA query_only=ON")
        return builder(reader._open(con))

def main():
    if sys.argv[1:]!=["--approved-local-export"]:return 2
    try:
        root=base()
        doc=from_directory(root.with_name(root.name+"-data"))
        raw=json.dumps(doc,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode("ascii")+b"\n"
        if len(raw)>MAX_REPORT_BYTES:raise ValueError("report exceeds cap")
        sys.stdout.buffer.write(raw)
        return 0
    except Exception:
        return 4

if __name__=="__main__":raise SystemExit(main())
