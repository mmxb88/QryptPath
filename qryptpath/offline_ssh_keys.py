"""Explicit public OpenSSH key inventory; no SSH execution or network traffic.

Only bare public-key records, not private keys, authorized_keys options,
known_hosts records or certificates. Metadata does not establish key usage.
"""
import argparse
import base64
import hashlib
import json
import re
from pathlib import Path
from .__main__ import unique_pairs
from .offline_planner import read_selected_file
from .msp_report_publish import publish_report

SCHEMA="qryptpath-ssh-public-keys-1"
LIMIT=1_000_000
MAX_ROWS=1024
TYPES={"ssh-rsa":("RSA",None),"ssh-dss":("DSA",1024),
       "ssh-ed25519":("ED25519",256),"ecdsa-sha2-nistp256":("ECDSA",256),
       "ecdsa-sha2-nistp384":("ECDSA",384),"ecdsa-sha2-nistp521":("ECDSA",521)}

def metadata_row(key_type,blob):
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key,Encoding,PublicFormat
    from cryptography.hazmat.primitives.asymmetric import rsa,dsa,ec,ed25519
    if key_type not in TYPES or not 1<=len(blob)<=16384:raise ValueError("unsupported public key")
    key=load_ssh_public_key(key_type.encode("ascii")+b" "+base64.b64encode(blob))
    canonical=key.public_bytes(Encoding.OpenSSH,PublicFormat.OpenSSH).split()
    if canonical!=[key_type.encode("ascii"),base64.b64encode(blob)]:raise ValueError("noncanonical key")
    algorithm,_=TYPES[key_type]
    if isinstance(key,rsa.RSAPublicKey):actual,bits="RSA",key.key_size
    elif isinstance(key,dsa.DSAPublicKey):actual,bits="DSA",key.key_size
    elif isinstance(key,ec.EllipticCurvePublicKey):actual,bits="ECDSA",key.key_size
    elif isinstance(key,ed25519.Ed25519PublicKey):actual,bits="ED25519",256
    else:raise ValueError("unsupported key")
    if actual!=algorithm:raise ValueError("key type mismatch")
    return validate_row(dict(sha256=hashlib.sha256(blob).hexdigest(),key_type=key_type,algorithm=algorithm,bits=bits))

def validate_row(r):
    if type(r) is not dict or set(r)!={"sha256","key_type","algorithm","bits"}:raise ValueError("invalid key row")
    if type(r["sha256"]) is not str or not re.fullmatch("[0-9a-f]{64}",r["sha256"]):raise ValueError("invalid fingerprint")
    if type(r["key_type"]) is not str or r["key_type"] not in TYPES:raise ValueError("unsupported key type")
    algorithm,bits=TYPES[r["key_type"]]
    n=r["bits"]
    if r["algorithm"]!=algorithm or type(n) is not int or not 512<=n<=16384 and algorithm=="RSA" or (bits is not None and n!=bits):
        raise ValueError("invalid key metadata")
    return dict(r)

def collect_file(path,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit consent required")
    from cryptography.exceptions import UnsupportedAlgorithm
    path=Path(path)
    if path.suffix.lower()!=".pub":raise ValueError("public .pub file required")
    raw=read_selected_file(path,limit=LIMIT)
    if b"PRIVATE KEY" in raw:raise ValueError("private key marker refused")
    rows={}
    count=0
    for line in raw.splitlines():
        if not line.strip():continue
        count+=1
        if count>MAX_ROWS or len(line)>32768:raise ValueError("key limit")
        fields=line.split(None,2)
        if len(fields)<2:raise ValueError("public key record required")
        key_type=fields[0].decode("ascii")
        if key_type not in TYPES:raise ValueError("unsupported public key")
        blob=base64.b64decode(fields[1],validate=True)
        if base64.b64encode(blob)!=fields[1]:raise ValueError("noncanonical key encoding")
        try:r=metadata_row(key_type,blob)
        except UnsupportedAlgorithm as exc:raise ValueError("unsupported public key") from exc
        if r["sha256"] in rows and rows[r["sha256"]]!=r:raise ValueError("inconsistent fingerprint")
        rows[r["sha256"]]=r
    if not rows:raise ValueError("no public key")
    return dict(schema=SCHEMA,total=len(rows),rows=[rows[k] for k in sorted(rows)])

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=LIMIT:raise ValueError("invalid snapshot size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","total","rows"} or d["schema"]!=SCHEMA:raise ValueError("invalid snapshot")
    if type(d["total"]) is not int or not 1<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    rows={}
    for x in d["rows"]:
        r=validate_row(x)
        if r["sha256"] in rows:raise ValueError("duplicate key")
        rows[r["sha256"]]=r
    return dict(schema=SCHEMA,total=len(rows),rows=[rows[k] for k in sorted(rows)],
                source_sha256=hashlib.sha256(raw).hexdigest(),evidence_verified=False,
                usage_verified=False,migration_authorized=False,coverage="selected-public-key-records-only")

def encode(d):
    return (json.dumps(d,sort_keys=True,indent=2)+"\n").encode()

def draft(row):
    r=validate_row(row)
    return dict(id="ssh-"+r["sha256"],role="signature",algorithm=r["algorithm"],duration_months="",
                confidentiality_months="",criticality="",depends_on="",evidence="ssh-"+r["sha256"]+"-key")

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("public_key_file",type=Path)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args(argv)
    try:
        if a.output.suffix.lower()!=".json" or a.output.exists():raise ValueError("new JSON output required")
        raw=encode(collect_file(a.public_key_file,authorized=a.authorized))
        parse_snapshot(raw)
        publish_report(a.output,raw)
        print("Distinct public SSH keys:",parse_snapshot(raw)["total"])
        return 0
    except (OSError,ValueError,TypeError,ImportError,RecursionError):
        print("Collection refused: selected bare public .pub records, consent and new output required.")
        return 2

if __name__=="__main__":raise SystemExit(main())
