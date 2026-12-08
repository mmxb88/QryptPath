"""Password-protected portable planning project (version 1).

Fixed scrypt parameters, fresh random salt and authenticated AES-256-GCM.
No plaintext fallback, credential recovery, freshness witness, or multi-user
access control. The caller must use a trusted private directory.
"""
import base64
import hashlib
import json
import secrets
from pathlib import Path
from .msp_backup_crypto import encrypt, decrypt
from .msp_pilot import MAX_BYTES, assess
from .__main__ import unique_pairs
from .msp_report_publish import publish_report

MAGIC=b"QPPJ\x01"
SALT_SIZE=16
MAX_PROJECT_BYTES=6_000_000
CONTEXT=b"qryptpath-offline-project-v1"

def _key(password,salt):
    if type(password) is not str or not 16<=len(password)<=1024:
        raise ValueError("project passphrase length")
    encoded=password.encode("utf-8")
    if len(encoded)>4096:raise ValueError("project passphrase length")
    return hashlib.scrypt(encoded,salt=salt,n=2**17,r=8,p=1,dklen=32,maxmem=256*1024*1024)

def _validate(raw,fmt,tenant,horizon,delimiter):
    if type(raw) is not bytes or not 0<len(raw)<=MAX_BYTES:
        raise ValueError("invalid inventory")
    if fmt not in ("csv","json") or delimiter not in (",",";") or (fmt=="json" and (tenant is not None or delimiter!=",")):
        raise ValueError("invalid source format")
    report=assess(raw,fmt,horizon,tenant,csv_delimiter=delimiter)
    if not report["inventory_size"]:raise ValueError("empty inventory refused")
    return report

def seal_project(raw,fmt,tenant,horizon,delimiter,password):
    _validate(raw,fmt,tenant,horizon,delimiter)
    payload=json.dumps(dict(version=1,source=base64.b64encode(raw).decode("ascii"),format=fmt,tenant=tenant,
                            horizon=list(horizon),delimiter=delimiter),sort_keys=True,separators=(",",":")).encode("utf-8")
    salt=secrets.token_bytes(SALT_SIZE)
    key=_key(password,salt)
    header=MAGIC+salt
    result=header+encrypt(payload,key,CONTEXT+header)
    if len(result)>MAX_PROJECT_BYTES:raise ValueError("project size")
    return result

def open_project(envelope,password):
    offset=len(MAGIC)+SALT_SIZE
    if type(envelope) is not bytes or not offset+33<=len(envelope)<=MAX_PROJECT_BYTES or not envelope.startswith(MAGIC):
        raise ValueError("invalid project envelope")
    header=envelope[:offset]
    key=_key(password,header[len(MAGIC):])
    raw_payload=decrypt(envelope[offset:],key,CONTEXT+header)
    doc=json.loads(raw_payload,object_pairs_hook=unique_pairs)
    if type(doc) is not dict or set(doc)!={"version","source","format","tenant","horizon","delimiter"} or type(doc["version"]) is not int or doc["version"]!=1 or type(doc["source"]) is not str:
        raise ValueError("invalid project payload")
    raw=base64.b64decode(doc["source"],validate=True)
    if base64.b64encode(raw).decode("ascii")!=doc["source"]:raise ValueError("invalid source encoding")
    report=_validate(raw,doc["format"],doc["tenant"],doc["horizon"],doc["delimiter"])
    return (raw,doc["format"],doc["tenant"],tuple(doc["horizon"]),doc["delimiter"]),report

def save_project(path,source,password):
    path=Path(path)
    if path.suffix.lower()!=".qpp":raise ValueError("QPP extension required")
    raw,fmt,tenant,horizon,delimiter=source
    publish_report(path,seal_project(raw,fmt,tenant,horizon,delimiter,password))
