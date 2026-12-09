"""Authenticated recurring inventory checkpoint; explicitly selected baseline.

Binds the exact normalized collection manifest and reference time to a
validated register. No freshness witness, automatic latest selection, rollback
protection, or persisted passphrase. Use a trusted private directory.
"""
import hashlib
import json
import secrets
from datetime import datetime,timezone
from pathlib import Path
from .offline_project import _key,SALT_SIZE
from .msp_backup_crypto import encrypt,decrypt
from .offline_collection import parse_manifest
from .offline_observation_register import ObservationRegister,encode
from .msp_report_publish import publish_report
from .offline_planner import read_selected_file
from .__main__ import unique_pairs

MAGIC=b"QPCP\x01"
CONTEXT=b"qryptpath-periodic-checkpoint-v1"
LIMIT=6_000_000

def scope(raw):
    d=parse_manifest(raw)
    return d,hashlib.sha256(encode(d)).hexdigest()

def save_checkpoint(path,raw,register,as_of,password):
    d,digest=scope(raw)
    if not isinstance(register,ObservationRegister) or register.tenant!=d["tenant"]:
        raise ValueError("checkpoint tenant mismatch")
    if any(r["machine"]!=d["machine"] for r in register.snapshot()["rows"]):
        raise ValueError("checkpoint machine mismatch")
    if not isinstance(as_of,datetime) or as_of.tzinfo is None or as_of.utcoffset() is None:
        raise ValueError("timezone-aware checkpoint required")
    path=Path(path)
    if path.suffix.lower()!=".qpc":raise ValueError("QPC required")
    payload=encode(dict(version=1,scope_sha256=digest,as_of=as_of.astimezone(timezone.utc).isoformat(),
                        register=json.loads(register.serialize())))
    salt=secrets.token_bytes(SALT_SIZE)
    header=MAGIC+salt
    envelope=header+encrypt(payload,_key(password,salt),CONTEXT+header+digest.encode("ascii"))
    if len(envelope)>LIMIT:raise ValueError("checkpoint size")
    publish_report(path,envelope)

def load_checkpoint(path,raw,password,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit baseline consent required")
    d,digest=scope(raw)
    path=Path(path)
    if path.suffix.lower()!=".qpc":raise ValueError("QPC required")
    blob=read_selected_file(path,limit=LIMIT)
    offset=len(MAGIC)+SALT_SIZE
    if not blob.startswith(MAGIC) or len(blob)<=offset:raise ValueError("invalid checkpoint")
    header=blob[:offset]
    payload=decrypt(blob[offset:],_key(password,header[len(MAGIC):]),CONTEXT+header+digest.encode("ascii"))
    doc=json.loads(payload,object_pairs_hook=unique_pairs)
    if type(doc) is not dict or set(doc)!={"version","scope_sha256","as_of","register"} or type(doc["version"]) is not int or doc["version"]!=1 or doc["scope_sha256"]!=digest or type(doc["as_of"]) is not str:
        raise ValueError("invalid checkpoint metadata")
    as_of=datetime.fromisoformat(doc["as_of"])
    if as_of.tzinfo is None or as_of.utcoffset() is None or as_of>datetime.now(timezone.utc):
        raise ValueError("invalid checkpoint reference time")
    reg=ObservationRegister.restore(encode(doc["register"]),d["tenant"],authorized=True)
    if any(r["machine"]!=d["machine"] for r in reg.snapshot()["rows"]):
        reg.clear()
        raise ValueError("checkpoint machine mismatch")
    return reg,as_of
