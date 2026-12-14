"""Stage a new, separately keyed SQLCipher generation; never activate it.

POSIX lab only. Input must be a closed, standalone copy with exclusive
custody, never the active index. Windows DPAPI/NTFS admission is separate.
"""
from contextlib import closing
from dataclasses import dataclass, asdict
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import tempfile

MAX_BYTES=128*1024**2
SCOPE=re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
DIGEST=re.compile(r"[0-9a-f]{64}\Z")
TABLES=("meta","observation","provenance","source","imported")
LOOKUP_SQL="CREATE INDEX locate_index_machine ON observation(fleet,machine,oid)"

def _raw(key):
    if type(key) is not bytes or len(key)!=32:
        raise ValueError("32-byte raw SQLCipher key required")
    return "x'"+key.hex()+"'"

def _ordinary(p):
    sz=p.lstat()
    if (not stat.S_ISREG(sz.st_mode) or sz.st_uid!=os.getuid() or sz.st_mode&0o077
        or sz.st_nlink!=1 or not 0<sz.st_size<=MAX_BYTES):
        raise ValueError("bounded, private standalone database required")
    for suffix in ("-wal","-shm","-journal"):
        if os.path.lexists(str(p)+suffix):
            raise ValueError("unexpected database sidecar")
    return sz

def _dir(p):
    st=p.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:
        raise PermissionError("private, ordinary workspace required")
    if p.resolve()!=p:
        raise PermissionError("workspace must not resolve through symbolic links")

def _digest(path):
    with path.open("rb") as f:
        if f.read(16)==b"SQLite format 3\0":
            raise ValueError("plaintext database refused")
        f.seek(0)
        return hashlib.file_digest(f,"sha256").hexdigest()

def _record_value(v):
    if isinstance(v,bytes):
        return {"blob":v.hex()}
    if v is None or type(v) in (int,str):
        return v
    raise ValueError("unexpected value type")

def _rows_hash(db):
    h=hashlib.sha256(b"QryptPath-Consol03-rows-v1\x00")
    table_list=[r[0] for r in db.execute("SELECT name FROM main.sqlite_schema WHERE type='table' ORDER BY name")]
    if set(TABLES)-set(table_list):
        raise ValueError("missing candidate tables")
    for name in table_list:
        if not re.fullmatch(r"[a-z_][a-z_0-9]{0,62}",name) or name.startswith("sqlite_"):
            raise ValueError("unexpected SQL table name")
        info=db.execute(f"PRAGMA main.table_info({name})").fetchall()
        order=",".join(str(i) for i in range(1,len(info)+1))
        h.update(json.dumps([name,info],ensure_ascii=True,separators=(",",":")).encode()+b"\n")
        for row in db.execute(f"SELECT * FROM main.{name} ORDER BY {order}"):
            h.update(json.dumps([_record_value(v) for v in row],ensure_ascii=True,separators=(",",":")).encode()+b"\n")
    return h.hexdigest()

def _schema(db):
    return set(db.execute("SELECT type,name,tbl_name,sql FROM main.sqlite_schema"))

def _connect(p,key):
    try:
        from sqlcipher3 import dbapi2
    except ImportError:
        raise RuntimeError("verified SQLCipher runtime required; no plaintext substitute") from None
    db=dbapi2.connect(p.as_uri()+"?mode=ro",uri=True,timeout=3)
    try:
        engine=db.execute("PRAGMA cipher_version").fetchone()
        if not engine or not str(engine[0]).startswith("4."):
            raise RuntimeError("SQLCipher 4 required")
        db.execute('PRAGMA key="'+_raw(key)+'"')
        db.execute("PRAGMA cipher_memory_security=ON")
        db.execute("PRAGMA cipher_plaintext_header_size=0")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        if db.execute("PRAGMA temp_store").fetchone()!=(2,) or str(db.execute("PRAGMA cipher_memory_security").fetchone()[0]).lower() not in ("1","on"):
            raise RuntimeError("SQLCipher safety settings not effective")
        return db
    except BaseException:
        db.close()
        raise

def _identity(db,tenant):
    if dict(db.execute("SELECT name,value FROM main.meta"))!={"tenant":tenant,"format":"quality-private-index"}:
        raise ValueError("wrong tenant or format")
    v=db.execute("PRAGMA main.user_version").fetchone()[0]
    if v not in (1,2): raise ValueError("unsupported source schema")
    return v

def _integrity(db):
    if (db.execute("PRAGMA cipher_integrity_check").fetchall()
        or db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]
        or db.execute("PRAGMA foreign_key_check").fetchall()):
        raise ValueError("integrity failure")

@dataclass(frozen=True)
class Generation:
    tenant: str
    generation: int
    predecessor_sha256: str
    payload_sha256: str
    schema: int

def stage_next(source, staging_directory, tenant, generation, old_key, new_key,*,
               authorized=False, recheck=None, fault=None):
    """Return next-generation receipt. No API exists here to switch the active file."""
    if not (authorized is True and callable(recheck) and recheck() is True and os.name=="posix"):
        raise PermissionError("POSIX lab authorization required")
    if not isinstance(tenant,str) or not SCOPE.fullmatch(tenant) or type(generation) is not int or not 0<=generation<2**63-1:
        raise ValueError("invalid generation scope")
    _raw(old_key); _raw(new_key)
    if hmac.compare_digest(old_key,new_key): raise ValueError("rotation needs a distinct key")
    src, out=Path(source).absolute(),Path(staging_directory).absolute()
    _dir(src.parent);_dir(out)
    if src.parent==out:
        raise ValueError("separate staging directory required")
    _ordinary(src)
    old=_digest(src)
    destination=out/f"candidate-g{generation+1}.qpi"
    if any(os.path.lexists(str(destination)+suffix) for suffix in ("","-wal","-shm","-journal")):
        raise FileExistsError("generation already present, review only")
    with tempfile.TemporaryDirectory(prefix=".consol03-",dir=out) as folder:
        p=Path(folder)/"candidate"
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
        with closing(_connect(src,old_key)) as db:
            _integrity(db)
            src_v=_identity(db,tenant)
            before_fingerprint=_rows_hash(db)
            before_schema=_schema(db)
            db.execute("ATTACH DATABASE ? AS staged KEY ?",(str(p),_raw(new_key)))
            try:
                if db.execute("PRAGMA staged.journal_mode=DELETE").fetchone()!=("delete",):
                    raise RuntimeError("standalone generation required")
                db.execute("PRAGMA staged.synchronous=FULL")
                db.execute("BEGIN")
                try:
                    db.execute("SELECT sqlcipher_export('staged','main')").fetchone()
                    if src_v==1:
                        db.execute(LOOKUP_SQL.replace("INDEX ", "INDEX staged.",1))
                    db.execute("PRAGMA staged.user_version=2")
                    db.commit()
                except BaseException:
                    db.rollback()
                    raise
            finally:
                db.execute("DETACH DATABASE staged")
        _ordinary(p)
        with closing(_connect(p,new_key)) as new:
            _integrity(new)
            expected=before_schema|{("index","locate_index_machine","observation",LOOKUP_SQL)}
            if _identity(new,tenant)!=2 or _rows_hash(new)!=before_fingerprint or _schema(new)!=expected:
                raise ValueError("schema or content changed outside authorized migration")
        _ordinary(src)
        if _digest(src)!=old: raise ValueError("source was not a stable snapshot")
        with p.open("rb") as f:
            os.fsync(f.fileno())
        payload=_digest(p)
        if fault: fault("before_publication")
        if recheck() is not True: raise PermissionError("access revoked before publication")
        os.link(p,destination,follow_symlinks=False)
        _fsync_dir(out)
        if fault: fault("after_link")
        p.unlink()
        _fsync_dir(p.parent)
        if fault: fault("after_publication")
    return Generation(tenant,generation+1,old,payload,2)

def _fsync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)

def verify_candidate(path,generation,key,signed_head,signature,pinned_key,challenge):
    """Read-only check; requires a fresh signed *current* head from outside this workspace.

    A valid signature alone is insufficient: service must be separately trusted
    to provide its current monotonic head and never sign a caller-selected state.
    """
    if type(generation) is not Generation or type(challenge) is not bytes or len(challenge)!=32:
        raise ValueError("exact generation and fresh challenge required")
    if (type(signed_head) is not dict or
        signed_head!={"protocol":"qryptpath-current-generation-v1","challenge":challenge.hex(),"head":asdict(generation)}):
        raise ValueError("stale or mismatched authority response")
    if type(signature) is not bytes or len(signature)!=64 or type(pinned_key) is not bytes or len(pinned_key)!=32:
        raise ValueError("Ed25519 authority key and signature required")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(pinned_key).verify(
        signature,b"QryptPath-Consol03-HEAD\x00"+json.dumps(signed_head,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode())
    p=Path(path).absolute()
    _dir(p.parent)
    _ordinary(p)
    if p.name!=f"candidate-g{generation.generation}.qpi" or _digest(p)!=generation.payload_sha256:
        raise ValueError("candidate does not match signed head")
    with closing(_connect(p,key)) as db:
        _integrity(db)
        if _identity(db,generation.tenant)!=generation.schema:
            raise ValueError("candidate schema changed")
    return {"verified":True,"generation":generation.generation,"activated":False}
