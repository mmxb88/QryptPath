"""SQLCipher-only lab index. Not a production identity or key-custody service."""
import hashlib
import hmac
import os
from pathlib import Path
import stat
import tempfile

from .core import identifier
from .quality_index_03 import QualityIndex, SCHEMA

FORMAT = "quality-private-index"
VERSION = 2
_PLAINTEXT = b"SQLite format 3\x00"

def _raw_key(key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("exact 32-byte key required")
    # SQLCipher does not allow placeholders for PRAGMA key. Only verified hex enters SQL.
    return '"x\'' + key.hex() + '\'"'

def derive_key(password, salt, tenant):
    from .offline_project import _key, SALT_SIZE
    if type(salt) is not bytes or len(salt) != SALT_SIZE:
        raise ValueError("exact fresh per-index salt required")
    tenant=identifier(tenant)
    return hmac.digest(_key(password,salt), b"qryptpath-cipher-index-04\x00"+tenant.encode("ascii"), "sha256")

def wrap_dpapi(key, tenant, *, authorized=False):
    if authorized is not True:raise PermissionError("key-protection consent required")
    _raw_key(key)
    from .msp_windows_dpapi import transform
    bind=hashlib.sha256(b"qryptpath-cipher-index-04-dpapi\x00"+identifier(tenant).encode("ascii")).digest()
    return transform(bind+key,True)

def unwrap_dpapi(blob, tenant, *, authorized=False):
    if authorized is not True:raise PermissionError("key-opening consent required")
    if type(blob) is not bytes or not 1<=len(blob)<=65536:raise ValueError("bounded wrapped key required")
    from .msp_windows_dpapi import transform
    bind=hashlib.sha256(b"qryptpath-cipher-index-04-dpapi\x00"+identifier(tenant).encode("ascii")).digest()
    payload=transform(blob,False)
    if len(payload)!=64 or not hmac.compare_digest(payload[:32],bind):
        raise ValueError("wrapped key scope mismatch")
    return payload[32:]

def _check_dir(path):
    p=path.parent
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode):
        raise ValueError("private ordinary parent directory required")
    # Desktop use on Windows stays closed until ACL/NTFS and packaged runtime qualification.
    if os.name!="posix":
        raise OSError("encrypted index file operations are qualified only in a POSIX lab")
    if s.st_mode & 0o077 or s.st_uid!=os.getuid():
        raise PermissionError("owner-only parent directory required")

def _connect(path,key):
    try:
        from sqlcipher3 import dbapi2
    except ImportError:
        raise RuntimeError("SQLCipher runtime required; no plaintext fallback") from None
    db=dbapi2.connect(path.absolute().as_uri()+"?mode=rw",uri=True,timeout=4)
    try:
        actual=db.execute("PRAGMA cipher_version").fetchone()
        if actual is None or not str(actual[0]).startswith("4."):
            raise RuntimeError("SQLCipher 4 runtime required")
        db.execute("PRAGMA key="+_raw_key(key))
        db.execute("PRAGMA cipher_memory_security=ON")
        db.execute("PRAGMA cipher_plaintext_header_size=0")
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        # Confirm key authentication before any mutation.
        db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        if db.execute("PRAGMA temp_store").fetchone()!=(2,) or str(db.execute("PRAGMA cipher_memory_security").fetchone()[0]).lower() not in ("1","on"):
            raise RuntimeError("memory-only temporary storage/key memory option unavailable")
        return db,str(actual[0])
    except (ValueError,RuntimeError):
        db.close()
        raise
    except Exception:
        db.close()
        raise ValueError("encrypted index authentication or runtime refused") from None

def _reserve(path):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    os.close(fd)

def _check_file(path):
    st=path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid!=os.getuid() or st.st_nlink!=1:
        raise PermissionError("owner-only ordinary index file required")

def _cipher_header(path):
    with path.open("rb") as f:
        raw=f.read(len(_PLAINTEXT))
    if len(raw)!=len(_PLAINTEXT) or raw==_PLAINTEXT:
        raise ValueError("encrypted database header required")

class EncryptedQualityIndex(QualityIndex):
    def __init__(self,path,tenant,*,key,create=False,authorized=False):
        if authorized is not True:raise PermissionError("explicit lab consent required")
        self.tenant=identifier(tenant)
        self.path=Path(path).absolute()
        self.db=None
        _raw_key(key)
        _check_dir(self.path)
        if create:_reserve(self.path)
        _check_file(self.path)
        if not create:_cipher_header(self.path)
        db,cipher_version=_connect(self.path,key)
        try:
            if create:
                db.executescript("BEGIN IMMEDIATE;"+SCHEMA)
                db.executemany("INSERT INTO meta VALUES (?,?)",[("tenant",self.tenant),("format",FORMAT)])
                db.execute("PRAGMA user_version=1")
                db.commit()
                _cipher_header(self.path)
            if dict(db.execute("SELECT name,value FROM meta"))!={"tenant":self.tenant,"format":FORMAT}:
                raise ValueError("encrypted index tenant or format mismatch")
            version=db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (1,VERSION):raise ValueError("unsupported encrypted schema version")
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0]!="wal":
                raise RuntimeError("encrypted WAL unavailable")
            db.execute("PRAGMA synchronous=FULL")
            if create:self._migrate(db)
            self.db=db
            self.cipher_version=cipher_version
        except BaseException:
            db.close()
            raise

    @staticmethod
    def _migrate(db):
        with db:
            db.execute("BEGIN IMMEDIATE")
            v=db.execute("PRAGMA user_version").fetchone()[0]
            if v==VERSION:return False
            if v!=1:raise ValueError("unrecognized migration source")
            # Add an access-independent lookup index, no change to evidence rows.
            db.execute("CREATE INDEX locate_index_machine ON observation(fleet,machine,oid)")
            db.execute("PRAGMA user_version=2")
            return True

    def migrate(self,*,authorized=False):
        if authorized is not True:raise PermissionError("explicit migration consent required")
        return self._migrate(self.db)

    def export_evidence(self,*_,**__):
        raise PermissionError("plaintext evidence export disabled for this profile")

    def verify_integrity(self):
        if self.db.execute("PRAGMA cipher_integrity_check").fetchall()!=[]:
            raise ValueError("SQLCipher page integrity check failed")
        if self.db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
            raise ValueError("SQLite structural integrity check failed")
        if self.db.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("foreign key consistency check failed")
        return True

    def backup(self,destination,*,backup_key,authorized=False):
        """Stream to a separately keyed encrypted database, never a plaintext file."""
        if authorized is not True:raise PermissionError("explicit backup consent required")
        literal=_raw_key(backup_key)
        path=Path(destination).absolute()
        _check_dir(path)
        if os.path.lexists(path):raise FileExistsError("backup destination exists")
        with tempfile.TemporaryDirectory(prefix=".qrypt-backup-",dir=path.parent) as td:
            stage=Path(td)/"content.qpi"
            _reserve(stage)
            try:
                self.db.execute("ATTACH DATABASE ? AS qpb KEY ?",(os.fspath(stage),literal[1:-1]))
            except Exception:
                raise ValueError("encrypted backup attachment refused") from None
            try:
                # sqlcipher_export includes schema and rows; user_version is separate.
                # A transaction pins one source snapshot across export/validation.
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    version=self.db.execute("PRAGMA main.user_version").fetchone()[0]
                    expected={name:self.db.execute("SELECT count(*) FROM main."+name).fetchone()[0]
                              for name in ("observation","provenance","source","imported")}
                    self.db.execute("SELECT sqlcipher_export('qpb','main')").fetchone()
                    self.db.execute("PRAGMA qpb.user_version="+str(version))
            finally:
                self.db.execute("DETACH DATABASE qpb")
            _cipher_header(stage)
            with type(self)(stage,self.tenant,key=backup_key,authorized=True) as restored:
                restored.verify_integrity()
                if restored.counts()!=expected:
                    raise ValueError("incomplete encrypted backup")
                # No live sidecar may be needed after closing the only stage reader.
                restored.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            for suffix in ("-wal","-shm","-journal"):
                if os.path.lexists(str(stage)+suffix):
                    raise ValueError("backup stage has a live sidecar")
            with stage.open("rb") as f:
                os.fsync(f.fileno())
            os.link(stage,path)
            fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        return expected
