"""Opt-in SQLCipher workspace for one trusted local operator; no plaintext fallback."""
import os
import secrets
from pathlib import Path
from contextlib import contextmanager
from .msp_workspace import Workspace, SNAPSHOT_SCHEMA


def load_key(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError('existing regular key file required')
    if os.name=='posix' and path.stat().st_mode & 0o077:
        raise ValueError('key permissions must be private')
    with path.open('rb') as f: key=f.read(33)
    if len(key)!=32: raise ValueError('32-byte binary key required')
    return key


def generate_key(path):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(secrets.token_bytes(32))
        f.flush()
        os.fsync(f.fileno())


def driver():
    try:
        from sqlcipher3 import dbapi2
    except ImportError as exc:
        raise ValueError('SQLCipher unavailable; encrypted profile refused') from exc
    return dbapi2


class EncryptedWorkspace(Workspace):
    def __init__(self,path,key):
        if type(key) is not bytes or len(key)!=32:
            raise ValueError('32-byte binary key required')
        self._key=key
        self._driver=driver()
        if not Path(path).is_file() or Path(path).is_symlink() or Path(path).stat().st_size==0:
            raise ValueError('existing initialized encrypted workspace required')
        super().__init__(path)

    @classmethod
    def create(cls,path,key):
        if type(key) is not bytes or len(key)!=32:
            raise ValueError('32-byte binary key required')
        adapter=driver()
        path=Path(path).absolute()
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        instance=cls.__new__(cls)
        instance.path=path
        instance._key=key
        instance._driver=adapter
        with instance.connection() as db:
            db.execute(SNAPSHOT_SCHEMA)
            db.execute('PRAGMA user_version=1')
        return cls(path,key)

    @contextmanager
    def connection(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise ValueError('workspace unavailable')
        db=None
        try:
            db=self._driver.connect(self.path.as_uri()+'?mode=rw',uri=True,timeout=5)
            db.execute("PRAGMA key = \"x'%s'\"" % self._key.hex())
            version=db.execute('PRAGMA cipher_version').fetchone()
            if not version or not version[0].startswith('4.'):
                raise ValueError('SQLCipher 4 required')
            db.execute('PRAGMA cipher_compatibility=4')
            db.execute('PRAGMA temp_store=MEMORY')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA synchronous=FULL')
            db.execute('SELECT count(*) FROM sqlite_master').fetchone()
            if db.execute('PRAGMA journal_mode=DELETE').fetchone()[0].lower()!='delete':
                raise ValueError('unsupported journal mode')
            with db: yield db
        except self._driver.Error:
            # Never disclose raw engine errors, SQL or key material.
            raise ValueError('encrypted workspace refused') from None
        finally:
            if db is not None: db.close()

    def integrity(self):
        with self.connection() as db:
            return (db.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
                    and db.execute('PRAGMA cipher_integrity_check').fetchall()==[])
