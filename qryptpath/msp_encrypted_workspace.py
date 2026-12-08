"""Opt-in SQLCipher workspace for one trusted local operator; no plaintext fallback."""
import os
import secrets
import stat
from pathlib import Path
from contextlib import contextmanager
from .msp_workspace import Workspace, SNAPSHOT_SCHEMA


def _key_file_info(info):
    if (not stat.S_ISREG(info.st_mode)
            or getattr(info, 'st_file_attributes', 0) & 0x400
            or info.st_nlink != 1
            or info.st_size != 32):
        raise ValueError('existing regular 32-byte key file required')
    if os.name == 'posix' and info.st_mode & 0o077:
        raise ValueError('key permissions must be private')
    return info


def load_key(path):
    path = Path(path)
    fd = None
    try:
        before = _key_file_info(path.lstat())
        flags = (os.O_RDONLY | getattr(os, 'O_BINARY', 0)
                 | getattr(os, 'O_NOFOLLOW', 0)
                 | getattr(os, 'O_NONBLOCK', 0))
        fd = os.open(path, flags)
        opened = _key_file_info(os.fstat(fd))
        if not os.path.samestat(before, opened):
            raise ValueError('key file changed during opening')
        with os.fdopen(fd, 'rb') as f:
            fd = None
            key = f.read(33)
            after = _key_file_info(os.fstat(f.fileno()))
            current = _key_file_info(path.lstat())
            if (len(key) != 32 or not os.path.samestat(opened, current)
                    or (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
                    != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    or (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                    != (current.st_size, current.st_mtime_ns, current.st_ctime_ns)):
                raise ValueError('key file changed during reading')
        return key
    except OSError:
        raise ValueError('key file unavailable') from None
    finally:
        if fd is not None:
            os.close(fd)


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
