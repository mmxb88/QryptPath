"""Offline double-encrypted portfolio backup preparation.

Only standalone SQLCipher snapshots from quiescent trusted sources. The
temporary validation copy is ciphertext, never a decrypted SQLite export.
No publication, live restore, key admission or activation is performed.
"""
import hashlib
import hmac
import os
import stat
import tempfile
from pathlib import Path
from .msp_backup_crypto import encrypt, decrypt, MAX_BYTES
from .msp_backup_encrypted import _path, _key, _connect
from .msp_restore import _inspect_connection
from .msp_sqlite import encode
from .msp_witness import validate


def _scope(state_key, storage_key, backup_key, context, expected):
    keys = tuple(_key(k) for k in (state_key, storage_key, backup_key))
    if len(set(keys)) != 3:
        raise ValueError('three distinct keys required')
    if type(context) is not bytes or not 1 <= len(context) <= 1024:
        raise ValueError('invalid backup context')
    cp = dict(validate(expected))
    aad = (b'qryptpath-encrypted-portfolio-backup-v1:'
           + hashlib.sha256(context).digest()
           + hashlib.sha256(encode(cp).encode()).digest())
    return cp, aad


def _standalone(path):
    for suffix in ('-wal', '-shm', '-journal'):
        if os.path.lexists(str(path)+suffix):
            raise PermissionError('standalone encrypted snapshot required')


def _read(path):
    p = _path(path)
    _standalone(p)
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as inp:
        before = os.fstat(inp.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                or not 100 <= before.st_size <= MAX_BYTES):
            raise PermissionError('invalid private snapshot file')
        raw = inp.read(MAX_BYTES+1)
        after = os.fstat(inp.fileno())
        attrs = ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')
        if (len(raw) != before.st_size or any(getattr(before,k) != getattr(after,k) for k in attrs)):
            raise PermissionError('snapshot changed during read')
    _standalone(p)
    return raw


def _verify(raw, state_key, storage_key, expected, *, anchor=None):
    if (type(raw) is not bytes or not 100 <= len(raw) <= MAX_BYTES
            or raw[:16] == b'SQLite format 3\x00'):
        raise ValueError('encrypted snapshot required')
    with tempfile.TemporaryDirectory(prefix='qryptpath-cipher-') as directory:
        path = Path(directory)/'snapshot.db'
        fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as out:
            os.fchmod(out.fileno(),0o600)
            out.write(raw)
        db = _connect(path,storage_key)
        try:
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
            page = int(db.execute('PRAGMA page_size').fetchone()[0])
            count = int(db.execute('PRAGMA page_count').fetchone()[0])
            if (page not in (512,1024,2048,4096,8192,16384,32768,65536)
                    or page*count != len(raw)):
                raise ValueError('invalid encrypted snapshot size')
            if (db.execute('PRAGMA cipher_integrity_check').fetchall()
                    or db.execute('PRAGMA quick_check').fetchall() != [('ok',)]):
                raise ValueError('encrypted snapshot integrity mismatch')
            actual = _inspect_connection(db,state_key,anchor=anchor)
            if not hmac.compare_digest(encode(actual),encode(expected)):
                raise PermissionError('external checkpoint mismatch')
        finally:
            db.close()
        if _read(path) != raw:
            raise PermissionError('validation copy changed')
        return actual


def create(path, state_key, storage_key, backup_key, context, expected):
    """Return outer AEAD envelope of validated, already encrypted SQLCipher bytes."""
    cp, aad = _scope(state_key,storage_key,backup_key,context,expected)
    raw = _read(path)
    _verify(raw,state_key,storage_key,cp)
    return encrypt(raw,backup_key,aad)


def prepare(envelope, state_key, storage_key, backup_key, context, expected):
    """Authenticate outer layer and validate inner ciphertext, no live restore."""
    cp, aad = _scope(state_key,storage_key,backup_key,context,expected)
    raw = decrypt(envelope,backup_key,aad)
    actual = _verify(raw,state_key,storage_key,cp)
    return dict(snapshot=raw, checkpoint=actual, restore_executed=False,
                runtime_authorized=False)
