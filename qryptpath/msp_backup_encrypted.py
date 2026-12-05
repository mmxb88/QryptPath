"""Opt-in encrypted local backup-policy registry (Linux laboratory).

No automatic migration, no standard SQLite fallback. The separate external
trust service is unchanged. Trusted private directory and ancestors required.
"""
import json
import os
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from .msp_backup_integrated import IntegratedRegistry
from .msp_backup_registry import SCHEMA, LIMIT
from .msp_backup_keys import initialize, reference, key_id
from .msp_anchor_external import _ready
from .msp_sqlite import encode


def _driver():
    from sqlcipher3 import dbapi2
    return dbapi2


def _key(key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError('32-byte storage key required')
    return key


def _path(path):
    if sys.platform != 'linux':
        raise RuntimeError('Linux encrypted registry laboratory only')
    p = Path(os.path.abspath(path))
    parent = p.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or stat.S_IMODE(parent.st_mode) != 0o700):
        raise PermissionError('private owned parent required')
    return p


def _connect(path, key, *, fresh=False):
    key = _key(key)
    p = _path(path)
    st = p.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
        raise PermissionError('private regular database required')
    if fresh:
        if st.st_size != 0:
            raise ValueError('fresh database must be empty')
    else:
        with p.open('rb') as inp:
            header = inp.read(16)
        if len(header) != 16 or header == b'SQLite format 3\x00':
            raise PermissionError('encrypted database required')
    db = _driver().connect(p.as_uri()+'?mode=rw', uri=True,
                           isolation_level=None, timeout=10)
    try:
        db.execute("PRAGMA key = \"x'%s'\"" % key.hex())
        version = db.execute('PRAGMA cipher_version').fetchone()
        if not version or not str(version[0]).startswith('4.'):
            raise RuntimeError('SQLCipher 4 required')
        db.execute('PRAGMA cipher_compatibility=4')
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA synchronous=FULL')
        if int(db.execute('PRAGMA temp_store').fetchone()[0]) != 2:
            raise RuntimeError('in-memory temporary storage required')
        db.execute('SELECT count(*) FROM sqlite_master').fetchone()
        if str(db.execute('PRAGMA journal_mode').fetchone()[0]).lower() != 'delete':
            raise PermissionError('rollback DELETE journal required')
        return db
    except BaseException:
        db.close()
        raise


@contextmanager
def _policy_transaction(path, storage_key):
    db = _connect(path, storage_key)
    try:
        db.execute('BEGIN IMMEDIATE')
        if db.execute('PRAGMA cipher_integrity_check').fetchall():
            raise PermissionError('encrypted page integrity mismatch')
        if (int(db.execute('PRAGMA user_version').fetchone()[0]) != 1
                or db.execute('SELECT type,name,sql FROM sqlite_master LIMIT 2').fetchall()
                != [('table','policy',SCHEMA)]):
            raise ValueError('invalid encrypted policy schema')
        rows = db.execute('SELECT id,CASE WHEN length(body)<=? THEN body END FROM policy LIMIT 2', (LIMIT,)).fetchall()
        if len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not str:
            raise ValueError('invalid encrypted policy record')
        policy = json.loads(rows[0][1])
        digest = reference(policy)
        if encode(policy) != rows[0][1] or key_id(storage_key) in policy['keys']:
            raise PermissionError('noncanonical policy or reused storage key')
        yield db, policy, digest
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


class EncryptedRegistry(IntegratedRegistry):
    """Fresh encrypted registry; all inherited operations use encrypted SQL."""
    def __init__(self, path, external, storage_key):
        self.storage_key = _key(storage_key)
        self.path = _path(path)
        self.external = external
        self.read()

    @classmethod
    def initialize(cls, path, external, key, storage_key):
        storage_key = _key(storage_key)
        policy = initialize(key)
        if key_id(storage_key) in policy['keys']:
            raise ValueError('distinct storage and backup keys required')
        _ready(external, reference(policy))
        # Check optional backend before creating any file.
        _driver()
        p = _path(path)
        fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        db = _connect(p, storage_key, fresh=True)
        try:
            db.execute('BEGIN IMMEDIATE')
            db.execute(SCHEMA)
            db.execute('INSERT INTO policy VALUES(1,?)', (encode(policy),))
            db.execute('PRAGMA user_version=1')
            db.commit()
        finally:
            db.close()
        return cls(p, external, storage_key)

    @contextmanager
    def _transaction(self):
        with _policy_transaction(self.path, self.storage_key) as (db, policy, digest):
            yield db, policy, _ready(self.external, digest)

    def change(self, expected, *, new_key=None, revoke=None):
        if new_key is not None and new_key == self.storage_key:
            raise ValueError('storage key cannot be a backup key')
        return super().change(expected, new_key=new_key, revoke=revoke)

    def _backup(self, writing, data_dir, receipt_dir, name, state_key,
                backup_key, receipt_key, context, expected, raw=None):
        if self.storage_key in (state_key, backup_key, receipt_key):
            raise ValueError('storage key must be distinct')
        return super()._backup(writing, data_dir, receipt_dir, name, state_key,
                               backup_key, receipt_key, context, expected, raw)


def recover_encrypted_transition(path, external, storage_key, expected_pending):
    """Same exact-successor rule as R5.35, with encrypted local inspection."""
    with _policy_transaction(path, _key(storage_key)) as (_, policy, digest):
        result = external.complete(expected_pending, digest)
    return dict(generation=result[0], reference=result[1], runtime_authorized=False)
