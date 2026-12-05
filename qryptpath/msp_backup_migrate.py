"""Offline copy of a trusted plaintext policy into a new encrypted registry.

Requires operator quiescence of all writers and trusted private directories.
No source deletion, external mutation, in-place conversion or activation.
"""
import json
import os
import sqlite3
import stat
from contextlib import closing
from .msp_backup_encrypted import _path, _key, _driver, _connect, _policy_transaction
from .msp_backup_registry import SCHEMA, LIMIT
from .msp_backup_keys import reference, key_id
from .msp_anchor_external import _ready
from .msp_sqlite import encode


def migrate_copy(source, target, external, storage_key, expected):
    """Create an unactivated encrypted copy of the exact current policy.

    On failure after exclusive creation, retain the unqualified candidate
    for investigation. Never retry automatically or remove either file.
    """
    key = _key(storage_key)
    src, dst = _path(source), _path(target)
    if src == dst:
        raise ValueError('distinct migration destination required')
    st = src.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
        raise PermissionError('private regular source required')
    with src.open('rb') as inp:
        if inp.read(16) != b'SQLite format 3\x00':
            raise PermissionError('plaintext SQLite source required')
    # Refuse known sidecars; caller must independently stop all writers.
    for suffix in ('-wal', '-shm', '-journal'):
        if os.path.lexists(str(src)+suffix) or os.path.lexists(str(dst)+suffix):
            raise PermissionError('migration requires standalone databases')
    _driver()
    with closing(sqlite3.connect(src.as_uri()+'?mode=ro', uri=True,
                                 isolation_level=None, timeout=10)) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        if (db.execute('PRAGMA user_version').fetchone() != (1,)
                or db.execute('PRAGMA journal_mode').fetchone() != ('delete',)
                or db.execute('SELECT type,name,sql FROM sqlite_master LIMIT 2').fetchall()
                != [('table','policy',SCHEMA)]):
            raise ValueError('invalid migration source schema')
        if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise ValueError('invalid migration source integrity')
        rows = db.execute('SELECT id,CASE WHEN length(body)<=? THEN body END FROM policy LIMIT 2',(LIMIT,)).fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not str:
            raise ValueError('invalid migration source record')
        body = rows[0][1]
        policy = json.loads(body)
        digest = reference(policy)
        if encode(policy) != body or key_id(key) in policy['keys']:
            raise PermissionError('noncanonical policy or reused storage key')
        current = _ready(external,digest)
        if (type(expected) is not tuple or len(expected)!=3
                or type(expected[0]) is not int or expected[2] is not False
                or expected != current):
            raise PermissionError('exact current reference required')
        fd = os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        try:
            os.fchmod(fd,0o600)
        finally:
            os.close(fd)
        with closing(_connect(dst,key,fresh=True)) as out:
            out.execute('BEGIN IMMEDIATE')
            out.execute(SCHEMA)
            out.execute('INSERT INTO policy VALUES(1,?)',(body,))
            out.execute('PRAGMA user_version=1')
            out.commit()
        # Check the persisted ciphertext through the real encrypted adapter.
        with _policy_transaction(dst,key) as (_, copied, copied_digest):
            if copied_digest != digest or encode(copied) != body:
                raise PermissionError('migration copy mismatch')
        fd = os.open(dst,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        dfd = os.open(dst.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        if external.read() != current:
            raise PermissionError('external reference changed during migration')
    return dict(reference=digest,generation=current[0],source_retained=True,
                activation_authorized=False,runtime_authorized=False)
