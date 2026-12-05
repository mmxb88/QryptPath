"""Offline sealed portfolio backup and exact-checkpoint restore preparation."""
import hmac
import sqlite3
from .msp_backup_crypto import encrypt, decrypt, MAX_BYTES
from .msp_restore import _inspect_connection
from .msp_sqlite import encode
from .msp_witness import validate


def _verified(raw, state_key, expected):
    expected = dict(validate(expected))
    if type(state_key) is not bytes or len(state_key) != 32:
        raise ValueError('invalid state key')
    if (type(raw) is not bytes or not 100 <= len(raw) <= MAX_BYTES or
            raw[:16] != b'SQLite format 3\x00' or raw[18:20] != b'\x01\x01'):
        raise ValueError('standalone rollback-mode snapshot required')
    page = int.from_bytes(raw[16:18], 'big')
    if page == 1: page = 65536
    if (page < 512 or page > 65536 or page & (page-1) or
            int.from_bytes(raw[28:32], 'big') * page != len(raw)):
        raise ValueError('invalid snapshot size')
    db = sqlite3.connect(':memory:', isolation_level=None)
    try:
        db.deserialize(raw)
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        if db.execute('PRAGMA quick_check(1)').fetchone() != ('ok',):
            raise ValueError('snapshot database integrity mismatch')
        actual = _inspect_connection(db, state_key)
        if not hmac.compare_digest(encode(actual).encode(), encode(expected).encode()):
            raise PermissionError('external checkpoint mismatch')
        return actual
    finally:
        db.close()


def _keys(state_key, backup_key):
    if (type(state_key) is not bytes or type(backup_key) is not bytes or
            len(state_key) != 32 or len(backup_key) != 32 or hmac.compare_digest(state_key, backup_key)):
        raise ValueError('distinct 32-byte keys required')


def create(raw, state_key, backup_key, context, expected):
    """Caller supplies stable offline bytes and independently trusted checkpoint."""
    _keys(state_key, backup_key)
    _verified(raw, state_key, expected)
    return encrypt(raw, backup_key, context)


def prepare(envelope, state_key, backup_key, context, expected):
    """Return verified bytes in memory only; never overwrite a live database."""
    _keys(state_key, backup_key)
    raw = decrypt(envelope, backup_key, context)
    checkpoint = _verified(raw, state_key, expected)
    return dict(snapshot=raw, checkpoint=checkpoint, restore_executed=False,
                runtime_authorized=False)
