"""Opt-in exact external reference for guarded keyring operations."""
import hmac
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_approval import _key
from .msp_keyring import _state
from .msp_keyring_sealed import SealedKeyring, seal
from .msp_sqlite import encode, MAX_REV
from .msp_witness import Witness, validate, HEX


def _reference(db, mac):
    epoch, _, _, _ = _state(db)
    return _validate(dict(schema='qryptpath-keyring-anchor-v1', epoch=epoch,
                          checkpoint=Witness._read(db), mac=mac))


def _validate(ref):
    if (type(ref) is not dict or set(ref) != {'schema','epoch','checkpoint','mac'} or
            ref['schema'] != 'qryptpath-keyring-anchor-v1' or
            type(ref['epoch']) is not int or not 1 <= ref['epoch'] <= MAX_REV or
            type(ref['mac']) is not str or not HEX.fullmatch(ref['mac'])):
        raise ValueError('invalid keyring reference')
    return dict(ref, checkpoint=dict(validate(ref['checkpoint'])))


def _match(actual, expected):
    if not hmac.compare_digest(encode(actual).encode(), encode(expected).encode()):
        raise PermissionError('external keyring reference mismatch')


def inspect(path, seal_key):
    """Observe a stable snapshot read-only; observation is not approval."""
    key = _key(seal_key)
    db = sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True,isolation_level=None,timeout=10)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        if db.execute('PRAGMA user_version').fetchone() != (3,):
            raise ValueError('unsupported sealed keyring schema')
        rows = db.execute('SELECT id,mac FROM keyring_seal LIMIT 2').fetchall()
        actual = seal(db,key)
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not str or not hmac.compare_digest(actual,rows[0][1]):
            raise ValueError('keyring integrity mismatch')
        return _reference(db,actual)
    finally: db.close()


def qualify(path, seal_key, expected):
    expected = _validate(expected)
    actual = inspect(path,seal_key)
    _match(actual,expected)
    return actual


class _Guarded(SealedKeyring):
    def __init__(self,path,seal_key,expected):
        self._path = Path(path).resolve()
        self._seal_key = _key(seal_key)
        self._expected = _validate(expected)
        self.next_reference = None

    @contextmanager
    def _transaction(self):
        with super()._transaction() as db:
            _match(_reference(db,seal(db,self._seal_key)),self._expected)
            yield db
            next_reference = _reference(db,seal(db,self._seal_key))
        self.next_reference = next_reference


def guarded_change(path, seal_key, expected, admin_key, new_key=None):
    """Use a trusted external reference, never one derived from the candidate."""
    guard = _Guarded(path,seal_key,expected)
    epoch = guard.change(admin_key,guard._expected['epoch'],new_key)
    return dict(epoch=epoch, next_reference=guard.next_reference, runtime_authorized=False)


def guarded_apply(path, seal_key, expected, snapshot, state_key, approval_key, envelope, **kwargs):
    guard = _Guarded(path,seal_key,expected)
    result = guard.apply(snapshot,state_key,approval_key,envelope,**kwargs)
    return dict(result,next_reference=guard.next_reference)
