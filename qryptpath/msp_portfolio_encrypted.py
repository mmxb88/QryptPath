"""Fresh encrypted sealed portfolio, opt-in Linux laboratory only."""
import hmac
import os
import time
from contextlib import contextmanager
from .msp_audit import AuditedPortfolio, _prepare_provision, _provision_connection
from .msp_sealed import SealedPortfolio, seal
from .msp_backup_encrypted import _key, _path, _driver, _connect
from .msp_restore import _inspect_connection
from .msp_witness import validate
from .msp_sqlite import encode


def _keys(audit_key, storage_key):
    a, s = _key(audit_key), _key(storage_key)
    if hmac.compare_digest(a,s):
        raise ValueError('distinct state and storage keys required')
    return a,s


class EncryptedPortfolio(SealedPortfolio):
    """Same sealed portfolio semantics; encryption is not rollback prevention."""
    def __init__(self, path, audit_key, storage_key, clock=time.time_ns):
        self._key, self._storage_key = _keys(audit_key,storage_key)
        self._path = _path(path)
        self._clock = clock
        with self._transaction() as db:
            self._verify(db)

    @classmethod
    def initialize(cls, path, grants, audit_key, storage_key, clock=time.time_ns):
        a,s = _keys(audit_key,storage_key)
        prepared = _prepare_provision(grants,a,clock)
        _driver()
        p = _path(path)
        fd = os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        try:
            os.fchmod(fd,0o600)
        finally:
            os.close(fd)
        db = _connect(p,s,fresh=True)
        try:
            _provision_connection(db,a,prepared)
            db.execute('CREATE TABLE state_seal(id INTEGER PRIMARY KEY CHECK(id=1), mac TEXT NOT NULL)')
            db.execute('PRAGMA user_version=3')
            db.execute('INSERT INTO state_seal VALUES(1,?)',(seal(db,a),))
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
        return cls(p,a,s,clock),prepared[1],prepared[2]

    @contextmanager
    def _transaction(self):
        db = _connect(self._path,self._storage_key)
        try:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA cipher_integrity_check').fetchall():
                raise PermissionError('encrypted page integrity mismatch')
            _inspect_connection(db,self._key)
            yield db
            db.execute('UPDATE state_seal SET mac=? WHERE id=1',(seal(db,self._key),))
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()


def qualify_encrypted_snapshot(path, audit_key, storage_key, expected):
    """Exact independently supplied checkpoint; no restore or activation."""
    a,s = _keys(audit_key,storage_key)
    expected = dict(validate(expected))
    db = _connect(path,s)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        if db.execute('PRAGMA cipher_integrity_check').fetchall():
            raise PermissionError('encrypted page integrity mismatch')
        actual = _inspect_connection(db,a)
        if not hmac.compare_digest(encode(actual),encode(expected)):
            raise ValueError('external checkpoint mismatch')
        return dict(checkpoint=actual,snapshot_integrity_verified=True,
                    restore_executed=False,runtime_authorized=False)
    finally:
        db.close()
