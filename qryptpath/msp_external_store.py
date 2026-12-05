"""Persistent CAS prototype for a separately protected trust service (local only)."""
import hmac
import os
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_approval import _key
from .msp_keyring import fingerprint
from .msp_sqlite import encode, MAX_REV
from .msp_witness import HEX


def _hex(value):
    if type(value) is not str or not HEX.fullmatch(value):
        raise ValueError('invalid reference')
    return value


class PersistentExternal:
    def __init__(self, path, identity, client_key, service_key):
        self.path = Path(path).resolve()
        self.identity = _hex(identity)
        self.client = fingerprint(client_key)
        self.key = _key(service_key)
        if hmac.compare_digest(self.client, fingerprint(self.key)):
            raise ValueError('keys must be distinct')
        self.read()

    @classmethod
    def initialize(cls, path, identity, client_key, service_key, mac):
        identity, mac = _hex(identity), _hex(mac)
        client = fingerprint(client_key)
        if hmac.compare_digest(client, fingerprint(service_key)):
            raise ValueError('keys must be distinct')
        path = Path(path).resolve()
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        db = sqlite3.connect(path)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE root(id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL, client TEXT NOT NULL, generation INTEGER NOT NULL, mac TEXT NOT NULL, claim TEXT, tag TEXT NOT NULL)')
            row = (identity, client, 0, mac, None)
            db.execute('INSERT INTO root VALUES(1,?,?,?,?,?,?)', (*row, cls._tag(db, service_key, row)))
            db.execute('PRAGMA user_version=1')
            db.commit()
        finally:
            db.close()
        return cls(path, identity, client_key, service_key)

    @staticmethod
    def _tag(db, key, row):
        schema = db.execute('SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name LIMIT 8').fetchall()
        if len(schema) != 1:
            raise ValueError('invalid external schema')
        return hmac.digest(_key(key), encode(['qryptpath-external-v1', schema, row]).encode(), 'sha256').hex()

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.path.as_uri()+'?mode=rw', uri=True, isolation_level=None, timeout=10)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (1,):
                raise ValueError('unsupported external schema')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _read(self, db):
        rows = db.execute('SELECT id,identity,client,generation,mac,claim,tag FROM root LIMIT 2').fetchall()
        if len(rows) != 1 or rows[0][0] != 1:
            raise ValueError('invalid external state')
        _, identity, client, generation, mac, claim, tag = rows[0]
        for value in (identity, client, mac, tag): _hex(value)
        if claim is not None: _hex(claim)
        if type(generation) is not int or not 0 <= generation <= MAX_REV:
            raise ValueError('invalid generation')
        row = (identity, client, generation, mac, claim)
        if not hmac.compare_digest(tag, self._tag(db, self.key, row)):
            raise PermissionError('external integrity mismatch')
        if not hmac.compare_digest(identity, self.identity) or not hmac.compare_digest(client, self.client):
            raise PermissionError('external identity denied')
        return row

    def _write(self, db, row):
        db.execute('UPDATE root SET identity=?,client=?,generation=?,mac=?,claim=?,tag=? WHERE id=1', (*row, self._tag(db, self.key, row)))

    def read(self):
        with self._transaction() as db:
            _, _, generation, mac, claim = self._read(db)
            return generation, mac, claim is not None

    def claim(self, expected):
        if type(expected) is not tuple or len(expected) != 3 or type(expected[0]) is not int or expected[2] is not False:
            raise ValueError('invalid expected state')
        _hex(expected[1])
        with self._transaction() as db:
            identity, client, generation, mac, claim = self._read(db)
            if claim is not None or expected != (generation, mac, False) or generation == MAX_REV:
                raise PermissionError('claim conflict')
            ticket = secrets.token_hex(32)
            self._write(db, (identity, client, generation, mac, ticket))
        return ticket

    def finish(self, claim, new_mac):
        claim, new_mac = _hex(claim), _hex(new_mac)
        with self._transaction() as db:
            identity, client, generation, mac, current = self._read(db)
            if current is None or not hmac.compare_digest(claim, current) or generation == MAX_REV:
                raise PermissionError('claim conflict')
            self._write(db, (identity, client, generation+1, new_mac, None))
