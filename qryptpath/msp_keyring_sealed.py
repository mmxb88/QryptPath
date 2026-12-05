"""Authenticated local keyring state; no protection against whole-file rollback."""
import hmac
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_approval import _key
from .msp_keyring import KeyringWitness, fingerprint, MAX_KEYS
from .msp_restore import inspect_snapshot
from .msp_sqlite import encode
from .msp_witness import validate, HEX

QUERIES = (
    'SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name',
    'SELECT id,payload FROM checkpoint ORDER BY id',
    'SELECT id,epoch,active,admin,state FROM keyring ORDER BY id',
    'SELECT digest FROM used_keys ORDER BY digest',
)


def seal(db, key):
    mac = hmac.new(_key(key), b'qryptpath-keyring-seal-v3\x00', 'sha256')
    count = size = 0
    for query in QUERIES:
        mac.update(encode(query).encode() + b'\n')
        for row in db.execute(query):
            count += 1
            data = encode(row).encode() + b'\n'
            size += len(data)
            if count > MAX_KEYS+64 or size > 1024*1024:
                raise ValueError('keyring seal capacity')
            mac.update(data)
    return mac.hexdigest()


class SealedKeyring(KeyringWitness):
    def __init__(self, path, seal_key):
        self._seal_key = _key(seal_key)
        super().__init__(path)

    @classmethod
    def initialize(cls, path, snapshot, state_key, admin_key, approval_key, seal_key):
        state,admin,active,integrity = map(fingerprint,(state_key,admin_key,approval_key,seal_key))
        if len({state,admin,active,integrity}) != 4: raise ValueError('keys must be distinct')
        cp = validate(inspect_snapshot(snapshot,state_key))
        path = Path(path).resolve()
        os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        db = sqlite3.connect(path)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)')
            db.execute('INSERT INTO checkpoint VALUES(1,?)',(encode(cp),))
            db.execute('CREATE TABLE keyring(id INTEGER PRIMARY KEY CHECK(id=1), epoch INTEGER NOT NULL, active TEXT, admin TEXT NOT NULL, state TEXT NOT NULL)')
            db.execute('INSERT INTO keyring VALUES(1,1,?,?,?)',(active,admin,state))
            db.execute('CREATE TABLE used_keys(digest TEXT PRIMARY KEY NOT NULL)')
            db.execute('INSERT INTO used_keys VALUES(?)',(active,))
            db.execute('CREATE TABLE keyring_seal(id INTEGER PRIMARY KEY CHECK(id=1), mac TEXT NOT NULL)')
            db.execute('PRAGMA user_version=3')
            db.execute('INSERT INTO keyring_seal VALUES(1,?)',(seal(db,seal_key),))
            db.commit()
        finally: db.close()
        return cls(path,seal_key)

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self._path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=10)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (3,):
                raise ValueError('unsupported sealed keyring schema')
            rows = db.execute('SELECT id,mac FROM keyring_seal LIMIT 2').fetchall()
            if (len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not str or
                    not HEX.fullmatch(rows[0][1]) or not hmac.compare_digest(rows[0][1],seal(db,self._seal_key))):
                raise ValueError('keyring integrity mismatch')
            yield db
            db.execute('UPDATE keyring_seal SET mac=? WHERE id=1',(seal(db,self._seal_key),))
            db.commit()
        except BaseException:
            db.rollback(); raise
        finally: db.close()

    def change(self, admin_key, expected_epoch, new_key=None):
        if new_key is not None and hmac.compare_digest(fingerprint(new_key),fingerprint(self._seal_key)):
            raise ValueError('keys must be distinct')
        return super().change(admin_key,expected_epoch,new_key)
