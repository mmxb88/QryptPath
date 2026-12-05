"""Separate local checkpoint witness; its storage must be independently protected."""
import json
import os
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_restore import inspect_snapshot
from .msp_sqlite import encode, MAX_REV
from .msp_audit import CAPACITY

HEX = re.compile(r'[0-9a-f]{64}\Z')


def validate(cp):
    if type(cp) is not dict or set(cp) != {'schema','instance','sequence','audit_head','highwater','state_mac'}:
        raise ValueError('invalid checkpoint')
    if cp['schema'] != 'qryptpath-checkpoint-v1': raise ValueError('invalid checkpoint')
    for k in ('instance','audit_head','state_mac'):
        if type(cp[k]) is not str or not HEX.fullmatch(cp[k]): raise ValueError('invalid checkpoint')
    for k, limit in (('sequence',CAPACITY),('highwater',MAX_REV)):
        if type(cp[k]) is not int or not 0 <= cp[k] <= limit: raise ValueError('invalid checkpoint')
    return cp


class Witness:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.uri = self.path.as_uri()+'?mode=rw'
        self.read()

    @classmethod
    def initialize(cls, path, snapshot, key):
        cp = validate(inspect_snapshot(snapshot,key))
        path = Path(path).resolve()
        os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        db = sqlite3.connect(path)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)')
            db.execute('INSERT INTO checkpoint VALUES(1,?)',(encode(cp),))
            db.execute('PRAGMA user_version=1')
            db.commit()
        finally: db.close()
        return cls(path)

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.uri,uri=True,isolation_level=None,timeout=10)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (1,): raise ValueError('unsupported witness schema')
            yield db
            db.commit()
        except BaseException:
            db.rollback(); raise
        finally: db.close()

    @staticmethod
    def _read(db):
        rows = db.execute('SELECT id,payload FROM checkpoint LIMIT 2').fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not str or len(rows[0][1])>1024:
            raise ValueError('invalid witness state')
        return validate(json.loads(rows[0][1]))

    def read(self):
        with self._transaction() as db: return self._read(db)

    def advance(self, snapshot, key, expected):
        expected = dict(validate(expected))
        if self.path.samefile(snapshot): raise ValueError('snapshot is witness')
        with self._transaction() as db:
            current = self._read(db)
            if current != expected: raise ValueError('witness revision conflict')
            actual = validate(inspect_snapshot(snapshot,key,anchor=current))
            if actual != current:
                db.execute('UPDATE checkpoint SET payload=? WHERE id=1',(encode(actual),))
            return actual
