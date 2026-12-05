"""Persistent backup policy with a dedicated external CAS trust reference."""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_backup_keys import initialize, reference, change, _admit
from .msp_backup_intent import stage, finish
from .msp_anchor_external import _ready
from .msp_sqlite import encode

SCHEMA = 'CREATE TABLE policy(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)'
LIMIT = 100000


class BackupRegistry:
    """External service must be dedicated to this registry and nonrollbackable.

    An error after claim leaves the service pending. No automatic retry or
    recovery. Earlier unguarded interfaces must be excluded by the caller.
    """
    def __init__(self, path, external):
        self.path = Path(path).resolve()
        self.external = external
        self.read()

    @classmethod
    def initialize(cls, path, external, key):
        policy = initialize(key)
        _ready(external, reference(policy))
        path = Path(path).resolve()
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        db = sqlite3.connect(path)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            db.execute(SCHEMA)
            db.execute('INSERT INTO policy VALUES(1,?)', (encode(policy),))
            db.execute('PRAGMA user_version=1')
            db.commit()
        finally:
            db.close()
        return cls(path, external)

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.path.as_uri()+'?mode=rw', uri=True, isolation_level=None, timeout=10)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (1,) or db.execute('SELECT type,name,sql FROM sqlite_master LIMIT 2').fetchall() != [('table','policy',SCHEMA)]:
                raise ValueError('invalid backup policy schema')
            rows = db.execute('SELECT id,CASE WHEN length(body)<=? THEN body END FROM policy LIMIT 2', (LIMIT,)).fetchall()
            if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not str:
                raise ValueError('invalid backup policy record')
            body = rows[0][1]
            policy = json.loads(body)
            ref = reference(policy)
            if encode(policy) != body:
                raise ValueError('noncanonical backup policy')
            current = _ready(self.external, ref)
            yield db, policy, current
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def read(self):
        with self._transaction() as (_, policy, current):
            if self.external.read() != current:
                raise PermissionError('external reference changed')
            return dict(policy=policy, reference=current[1], generation=current[0])

    def change(self, expected, *, new_key=None, revoke=None):
        with self._transaction() as (db, policy, current):
            if expected != current:
                raise PermissionError('stale registry reference')
            successor = change(policy, current[1], new_key=new_key, revoke=revoke)
            digest = reference(successor)
            ticket = self.external.claim(current)
            db.execute('UPDATE policy SET body=? WHERE id=1', (encode(successor),))
        self.external.finish(ticket, digest)
        return dict(policy=successor, reference=digest, generation=current[0]+1)

    def _backup(self, writing, data_dir, receipt_dir, name, state_key, backup_key, receipt_key, context, expected, raw=None):
        with self._transaction() as (_, policy, current):
            scoped = _admit(policy, current[1], backup_key, context, writing)
            ticket = self.external.claim(current)
            if writing:
                result = stage(data_dir, receipt_dir, name, raw, state_key, backup_key, receipt_key, scoped, expected)
            else:
                result = finish(data_dir, receipt_dir, name, state_key, backup_key, receipt_key, scoped, expected)
        self.external.finish(ticket, current[1])
        return result

    def stage(self, data_dir, receipt_dir, name, raw, state_key, backup_key, receipt_key, context, expected):
        return self._backup(True, data_dir, receipt_dir, name, state_key, backup_key, receipt_key, context, expected, raw)

    def finish(self, data_dir, receipt_dir, name, state_key, backup_key, receipt_key, context, expected):
        return self._backup(False, data_dir, receipt_dir, name, state_key, backup_key, receipt_key, context, expected)
