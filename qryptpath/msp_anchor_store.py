"""Trusted local reference store; pending transactions require explicit recovery."""
import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_keyring_anchor import _validate, qualify, guarded_change, guarded_apply
from .msp_sqlite import encode
from .msp_witness import HEX


class AnchorStore:
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.status()

    @classmethod
    def initialize(cls, path, registry, seal_key, trusted):
        trusted = qualify(registry, seal_key, trusted)
        path = Path(path).resolve()
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        db = sqlite3.connect(path)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE anchor(id INTEGER PRIMARY KEY CHECK(id=1), ref TEXT NOT NULL, pending TEXT)')
            db.execute('INSERT INTO anchor VALUES(1,?,NULL)', (encode(trusted),))
            db.execute('PRAGMA user_version=1')
            db.commit()
        finally: db.close()
        return cls(path)

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.path.as_uri()+'?mode=rw', uri=True, isolation_level=None, timeout=10)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (1,): raise ValueError('unsupported anchor schema')
            yield db
            db.commit()
        except BaseException:
            db.rollback(); raise
        finally: db.close()

    @staticmethod
    def _read(db):
        rows = db.execute('SELECT id,ref,pending FROM anchor LIMIT 2').fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or len(rows[0][1])>2048: raise ValueError('invalid anchor state')
        _, ref, pending = rows[0]
        if pending is not None and (type(pending) is not str or not HEX.fullmatch(pending)): raise ValueError('invalid pending ticket')
        return _validate(json.loads(ref)), pending

    def status(self):
        with self._transaction() as db:
            ref, pending = self._read(db)
            return dict(reference=ref, pending=pending, runtime_authorized=False)

    def _reserve(self, expected):
        expected = _validate(expected)
        with self._transaction() as db:
            ref, pending = self._read(db)
            if pending is not None: raise PermissionError('pending recovery required')
            if ref != expected: raise PermissionError('anchor conflict')
            ticket = secrets.token_hex(32)
            db.execute('UPDATE anchor SET pending=? WHERE id=1',(ticket,))
        return ticket

    def _execute(self, registry, seal_key, expected, operation):
        if self.path.samefile(registry): raise ValueError('registry is anchor')
        ticket = self._reserve(expected)
        with self._transaction() as db:
            ref, pending = self._read(db)
            if pending != ticket: raise PermissionError('reservation conflict')
            result = operation(ref)
            successor = qualify(registry, seal_key, result['next_reference'])
            db.execute('UPDATE anchor SET ref=?,pending=NULL WHERE id=1',(encode(successor),))
        return result

    def change(self, registry, seal_key, expected, admin_key, new_key=None):
        return self._execute(registry,seal_key,expected,lambda ref: guarded_change(registry,seal_key,ref,admin_key,new_key))

    def apply(self, registry, seal_key, expected, snapshot, state_key, approval_key, envelope, **kwargs):
        return self._execute(registry,seal_key,expected,lambda ref: guarded_apply(registry,seal_key,ref,snapshot,state_key,approval_key,envelope,**kwargs))

    def recover(self, registry, seal_key, ticket, approved):
        """Trusted operator only: explicitly approve exact observed state, never replay."""
        if self.path.samefile(registry): raise ValueError('registry is anchor')
        approved = _validate(approved)
        with self._transaction() as db:
            ref, pending = self._read(db)
            if pending is None or pending != ticket: raise PermissionError('reservation conflict')
            if (approved['checkpoint']['instance']!=ref['checkpoint']['instance'] or approved['epoch']<ref['epoch'] or approved['checkpoint']['sequence']<ref['checkpoint']['sequence']):
                raise PermissionError('recovery regression')
            qualify(registry, seal_key, approved)
            db.execute('UPDATE anchor SET ref=?,pending=NULL WHERE id=1',(encode(approved),))
        return dict(reference=approved, replay_executed=False, runtime_authorized=False)
