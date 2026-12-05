"""Cancel only before durable dispatch, under exclusive trusted-store access."""
import hmac
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_anchor_intent import IntentStore, verify, _Exact
from .msp_approval import _key
from .msp_keyring import fingerprint
from .msp_keyring_anchor import _match, qualify
from .msp_sqlite import encode

CAPACITY = 1024


def cancellation(key, envelope):
    envelope = verify(key, envelope)
    return hmac.digest(_key(key), encode(['qryptpath-cancel-v1', envelope]).encode(), 'sha256').hex()


class CancellableIntentStore(IntentStore):
    @classmethod
    def initialize(cls,path,registry,seal_key,intent_key,trusted):
        if hmac.compare_digest(_key(seal_key),_key(intent_key)): raise ValueError('keys must be distinct')
        trusted = qualify(registry,seal_key,trusted)
        path = Path(path).resolve()
        os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        db = sqlite3.connect(path)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE intent_anchor(id INTEGER PRIMARY KEY CHECK(id=1), ref TEXT NOT NULL, pending TEXT, key_id TEXT NOT NULL)')
            db.execute('INSERT INTO intent_anchor VALUES(1,?,NULL,?)',(encode(trusted),fingerprint(intent_key)))
            db.execute('CREATE TABLE lifecycle(id INTEGER PRIMARY KEY CHECK(id=1), phase TEXT NOT NULL)')
            db.execute("INSERT INTO lifecycle VALUES(1,'idle')")
            db.execute('CREATE TABLE cancelled(mac TEXT PRIMARY KEY NOT NULL)')
            db.execute('PRAGMA user_version=3')
            db.commit()
        finally: db.close()
        return cls(path,intent_key)

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=10)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (3,): raise ValueError('unsupported cancellation schema')
            yield db
            db.commit()
        except BaseException:
            db.rollback(); raise
        finally: db.close()

    def _current(self,db):
        ref,pending = self._read(db)
        rows = db.execute('SELECT id,phase FROM lifecycle LIMIT 2').fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or rows[0][1] not in ('idle','reserved','dispatched'):
            raise ValueError('invalid lifecycle')
        phase = rows[0][1]
        if (pending is None) != (phase == 'idle'): raise ValueError('inconsistent lifecycle')
        return ref,pending,phase

    def status(self):
        with self._transaction() as db:
            ref,pending,phase = self._current(db)
            return dict(reference=ref,pending=pending,phase=phase,runtime_authorized=False)

    def reserve(self,envelope):
        envelope = verify(self._key,envelope)
        with self._transaction() as db:
            ref,pending,phase = self._current(db)
            if phase!='idle': raise PermissionError('pending recovery required')
            _match(ref,envelope['payload']['previous'])
            if db.execute('SELECT 1 FROM cancelled WHERE mac=?',(envelope['mac'],)).fetchone():
                raise PermissionError('intent cancelled')
            db.execute('UPDATE intent_anchor SET pending=? WHERE id=1',(encode(envelope),))
            db.execute("UPDATE lifecycle SET phase='reserved' WHERE id=1")
        return envelope

    def _dispatch(self,envelope):
        with self._transaction() as db:
            _,pending,phase = self._current(db)
            if phase!='reserved' or pending!=envelope: raise PermissionError('dispatch conflict')
            db.execute("UPDATE lifecycle SET phase='dispatched' WHERE id=1")

    def _execute(self,registry,seal_key,envelope,operation):
        if self.path.samefile(registry): raise ValueError('registry is anchor')
        if hmac.compare_digest(_key(seal_key),self._key): raise ValueError('keys must be distinct')
        envelope = self.reserve(envelope)
        self._dispatch(envelope)
        with self._transaction() as db:
            ref,pending,phase = self._current(db)
            if phase!='dispatched' or pending!=envelope: raise PermissionError('dispatch conflict')
            successor = pending['payload']['successor']
            result = operation(_Exact(registry,seal_key,ref,successor))
            qualify(registry,seal_key,successor)
            self._finish(db,successor)
        return result

    @staticmethod
    def _finish(db,ref):
        db.execute('UPDATE intent_anchor SET ref=?,pending=NULL WHERE id=1',(encode(ref),))
        db.execute("UPDATE lifecycle SET phase='idle' WHERE id=1")

    def cancel(self,registry,seal_key,envelope,authorization):
        if self.path.samefile(registry): raise ValueError('registry is anchor')
        if hmac.compare_digest(_key(seal_key),self._key): raise ValueError('keys must be distinct')
        envelope = verify(self._key,envelope)
        if type(authorization) is not str or len(authorization)!=64 or not hmac.compare_digest(authorization,cancellation(self._key,envelope)):
            raise PermissionError('cancellation denied')
        with self._transaction() as db:
            ref,pending,phase = self._current(db)
            if phase!='reserved' or pending!=envelope: raise PermissionError('cancellation unavailable')
            qualify(registry,seal_key,ref)
            if db.execute('SELECT count(*) FROM cancelled').fetchone()[0]>=CAPACITY: raise ValueError('cancellation history capacity')
            db.execute('INSERT INTO cancelled VALUES(?)',(envelope['mac'],))
            self._finish(db,ref)
        return dict(reference=ref,cancelled=True,runtime_authorized=False)

    def recover(self,registry,seal_key):
        if self.path.samefile(registry): raise ValueError('registry is anchor')
        if hmac.compare_digest(_key(seal_key),self._key): raise ValueError('keys must be distinct')
        with self._transaction() as db:
            _,pending,phase = self._current(db)
            if phase!='dispatched': raise PermissionError('no dispatched intent')
            successor = pending['payload']['successor']
            qualify(registry,seal_key,successor)
            self._finish(db,successor)
        return dict(reference=successor,replay_executed=False,runtime_authorized=False)
