"""Pre-authorized exact successor; ambiguous interrupted operations stay blocked."""
import hmac
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_approval import _key
from .msp_keyring import fingerprint
from .msp_keyring_anchor import _Guarded, _validate, _match, qualify
from .msp_sqlite import encode
from .msp_witness import HEX


def _payload(previous, successor):
    p, s = _validate(previous), _validate(successor)
    a, b = p['checkpoint'], s['checkpoint']
    if a['instance'] != b['instance'] or p['mac'] == s['mac']:
        raise ValueError('invalid successor')
    if not ((s['epoch'] == p['epoch']+1 and a == b) or
            (s['epoch'] == p['epoch'] and b['sequence'] > a['sequence'] and b['highwater'] >= a['highwater'])):
        raise ValueError('invalid successor')
    return dict(purpose='qryptpath-anchor-intent-v1', previous=p, successor=s)


def issue_intent(key, previous, successor):
    p = _payload(previous,successor)
    return dict(payload=p, mac=hmac.digest(_key(key),encode(p).encode(),'sha256').hex())


def verify(key, envelope):
    if type(envelope) is not dict or set(envelope) != {'payload','mac'}:
        raise ValueError('invalid intent')
    p, mac = envelope['payload'], envelope['mac']
    if (type(p) is not dict or set(p) != {'purpose','previous','successor'} or
            p['purpose'] != 'qryptpath-anchor-intent-v1' or type(mac) is not str or not HEX.fullmatch(mac)):
        raise ValueError('invalid intent')
    expected = issue_intent(key,p['previous'],p['successor'])
    if not hmac.compare_digest(mac,expected['mac']): raise PermissionError('intent authentication failed')
    return expected


class _Exact(_Guarded):
    def __init__(self,path,seal_key,previous,successor):
        super().__init__(path,seal_key,previous)
        self.successor = successor

    @contextmanager
    def _transaction(self):
        from .msp_keyring_anchor import _reference, seal
        with super()._transaction() as db:
            yield db
            _match(_reference(db,seal(db,self._seal_key)),self.successor)


class IntentStore:
    def __init__(self,path,intent_key):
        self.path = Path(path).resolve()
        self._key = _key(intent_key)
        self.status()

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
            db.execute('PRAGMA user_version=2')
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
            if db.execute('PRAGMA user_version').fetchone() != (2,): raise ValueError('unsupported intent schema')
            yield db
            db.commit()
        except BaseException:
            db.rollback(); raise
        finally: db.close()

    def _read(self,db):
        rows = db.execute('SELECT id,ref,pending,key_id FROM intent_anchor LIMIT 2').fetchall()
        if len(rows)!=1 or rows[0][0]!=1: raise ValueError('invalid intent store')
        _, ref, pending, key_id = rows[0]
        if not hmac.compare_digest(fingerprint(self._key),key_id): raise PermissionError('intent key denied')
        if len(ref)>2048 or (pending is not None and len(pending)>4096): raise ValueError('intent store capacity')
        ref = _validate(json.loads(ref))
        if pending is not None:
            pending = verify(self._key,json.loads(pending))
            _match(ref,pending['payload']['previous'])
        return ref,pending

    def status(self):
        with self._transaction() as db:
            ref,pending = self._read(db)
            return dict(reference=ref,pending=pending,runtime_authorized=False)

    def reserve(self,envelope):
        envelope = verify(self._key,envelope)
        with self._transaction() as db:
            ref,pending = self._read(db)
            if pending is not None: raise PermissionError('pending recovery required')
            _match(ref,envelope['payload']['previous'])
            db.execute('UPDATE intent_anchor SET pending=? WHERE id=1',(encode(envelope),))
        return envelope

    def _execute(self,registry,seal_key,envelope,operation):
        if self.path.samefile(registry): raise ValueError('registry is anchor')
        if hmac.compare_digest(_key(seal_key),self._key): raise ValueError('keys must be distinct')
        envelope = self.reserve(envelope)
        with self._transaction() as db:
            ref,pending = self._read(db)
            if pending != envelope: raise PermissionError('intent conflict')
            successor = pending['payload']['successor']
            result = operation(_Exact(registry,seal_key,ref,successor))
            qualify(registry,seal_key,successor)
            db.execute('UPDATE intent_anchor SET ref=?,pending=NULL WHERE id=1',(encode(successor),))
        return result

    def change(self,registry,seal_key,envelope,admin_key,new_key=None):
        if any(hmac.compare_digest(_key(k),self._key) for k in (admin_key,new_key) if k is not None): raise ValueError('keys must be distinct')
        return self._execute(registry,seal_key,envelope,lambda g:g.change(admin_key,g._expected['epoch'],new_key))

    def apply(self,registry,seal_key,envelope,snapshot,state_key,approval_key,approval,**kwargs):
        if any(hmac.compare_digest(_key(k),self._key) for k in (state_key,approval_key)): raise ValueError('keys must be distinct')
        return self._execute(registry,seal_key,envelope,lambda g:g.apply(snapshot,state_key,approval_key,approval,**kwargs))

    def recover(self,registry,seal_key):
        if self.path.samefile(registry): raise ValueError('registry is anchor')
        if hmac.compare_digest(_key(seal_key),self._key): raise ValueError('keys must be distinct')
        with self._transaction() as db:
            ref,pending = self._read(db)
            if pending is None: raise PermissionError('no pending intent')
            successor = pending['payload']['successor']
            qualify(registry,seal_key,successor)
            db.execute('UPDATE intent_anchor SET ref=?,pending=NULL WHERE id=1',(encode(successor),))
        return dict(reference=successor,replay_executed=False,runtime_authorized=False)
