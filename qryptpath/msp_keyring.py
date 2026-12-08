"""Local version-2 witness with separate, revocable approval-key admission."""
import hashlib
import hmac
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from .msp_approval import _key, _instant, _payload
from .msp_restore import inspect_snapshot
from .msp_sqlite import encode
from .msp_witness import Witness, validate, HEX

MAX_KEYS = 1024


def fingerprint(key):
    return hashlib.sha256(b'qryptpath-keyring-v2:' + _key(key)).hexdigest()


@contextmanager
def _locked(path):
    db = sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=10)
    try:
        db.execute('PRAGMA synchronous=FULL')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN IMMEDIATE')
        if db.execute('PRAGMA user_version').fetchone() != (2,):
            raise ValueError('unsupported keyring schema')
        yield db
        db.commit()
    except BaseException:
        db.rollback(); raise
    finally:
        db.close()


def _state(db):
    rows = db.execute('SELECT id,epoch,active,admin,state FROM keyring LIMIT 2').fetchall()
    if len(rows) != 1 or rows[0][0] != 1:
        raise ValueError('keyring state missing or ambiguous')
    _, epoch, active, admin, state = rows[0]
    valid_digest = lambda value: type(value) is str and HEX.fullmatch(value) is not None
    if (type(epoch) is not int or not 1 <= epoch <= 2 * MAX_KEYS
            or not valid_digest(admin) or not valid_digest(state) or admin == state
            or (active is not None and not valid_digest(active))):
        raise ValueError('invalid keyring state')
    history = db.execute('SELECT digest FROM used_keys LIMIT ?', (MAX_KEYS + 1,)).fetchall()
    if not 1 <= len(history) <= MAX_KEYS or any(not valid_digest(row[0]) for row in history):
        raise ValueError('invalid keyring history')
    used = {row[0] for row in history}
    if len(used) != len(history) or admin in used or state in used:
        raise ValueError('invalid keyring history')
    if active is not None and active not in used:
        raise ValueError('active key absent from history')
    # Each admitted key advances the epoch once; each explicit revocation
    # advances it once more. A revoked final key requires one extra transition.
    revoked = int(active is None)
    if not len(used) + revoked <= epoch <= 2 * len(used) - 1 + revoked:
        raise ValueError('inconsistent keyring epoch')
    return epoch, active, admin, state


class KeyringWitness:
    def __init__(self,path):
        self._path=Path(path).resolve()
        self.status()

    @classmethod
    def initialize(cls,path,snapshot,state_key,admin_key,approval_key):
        state,admin,active=map(fingerprint,(state_key,admin_key,approval_key))
        if len({state,admin,active})!=3: raise ValueError('keys must be distinct')
        cp=validate(inspect_snapshot(snapshot,state_key))
        path=Path(path).resolve()
        os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        db=sqlite3.connect(path)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE checkpoint(id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)')
            db.execute('INSERT INTO checkpoint VALUES(1,?)',(encode(cp),))
            db.execute('CREATE TABLE keyring(id INTEGER PRIMARY KEY CHECK(id=1), epoch INTEGER NOT NULL, active TEXT, admin TEXT NOT NULL, state TEXT NOT NULL)')
            db.execute('INSERT INTO keyring VALUES(1,1,?,?,?)',(active,admin,state))
            db.execute('CREATE TABLE used_keys(digest TEXT PRIMARY KEY NOT NULL)')
            db.execute('INSERT INTO used_keys VALUES(?)',(active,))
            db.execute('PRAGMA user_version=2')
            db.commit()
        finally: db.close()
        return cls(path)

    def _transaction(self):
        return _locked(self._path)

    def status(self):
        with self._transaction() as db:
            epoch,active,_,_=_state(db)
            return dict(epoch=epoch,active=active is not None,checkpoint=Witness._read(db))

    def change(self,admin_key,expected_epoch,new_key=None):
        """Trusted administrator: revoke (None) or rotate to a never-used key."""
        with self._transaction() as db:
            epoch,active,admin,state=_state(db)
            if not hmac.compare_digest(fingerprint(admin_key),admin): raise PermissionError('admin denied')
            if type(expected_epoch) is not int or expected_epoch!=epoch: raise ValueError('key epoch conflict')
            if new_key is None:
                if active is None: raise ValueError('already revoked')
                new=None
            else:
                new=fingerprint(new_key)
                if new in (admin,state): raise ValueError('keys must be distinct')
                if db.execute('SELECT 1 FROM used_keys WHERE digest=?',(new,)).fetchone(): raise ValueError('key already used')
                if db.execute('SELECT count(*) FROM used_keys').fetchone()[0]>=MAX_KEYS: raise ValueError('key history capacity')
                db.execute('INSERT INTO used_keys VALUES(?)',(new,))
            db.execute('UPDATE keyring SET epoch=?,active=? WHERE id=1',(epoch+1,new))
            return epoch+1

    def apply(self,snapshot,state_key,approval_key,envelope,clock=time.time_ns):
        if self._path.samefile(snapshot): raise ValueError('snapshot is witness')
        if type(envelope) is not dict or set(envelope)!={'payload','mac'}: raise ValueError('invalid approval')
        p,mac=envelope['payload'],envelope['mac']
        if (type(p) is not dict or set(p)!={'purpose','previous','approved','issued','expires'} or
                p['purpose']!='qryptpath-recovery-v1' or type(mac) is not str or not HEX.fullmatch(mac)):
            raise ValueError('invalid approval')
        p=_payload(p['previous'],p['approved'],p['issued'],p['expires'])
        with self._transaction() as db:
            epoch,active,_,state=_state(db)
            if not hmac.compare_digest(fingerprint(state_key),state): raise PermissionError('state key denied')
            if active is None or not hmac.compare_digest(fingerprint(approval_key),active): raise PermissionError('approval key inactive')
            expected=hmac.digest(approval_key,encode(p).encode(),'sha256').hex()
            if not hmac.compare_digest(mac,expected): raise PermissionError('approval authentication failed')
            if not p['issued']<=_instant(clock())<p['expires']: raise PermissionError('approval outside validity')
            current=Witness._read(db)
            if current!=p['previous']: raise PermissionError('approval already used or stale')
            actual=validate(inspect_snapshot(snapshot,state_key,anchor=current))
            if actual!=p['approved']: raise PermissionError('approval snapshot mismatch')
            if not p['issued']<=_instant(clock())<p['expires']: raise PermissionError('approval outside validity')
            db.execute('UPDATE checkpoint SET payload=? WHERE id=1',(encode(actual),))
            return dict(checkpoint=actual,epoch=epoch,approval_consumed=True,runtime_authorized=False)
