"""Authenticate the local intent store; whole-file rollback remains out of scope."""
import hmac
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_anchor_cancel import CancellableIntentStore, CAPACITY
from .msp_approval import _key
from .msp_keyring import fingerprint
from .msp_keyring_anchor import qualify
from .msp_sqlite import encode
from .msp_witness import HEX

QUERIES = (
    'SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name',
    'SELECT id,ref,pending,key_id FROM intent_anchor ORDER BY id',
    'SELECT id,phase FROM lifecycle ORDER BY id',
    'SELECT mac FROM cancelled ORDER BY mac',
)


def seal(db,key):
    mac = hmac.new(_key(key),b'qryptpath-intent-store-seal-v4\x00','sha256')
    count = size = 0
    for query in QUERIES:
        mac.update(encode(query).encode()+b'\n')
        for row in db.execute(query):
            count += 1
            data = encode(row).encode()+b'\n'
            size += len(data)
            if count > CAPACITY+64 or size > 1024*1024:
                raise ValueError('intent seal capacity')
            mac.update(data)
    return mac.hexdigest()


class SealedIntentStore(CancellableIntentStore):
    def __init__(self,path,intent_key,anchor_key):
        self._anchor_key = _key(anchor_key)
        if hmac.compare_digest(_key(intent_key),self._anchor_key): raise ValueError('keys must be distinct')
        super().__init__(path,intent_key)

    @classmethod
    def initialize(cls,path,registry,seal_key,intent_key,anchor_key,trusted):
        if len(set(map(fingerprint,(seal_key,intent_key,anchor_key)))) != 3: raise ValueError('keys must be distinct')
        trusted = qualify(registry,seal_key,trusted)
        path = Path(path).resolve()
        os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        db = sqlite3.connect(path)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE intent_anchor(id INTEGER PRIMARY KEY CHECK(id=1), ref TEXT NOT NULL, pending TEXT, key_id TEXT NOT NULL)')
            db.execute('INSERT INTO intent_anchor VALUES(1,?,NULL,?)',(encode(trusted),fingerprint(intent_key)))
            db.execute('CREATE TABLE lifecycle(id INTEGER PRIMARY KEY CHECK(id=1), phase TEXT NOT NULL)')
            db.execute("INSERT INTO lifecycle VALUES(1,'idle')")
            db.execute('CREATE TABLE cancelled(mac TEXT PRIMARY KEY NOT NULL)')
            db.execute('CREATE TABLE anchor_seal(id INTEGER PRIMARY KEY CHECK(id=1), mac TEXT NOT NULL)')
            db.execute('PRAGMA user_version=4')
            db.execute('INSERT INTO anchor_seal VALUES(1,?)',(seal(db,anchor_key),))
            db.commit()
        finally: db.close()
        return cls(path,intent_key,anchor_key)

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=10)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (4,): raise ValueError('unsupported sealed intent schema')
            rows = db.execute('SELECT id,mac FROM anchor_seal LIMIT 2').fetchall()
            if (len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not str or
                    not HEX.fullmatch(rows[0][1]) or not hmac.compare_digest(rows[0][1],seal(db,self._anchor_key))):
                raise ValueError('intent store integrity mismatch')
            yield db
            db.execute('UPDATE anchor_seal SET mac=? WHERE id=1',(seal(db,self._anchor_key),))
            db.commit()
        except BaseException:
            db.rollback(); raise
        finally: db.close()

    def _distinct(self,*keys):
        if any(hmac.compare_digest(_key(k),self._anchor_key) for k in keys if k is not None):
            raise ValueError('keys must be distinct')

    def change(self,registry,seal_key,envelope,admin_key,new_key=None):
        self._distinct(seal_key,admin_key,new_key)
        return super().change(registry,seal_key,envelope,admin_key,new_key)

    def apply(self,registry,seal_key,envelope,snapshot,state_key,approval_key,approval,**kwargs):
        self._distinct(seal_key,state_key,approval_key)
        return super().apply(registry,seal_key,envelope,snapshot,state_key,approval_key,approval,**kwargs)

    def cancel(self,registry,seal_key,envelope,authorization):
        self._distinct(seal_key)
        return super().cancel(registry,seal_key,envelope,authorization)

    def recover(self,registry,seal_key):
        self._distinct(seal_key)
        return super().recover(registry,seal_key)
