"""Version-two local security boundary with externally keyed, bounded audit."""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from .core import identifier, integer, plan
from .msp_sqlite import SQLitePortfolio, LIMIT, MAX_REV, encode, checksum
from .msp_sessions import token_hash

CAPACITY = 1024


def _prepare_provision(grants, audit_key, clock):
    if type(audit_key) is not bytes or len(audit_key) != 32: raise ValueError('invalid audit key')
    now = integer(clock(),0,MAX_REV-3600*10**9)
    rows = []; seen = set()
    for p,t,r in grants:
        k = (identifier(p),identifier(t))
        if k in seen or r not in ('viewer','editor'): raise ValueError('invalid grant')
        seen.add(k); rows.append((*k,r))
    keys = {p:secrets.token_hex(32) for p,t,r in rows}
    admin = secrets.token_hex(32); instance = secrets.token_hex(32)
    return rows, keys, admin, instance, now


def _provision_connection(db, audit_key, prepared):
    rows, keys, admin, instance, now = prepared
    db.executescript('''BEGIN IMMEDIATE;
        CREATE TABLE grants(principal TEXT,tenant TEXT,role TEXT,PRIMARY KEY(principal,tenant));
        CREATE TABLE revisions(tenant TEXT,revision INTEGER,payload TEXT,sha256 TEXT,PRIMARY KEY(tenant,revision));
        CREATE TABLE credentials(principal TEXT PRIMARY KEY,digest TEXT UNIQUE);
        CREATE TABLE sessions(digest TEXT PRIMARY KEY,principal TEXT,expires INTEGER);
        CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1),instance TEXT,highwater INTEGER,admin TEXT,seq INTEGER,head TEXT);
        CREATE TABLE audit(seq INTEGER PRIMARY KEY,observed INTEGER,event TEXT,outcome TEXT,actor TEXT,scope TEXT,mac TEXT);
        PRAGMA user_version=2;''')
    db.executemany('INSERT INTO grants VALUES(?,?,?)',rows)
    db.executemany('INSERT INTO credentials VALUES(?,?)',[(p,token_hash(k,'credential')) for p,k in keys.items()])
    head = hmac.digest(audit_key,encode(['genesis-v2',instance]).encode(),'sha256').hex()
    db.execute('INSERT INTO state VALUES(1,?,?,?,?,?)',(instance,now,token_hash(admin,'admin'),0,head))


class AuditedPortfolio:
    def __init__(self, path, audit_key, clock=time.time_ns):
        if type(audit_key) is not bytes or len(audit_key) != 32:
            raise ValueError('expected external 256-bit audit key')
        self._key = audit_key
        self._clock = clock
        self._uri = Path(path).resolve().as_uri() + '?mode=rw'
        with self._transaction() as db: self._verify(db)

    @classmethod
    def initialize(cls, path, grants, audit_key, clock=time.time_ns):
        prepared = _prepare_provision(grants, audit_key, clock)
        path = Path(path).resolve()
        os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        db = sqlite3.connect(path)
        try:
            _provision_connection(db, audit_key, prepared)
            db.commit()
        finally: db.close()
        return cls(path,audit_key,clock),prepared[1],prepared[2]

    @contextmanager
    def _transaction(self):
        db=sqlite3.connect(self._uri,uri=True,timeout=10,isolation_level=None)
        try:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (2,): raise ValueError('unsupported schema')
            yield db
            db.commit()
        except BaseException:
            db.rollback(); raise
        finally: db.close()

    def _mac(self, value):
        return hmac.digest(self._key,encode(value).encode(),'sha256').hex()

    def _verify(self, db):
        instance,seq,head = db.execute('SELECT instance,seq,head FROM state WHERE id=1').fetchone()
        integer(seq,0,CAPACITY)
        prev=self._mac(['genesis-v2',instance]); count=0
        for row in db.execute('SELECT seq,observed,event,outcome,actor,scope,mac FROM audit ORDER BY seq LIMIT ?', (CAPACITY+1,)):
            count+=1
            if row[0]!=count or not hmac.compare_digest(self._mac(['entry-v2',instance,prev,*row[:-1]]),row[-1]):
                raise ValueError('audit integrity mismatch')
            prev=row[-1]
        if count!=seq or not hmac.compare_digest(prev,head): raise ValueError('audit head mismatch')
        return instance,seq,head

    @contextmanager
    def _operation(self,event):
        error=None; meta=[None,None]
        with self._transaction() as db:
            instance,seq,prev=self._verify(db)
            if seq>=CAPACITY: raise PermissionError('audit capacity reached')
            now=integer(self._clock(),0,MAX_REV-3600*10**9)
            last=db.execute('SELECT highwater FROM state WHERE id=1').fetchone()[0]
            if now<last:
                error=PermissionError('clock rollback'); outcome='clock-rollback'
            else:
                db.execute('UPDATE state SET highwater=? WHERE id=1',(now,))
                db.execute('DELETE FROM sessions WHERE expires<=?',(now,))
                db.execute('SAVEPOINT op')
                try: yield db,now,meta
                except (PermissionError,ValueError) as exc:
                    db.execute('ROLLBACK TO op'); error=exc; outcome='denied'
                else: outcome='ok'
                db.execute('RELEASE op')
            row=[seq+1,now,event,outcome,*meta]
            mac=self._mac(['entry-v2',instance,prev,*row])
            db.execute('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',(*row,mac))
            db.execute('UPDATE state SET seq=?,head=? WHERE id=1',(seq+1,mac))
        if error is not None: raise error

    @staticmethod
    def _identity(db,token,now,meta):
        row=db.execute('SELECT s.principal FROM sessions s JOIN credentials c ON c.principal=s.principal WHERE s.digest=? AND s.expires>?',(token_hash(token,'session'),now)).fetchone()
        if row is None: raise PermissionError('access denied')
        meta[0]=row[0]; return row[0]

    def login(self,credential,ttl=900):
        with self._operation('login') as (db,now,meta):
            integer(ttl,1,3600)
            row=db.execute('SELECT principal FROM credentials WHERE digest=?',(token_hash(credential,'credential'),)).fetchone()
            if row is None: raise PermissionError('access denied')
            meta[0]=row[0]
            if db.execute('SELECT count(*) FROM sessions WHERE principal=?',row).fetchone()[0]>=16: raise PermissionError('session limit')
            token=secrets.token_hex(32)
            db.execute('INSERT INTO sessions VALUES(?,?,?)',(token_hash(token,'session'),row[0],now+ttl*10**9))
        return token

    def logout(self,token):
        with self._operation('logout') as (db,now,meta):
            self._identity(db,token,now,meta)
            db.execute('DELETE FROM sessions WHERE digest=?',(token_hash(token,'session'),))

    def rotate(self,credential):
        with self._operation('rotate') as (db,now,meta):
            row=db.execute('SELECT principal FROM credentials WHERE digest=?',(token_hash(credential,'credential'),)).fetchone()
            if row is None: raise PermissionError('access denied')
            meta[0]=row[0]; key=secrets.token_hex(32)
            db.execute('DELETE FROM sessions WHERE principal=?',row)
            db.execute('UPDATE credentials SET digest=? WHERE principal=?',(token_hash(key,'credential'),row[0]))
        return key

    def revoke(self,admin,principal):
        with self._operation('revoke') as (db,now,meta):
            if not hmac.compare_digest(token_hash(admin,'admin'),db.execute('SELECT admin FROM state WHERE id=1').fetchone()[0]): raise PermissionError('access denied')
            meta[0]='@admin'; meta[1]=identifier(principal)
            for table in ('sessions','credentials','grants'):
                db.execute('DELETE FROM '+table+' WHERE principal=?',(principal,))

    def _scope(self,db,now,meta,token,tenant,write=False):
        p=self._identity(db,token,now,meta); meta[1]=identifier(tenant)
        SQLitePortfolio._require(db,p,tenant,write)

    def read(self,token,tenant,revision=None):
        with self._operation('read') as (db,now,meta):
            self._scope(db,now,meta,token,tenant)
            if revision is not None: integer(revision,1,MAX_REV)
            result=SQLitePortfolio._record(db,tenant,revision)
        return result

    def assess(self,token,tenant,horizon,revision=None):
        with self._operation('assess') as (db,now,meta):
            self._scope(db,now,meta,token,tenant)
            if revision is not None: integer(revision,1,MAX_REV)
            row=SQLitePortfolio._record(db,tenant,revision)
            if row['document'] is None: raise ValueError('inventory missing')
            result=dict(tenant=tenant,revision=row['revision'],analysis=plan(row['document'],horizon),migration_ready=False,production_evidence_verified=False)
        return result

    def put(self,token,tenant,document,expected_revision):
        with self._operation('put') as (db,now,meta):
            self._scope(db,now,meta,token,tenant,True)
            integer(expected_revision,0,MAX_REV-1)
            if SQLitePortfolio._record(db,tenant)['revision']!=expected_revision: raise ValueError('revision conflict')
            plan(document,[60,120]); payload=encode(document)
            if len(payload)>LIMIT: raise ValueError('inventory byte limit')
            doc=json.loads(payload)
            if doc.get('tenant')!=tenant: raise ValueError('tenant scope mismatch')
            plan(doc,[60,120]); rev=expected_revision+1
            db.execute('INSERT INTO revisions VALUES(?,?,?,?)',(tenant,rev,payload,checksum(tenant,rev,payload)))
        return rev

    def checkpoint(self,admin,expected=None):
        """Local admin-only diagnostic, including when the audit capacity is full."""
        with self._transaction() as db:
            if not hmac.compare_digest(token_hash(admin,'admin'),db.execute('SELECT admin FROM state WHERE id=1').fetchone()[0]): raise PermissionError('access denied')
            instance,seq,head=self._verify(db)
            actual=(instance,seq,head)
            if expected is not None and expected!=actual: raise ValueError('checkpoint mismatch')
            return actual
