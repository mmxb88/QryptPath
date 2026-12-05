"""Local security candidate; all access must use this facade exclusively."""
import json
import secrets
import time
from contextlib import contextmanager
from .core import identifier, integer, plan
from .msp_sqlite import SQLitePortfolio, LIMIT, MAX_REV, encode, checksum
from .msp_sessions import SessionPortfolio, token_hash


class SecurePortfolio:
    def __init__(self, path, clock=time.time_ns):
        self._store = SQLitePortfolio(path)
        self._clock = clock
        with self._store._transaction() as db:
            if db.execute('SELECT count(*) FROM security_state').fetchone() != (1,):
                raise ValueError('security state missing')

    @classmethod
    def initialize(cls, path, grants, clock=time.time_ns):
        _, credentials = SessionPortfolio.initialize(path, grants, clock)
        admin = secrets.token_hex(32)
        store = SQLitePortfolio(path)
        with store._transaction(write=True) as db:
            db.execute('CREATE TABLE security_state(id INTEGER PRIMARY KEY CHECK(id=1), highwater INTEGER NOT NULL, admin TEXT NOT NULL)')
            db.execute('INSERT INTO security_state VALUES(1,?,?)', (integer(clock(),0,MAX_REV-3600*10**9),token_hash(admin,'admin')))
            db.execute('CREATE TABLE security_audit(seq INTEGER PRIMARY KEY, observed INTEGER NOT NULL, event TEXT NOT NULL, outcome TEXT NOT NULL)')
        return cls(path,clock), credentials, admin

    @contextmanager
    def _operation(self, event):
        # All operations serialize with revocation. Keep the watermark even on denial.
        error = None
        with self._store._transaction(write=True) as db:
            now = integer(self._clock(),0,MAX_REV-3600*10**9)
            last = db.execute('SELECT highwater FROM security_state WHERE id=1').fetchone()[0]
            if now < last:
                error = PermissionError('clock rollback')
                outcome = 'clock-rollback'
            else:
                db.execute('UPDATE security_state SET highwater=? WHERE id=1',(now,))
                db.execute('DELETE FROM sessions WHERE expires<=?',(now,))
                db.execute('SAVEPOINT operation')
                try:
                    yield db, now
                except (PermissionError, ValueError) as exc:
                    db.execute('ROLLBACK TO operation'); error = exc
                    outcome = 'denied'
                else:
                    outcome = 'ok'
                db.execute('RELEASE operation')
            db.execute('INSERT INTO security_audit(observed,event,outcome) VALUES(?,?,?)',(now,event,outcome))
        if error is not None: raise error

    @staticmethod
    def _principal(db, token, now):
        row = db.execute('SELECT s.principal FROM sessions s JOIN credentials c ON c.principal=s.principal WHERE s.digest=? AND s.expires>?',(token_hash(token,'session'),now)).fetchone()
        if row is None: raise PermissionError('access denied')
        return row[0]

    def login(self, credential, ttl=900):
        with self._operation('login') as (db,now):
            integer(ttl,1,3600)
            row = db.execute('SELECT principal FROM credentials WHERE digest=?',(token_hash(credential,'credential'),)).fetchone()
            if row is None: raise PermissionError('access denied')
            if db.execute('SELECT count(*) FROM sessions WHERE principal=?',row).fetchone()[0]>=16: raise PermissionError('session limit')
            token=secrets.token_hex(32)
            db.execute('INSERT INTO sessions VALUES(?,?,?)',(token_hash(token,'session'),row[0],now+ttl*10**9))
        return token

    def logout(self, token):
        with self._operation('logout') as (db,now):
            self._principal(db,token,now)
            db.execute('DELETE FROM sessions WHERE digest=?',(token_hash(token,'session'),))

    def revoke(self, admin, principal):
        with self._operation('revoke') as (db,now):
            if not secrets.compare_digest(token_hash(admin,'admin'),db.execute('SELECT admin FROM security_state WHERE id=1').fetchone()[0]): raise PermissionError('access denied')
            principal=identifier(principal)
            db.execute('DELETE FROM sessions WHERE principal=?',(principal,))
            db.execute('DELETE FROM credentials WHERE principal=?',(principal,))
            db.execute('DELETE FROM grants WHERE principal=?',(principal,))

    def read(self, token, tenant, revision=None):
        with self._operation('read') as (db,now):
            self._store._require(db,self._principal(db,token,now),tenant)
            if revision is not None: integer(revision,1,MAX_REV)
            result=self._store._record(db,tenant,revision)
        return result

    def put(self, token, tenant, document, expected_revision):
        with self._operation('put') as (db,now):
            self._store._require(db,self._principal(db,token,now),tenant,True)
            integer(expected_revision,0,MAX_REV-1)
            if self._store._record(db,tenant)['revision']!=expected_revision: raise ValueError('revision conflict')
            plan(document,[60,120]); payload=encode(document)
            if len(payload)>LIMIT: raise ValueError('inventory byte limit')
            doc=json.loads(payload)
            if doc.get('tenant')!=tenant: raise ValueError('tenant scope mismatch')
            plan(doc,[60,120]); rev=expected_revision+1
            db.execute('INSERT INTO revisions VALUES(?,?,?,?)',(tenant,rev,payload,checksum(tenant,rev,payload)))
        return rev
