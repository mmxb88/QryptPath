"""Local machine credentials and expiring sessions; no public HTTP interface."""
import hashlib
import re
import secrets
import time
from .core import identifier, integer, plan
from .msp_sqlite import SQLitePortfolio, LIMIT, MAX_REV, encode, checksum

TOKEN = re.compile(r'[0-9a-f]{64}\Z')


def token_hash(token, purpose):
    if type(token) is not str or not TOKEN.fullmatch(token):
        raise PermissionError('access denied')
    return hashlib.sha256((purpose + ':' + token).encode()).hexdigest()


class SessionPortfolio:
    def __init__(self, path, clock=time.time_ns):
        self._store = SQLitePortfolio(path)
        self._clock = clock
        with self._store._transaction() as db:
            db.execute('SELECT principal FROM credentials LIMIT 0')
            db.execute('SELECT expires FROM sessions LIMIT 0')

    @classmethod
    def initialize(cls, path, grants, clock=time.time_ns):
        grants = list(grants)
        store = SQLitePortfolio.initialize(path, grants)
        credentials = {p: secrets.token_hex(32) for p in sorted({p for p,t,r in grants})}
        with store._transaction(write=True) as db:
            db.execute('CREATE TABLE credentials(principal TEXT PRIMARY KEY NOT NULL, digest TEXT UNIQUE NOT NULL)')
            db.execute('CREATE TABLE sessions(digest TEXT PRIMARY KEY NOT NULL, principal TEXT NOT NULL, expires INTEGER NOT NULL)')
            db.executemany('INSERT INTO credentials VALUES(?,?)', [(p,token_hash(k,'credential')) for p,k in credentials.items()])
        return cls(path, clock), credentials

    def _now(self):
        return integer(self._clock(), 0, MAX_REV-3600*10**9)

    def login(self, credential, ttl=900):
        digest = token_hash(credential, 'credential')
        integer(ttl, 1, 3600)
        with self._store._transaction(write=True) as db:
            now = self._now()
            row = db.execute('SELECT principal FROM credentials WHERE digest=?',(digest,)).fetchone()
            if row is None: raise PermissionError('access denied')
            db.execute('DELETE FROM sessions WHERE expires<=?',(now,))
            if db.execute('SELECT count(*) FROM sessions WHERE principal=?',row).fetchone()[0]>=16:
                raise PermissionError('session limit')
            token = secrets.token_hex(32)
            db.execute('INSERT INTO sessions VALUES(?,?,?)',(token_hash(token,'session'),row[0],now+ttl*10**9))
            return token

    def _principal(self, db, token):
        row = db.execute('SELECT s.principal FROM sessions s JOIN credentials c ON c.principal=s.principal WHERE s.digest=? AND s.expires>?',(token_hash(token,'session'),self._now())).fetchone()
        if row is None: raise PermissionError('access denied')
        return row[0]

    def logout(self, token):
        with self._store._transaction(write=True) as db:
            self._principal(db, token)
            db.execute('DELETE FROM sessions WHERE digest=?',(token_hash(token,'session'),))

    def rotate_credential(self, credential):
        """Revoke all sessions and replace a credential using proof of possession."""
        with self._store._transaction(write=True) as db:
            row = db.execute('SELECT principal FROM credentials WHERE digest=?',(token_hash(credential,'credential'),)).fetchone()
            if row is None: raise PermissionError('access denied')
            new = secrets.token_hex(32)
            db.execute('DELETE FROM sessions WHERE principal=?',row)
            db.execute('UPDATE credentials SET digest=? WHERE principal=?',(token_hash(new,'credential'),row[0]))
            return new

    def read(self, token, tenant, revision=None):
        with self._store._transaction() as db:
            principal = self._principal(db, token)
            self._store._require(db, principal, tenant)
            if revision is not None: integer(revision,1,MAX_REV)
            return self._store._record(db,tenant,revision)

    def put(self, token, tenant, document, expected_revision):
        with self._store._transaction(write=True) as db:
            principal = self._principal(db, token)
            self._store._require(db, principal, tenant, True)
            integer(expected_revision,0,MAX_REV-1)
            current = self._store._record(db,tenant)['revision']
            if current != expected_revision: raise ValueError('revision conflict')
            plan(document,[60,120]); payload = encode(document)
            if len(payload)>LIMIT: raise ValueError('inventory byte limit')
            import json
            doc = json.loads(payload)
            if doc.get('tenant') != tenant: raise ValueError('tenant scope mismatch')
            plan(doc,[60,120]); revision=current+1
            db.execute('INSERT INTO revisions VALUES(?,?,?,?)',(tenant,revision,payload,checksum(tenant,revision,payload)))
            return revision

    def assess(self, token, tenant, horizon, revision=None):
        row = self.read(token,tenant,revision)
        if row['document'] is None: raise ValueError('inventory missing')
        return dict(tenant=tenant,revision=row['revision'],analysis=plan(row['document'],horizon),migration_ready=False,production_evidence_verified=False)
