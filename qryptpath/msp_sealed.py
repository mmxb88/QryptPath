"""Bounded, keyed SQLite state integrity for a trusted local provisioning context."""
import hmac
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from .msp_audit import AuditedPortfolio
from .msp_sqlite import encode

MAX_ROWS = 4096
MAX_BYTES = 32 * 1024 * 1024
QUERIES = (
    ('schema', 'SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name'),
    ('state', 'SELECT * FROM state ORDER BY id'),
    ('grants', 'SELECT * FROM grants ORDER BY principal,tenant'),
    ('credentials', 'SELECT * FROM credentials ORDER BY principal'),
    ('sessions', 'SELECT * FROM sessions ORDER BY digest'),
    ('revisions', 'SELECT * FROM revisions ORDER BY tenant,revision'),
    ('audit', 'SELECT * FROM audit ORDER BY seq'),
)


def seal(db, key):
    mac = hmac.new(key, b'qryptpath-state-v3\x00', 'sha256')
    count = size = 0
    for name, query in QUERIES:
        mac.update(encode(name).encode() + b'\n')
        for row in db.execute(query):
            count += 1
            if count > MAX_ROWS: raise ValueError('state row capacity')
            data = encode(row).encode() + b'\n'
            size += len(data)
            if size > MAX_BYTES: raise ValueError('state byte capacity')
            mac.update(data)
    return mac.hexdigest()


class SealedPortfolio(AuditedPortfolio):
    @classmethod
    def initialize(cls, path, grants, audit_key, clock=time.time_ns):
        # Only brand-new files; never silently reseal a preexisting database.
        # Provisioning must occur in a private directory without concurrent access.
        _, keys, admin = AuditedPortfolio.initialize(path, grants, audit_key, clock)
        db = sqlite3.connect(Path(path), isolation_level=None)
        try:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE state_seal(id INTEGER PRIMARY KEY CHECK(id=1), mac TEXT NOT NULL)')
            db.execute('PRAGMA user_version=3')
            db.execute('INSERT INTO state_seal VALUES(1,?)', (seal(db,audit_key),))
            db.commit()
        except BaseException:
            db.rollback(); raise
        finally:
            db.close()
        return cls(path,audit_key,clock),keys,admin

    @contextmanager
    def _transaction(self):
        db=sqlite3.connect(self._uri,uri=True,timeout=10,isolation_level=None)
        try:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA user_version').fetchone() != (3,): raise ValueError('unsupported schema')
            rows=db.execute('SELECT id,mac FROM state_seal LIMIT 2').fetchall()
            if len(rows)!=1 or rows[0][0]!=1 or not isinstance(rows[0][1],str) or not hmac.compare_digest(seal(db,self._key),rows[0][1]):
                raise ValueError('state integrity mismatch')
            yield db
            db.execute('UPDATE state_seal SET mac=? WHERE id=1',(seal(db,self._key),))
            db.commit()
        except BaseException:
            db.rollback(); raise
        finally:
            db.close()
