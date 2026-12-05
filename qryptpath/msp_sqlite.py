"""Persistent local portfolio. Requires trusted upstream identity and protected storage."""
import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .core import identifier, integer, plan

LIMIT = 8 * 1024 * 1024
MAX_REV = 2**63 - 1


_CANONICAL_ENCODER = json.JSONEncoder(sort_keys=True, separators=(',', ':'),
                                      ensure_ascii=True, allow_nan=False)


def encode(value):
    # The standard encoder keeps traversal state per invocation. Configuration
    # is fixed; no cached payload, digest, or authentication result.
    return _CANONICAL_ENCODER.encode(value)


def checksum(tenant, revision, payload):
    return hashlib.sha256(encode([tenant, revision, payload]).encode()).hexdigest()


class SQLitePortfolio:
    def __init__(self, path):
        self._uri = Path(path).resolve().as_uri() + '?mode=rw'
        with self._transaction() as db:
            if db.execute('PRAGMA user_version').fetchone() != (1,):
                raise ValueError('unsupported schema')

    @classmethod
    def initialize(cls, path, grants):
        rows = []; seen = set()
        for principal, tenant, role in grants:
            key = (identifier(principal), identifier(tenant))
            if key in seen or role not in ('viewer', 'editor'):
                raise ValueError('invalid grant')
            seen.add(key); rows.append((*key, role))
        path = Path(path).resolve()
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        db = sqlite3.connect(path)
        try:
            db.executescript("""BEGIN IMMEDIATE;
                CREATE TABLE grants(principal TEXT NOT NULL, tenant TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('viewer','editor')), PRIMARY KEY(principal,tenant));
                CREATE TABLE revisions(tenant TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0),
                    payload TEXT NOT NULL, sha256 TEXT NOT NULL, PRIMARY KEY(tenant,revision));
                PRAGMA user_version=1;""")
            db.executemany('INSERT INTO grants VALUES(?,?,?)', rows)
            db.commit()
        finally:
            db.close()
        return cls(path)

    @contextmanager
    def _transaction(self, write=False):
        db = sqlite3.connect(self._uri, uri=True, timeout=10, isolation_level=None)
        try:
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _require(db, principal, tenant, write=False):
        row = db.execute('SELECT role FROM grants WHERE principal=? AND tenant=?',
                         (identifier(principal), identifier(tenant))).fetchone()
        if row is None or row[0] not in ('viewer','editor') or (write and row[0] != 'editor'):
            raise PermissionError('access denied')

    @staticmethod
    def _record(db, tenant, revision=None):
        query = 'SELECT revision,payload,sha256 FROM revisions WHERE tenant=?'
        row = db.execute(query + ' ORDER BY revision DESC LIMIT 1', (tenant,)).fetchone() if revision is None else db.execute(query + ' AND revision=?', (tenant,revision)).fetchone()
        if row is None:
            if revision is not None: raise ValueError('revision missing')
            return dict(tenant=tenant, revision=0, document=None)
        rev, payload, digest = row
        if len(payload) > LIMIT or checksum(tenant, rev, payload) != digest:
            raise ValueError('stored revision integrity mismatch')
        doc = json.loads(payload)
        if not isinstance(doc, dict) or doc.get('tenant') != tenant:
            raise ValueError('stored tenant mismatch')
        plan(doc, [60,120])
        return dict(tenant=tenant, revision=rev, document=doc)

    def tenants(self, principal):
        with self._transaction() as db:
            return [r[0] for r in db.execute('SELECT tenant FROM grants WHERE principal=? ORDER BY tenant', (identifier(principal),))]

    def read(self, principal, tenant, revision=None):
        with self._transaction() as db:
            self._require(db, principal, tenant)
            if revision is not None: integer(revision, 1, MAX_REV)
            return self._record(db, tenant, revision)

    def put(self, principal, tenant, document, expected_revision):
        with self._transaction(write=True) as db:
            self._require(db, principal, tenant, True)
            integer(expected_revision, 0, MAX_REV-1)
            current = self._record(db, tenant)['revision']
            if current != expected_revision: raise ValueError('revision conflict')
            plan(document, [60,120])
            payload = encode(document)
            if len(payload) > LIMIT: raise ValueError('inventory byte limit')
            doc = json.loads(payload)
            if doc.get('tenant') != tenant: raise ValueError('tenant scope mismatch')
            plan(doc, [60,120])
            revision = current + 1
            db.execute('INSERT INTO revisions VALUES(?,?,?,?)', (tenant,revision,payload,checksum(tenant,revision,payload)))
            return revision

    def assess(self, principal, tenant, horizon, revision=None):
        row = self.read(principal, tenant, revision)
        if row['document'] is None: raise ValueError('inventory missing')
        return dict(tenant=tenant, revision=row['revision'], analysis=plan(row['document'], horizon),
                    migration_ready=False, production_evidence_verified=False)
