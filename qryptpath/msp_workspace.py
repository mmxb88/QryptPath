"""Single-operator local MSP workspace. Plaintext; not a tenant security boundary."""
import hashlib
import json
import sqlite3
from contextlib import contextmanager, closing
from datetime import datetime, timezone
from pathlib import Path
from .core import identifier, integer
from .msp_pilot import assess, CLASS_ORDER, MAX_BYTES

SCHEMA=1
MAX_REVISIONS=1000
SNAPSHOT_SCHEMA='''CREATE TABLE snapshots(
                tenant TEXT NOT NULL, revision INTEGER NOT NULL,
                created TEXT NOT NULL, source_hash TEXT NOT NULL,
                format TEXT NOT NULL, raw BLOB NOT NULL,
                lo INTEGER NOT NULL, hi INTEGER NOT NULL,
                PRIMARY KEY(tenant,revision))'''


class Workspace:
    def __init__(self,path):
        self.path=Path(path).absolute()
        if self.path.is_symlink() or not self.path.is_file():
            raise ValueError('existing workspace required')
        with self.connection() as db:
            if db.execute('PRAGMA user_version').fetchone()!=(SCHEMA,):
                raise ValueError('unsupported workspace schema')
            db.execute('SELECT tenant,revision FROM snapshots LIMIT 0')

    @classmethod
    def create(cls,path):
        path=Path(path).absolute()
        # Explicit creation, never replace an existing workspace.
        import os
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(SNAPSHOT_SCHEMA)
            db.execute('PRAGMA user_version=1')
        return cls(path)

    @contextmanager
    def connection(self):
        if self.path.is_symlink() or not self.path.is_file():
            raise ValueError('workspace unavailable')
        db=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,timeout=5)
        try:
            with db: yield db
        finally: db.close()

    def clients(self):
        with self.connection() as db:
            return [{'tenant':t,'revision':r} for t,r in db.execute(
                'SELECT tenant,MAX(revision) FROM snapshots GROUP BY tenant ORDER BY tenant')]

    def history(self,tenant):
        identifier(tenant)
        with self.connection() as db:
            return [{'revision':r,'created':c,'source_sha256':h,'horizon':[lo,hi]}
                    for r,c,h,lo,hi in db.execute(
                    'SELECT revision,created,source_hash,lo,hi FROM snapshots WHERE tenant=? ORDER BY revision DESC',(tenant,))]

    def save(self,tenant,raw,fmt,horizon,expected_revision):
        identifier(tenant)
        integer(expected_revision,0,MAX_REVISIONS-1)
        report=assess(raw,fmt,horizon,tenant if fmt=='csv' else None)
        if report['analysis']['tenant']!=tenant: raise ValueError('tenant mismatch')
        lo,hi=report['analysis']['horizon_months']
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            current=db.execute('SELECT COALESCE(MAX(revision),0) FROM snapshots WHERE tenant=?',(tenant,)).fetchone()[0]
            if current!=expected_revision: raise ValueError('revision conflict')
            if current>=MAX_REVISIONS: raise ValueError('revision limit')
            db.execute('INSERT INTO snapshots VALUES(?,?,?,?,?,?,?,?)',
                       (tenant,current+1,datetime.now(timezone.utc).isoformat(),
                        hashlib.sha256(raw).hexdigest(),fmt,raw,lo,hi))
        return current+1

    def read(self,tenant,revision):
        identifier(tenant)
        integer(revision,1,MAX_REVISIONS)
        with self.connection() as db:
            row=db.execute('SELECT created,source_hash,format,raw,lo,hi FROM snapshots WHERE tenant=? AND revision=?',(tenant,revision)).fetchone()
        if row is None: raise ValueError('revision not found')
        created,digest,fmt,raw,lo,hi=row
        if type(raw) is not bytes or len(raw)>MAX_BYTES or hashlib.sha256(raw).hexdigest()!=digest:
            raise ValueError('inventory integrity mismatch')
        report=assess(raw,fmt,[lo,hi],tenant if fmt=='csv' else None)
        if report['analysis']['tenant']!=tenant: raise ValueError('tenant mismatch')
        return dict(tenant=tenant,revision=revision,created=created,report=report)

    def compare(self,tenant,before,after):
        if type(before) is not int or type(after) is not int or before>=after:
            raise ValueError('ordered distinct revisions required')
        a=self.read(tenant,before)['report']
        b=self.read(tenant,after)['report']
        if a['analysis']['horizon_months']!=b['analysis']['horizon_months']:
            raise ValueError('comparison requires identical scenario horizon')
        old={r['id']:r for r in a['analysis']['assets']}
        new={r['id']:r for r in b['analysis']['assets']}
        common=sorted(old.keys() & new.keys())
        changes=[{'id':k,'before':old[k]['classification'],'after':new[k]['classification'],
                  'before_algorithm':old[k]['algorithm'],'after_algorithm':new[k]['algorithm']}
                 for k in common if (old[k]['classification'],old[k]['algorithm'],old[k]['role'])!=
                                    (new[k]['classification'],new[k]['algorithm'],new[k]['role'])]
        return dict(tenant=tenant,before=before,after=after,horizon=a['analysis']['horizon_months'],
                    added=sorted(new.keys()-old.keys()),removed=sorted(old.keys()-new.keys()),
                    changed=changes,retained=len(common),
                    before_counts=a['counts'],after_counts=b['counts'],
                    count_delta={k:b['counts'][k]-a['counts'][k] for k in CLASS_ORDER},
                    evidence_verified=False,migration_authorized=False,
                    limitation='Inventory differences only; removed assets and reported algorithms do not prove remediation.')
