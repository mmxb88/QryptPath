"""Retire an activated audit generation before admitting another writer.

Trusted offline maintenance only. Schema 208 is never accepted as active.
Preserve the entire original history and activation seal. A single chosen
sealed candidate is authenticated by ID, genesis and exact encrypted bytes.
No successor activation or removal of historical data.
"""
import hmac
import json
from .msp_audit_activation import ActiveJournal,ACTIVE,_identity
from .msp_audit_successor import FIELDS,seal,key_check
from .msp_audit_retirement import _candidate
from .msp_mixed_audit_successor import mixed_context
from .msp_mixed_archive_catalog import _fields
from .msp_audit_archive import ordinary,parent_check
from .msp_archive_admission import _no_sidecars

RETIRED_ACTIVE=208
DOMAIN=b'QryptPath active generation retirement v1'
TABLES=('audit','head','predecessor','activation','retirement')
TRIGGERS={f'qp_active_retire_{table}_{verb.lower()}':
    f"CREATE TRIGGER qp_active_retire_{table}_{verb.lower()} BEFORE {verb} ON {table} BEGIN SELECT RAISE(ABORT,'retired active audit'); END"
    for table in TABLES for verb in ('INSERT','UPDATE','DELETE')}

def retirement_mac(key,source_fields,fields,count,head,genesis,digest,identity):
    raw=json.dumps([RETIRED_ACTIVE,*source_fields,*fields,count,head,genesis,digest,identity],
                   separators=(',',':')).encode('ascii')
    return hmac.digest(hmac.digest(key,DOMAIN,'sha256'),raw,'sha256')

class RetiredInspector:
    _scan=ActiveJournal._scan
    digest=ActiveJournal.digest

    def __init__(self,journal,fields,count,head,genesis,digest):
        self.journal=journal
        self._seed=journal._seed
        self._mac_key=journal._mac_key
        self.fields=fields
        self.count=count
        self.head=head
        self.genesis=genesis
        self.candidate_digest=digest

    def _check(self,db):
        j=self.journal
        j._authority()
        if _identity(j.path)!=j._identity or db.execute('PRAGMA user_version').fetchone()!=(RETIRED_ACTIVE,):
            raise ValueError('retired active identity or schema refused')
        if db.execute('SELECT singleton,'+','.join(FIELDS)+',mac FROM predecessor LIMIT 2').fetchall()!=[(1,*j._fields,seal(j._key,j._fields)[0])]:
            raise ValueError('retired active predecessor seal refused')
        if db.execute('SELECT singleton,digest,identity,mac FROM activation LIMIT 2').fetchall()!=[(1,j._digest,j._identity,j._activation)]:
            raise ValueError('retired active activation seal refused')
        mac=retirement_mac(j._key,j._fields,self.fields,self.count,self.head,self.genesis,self.candidate_digest,j._identity)
        if db.execute('SELECT singleton,successor_id,genesis,digest,mac FROM retirement LIMIT 2').fetchall()!=[(1,self.fields[-1],self.genesis,self.candidate_digest,mac)]:
            raise ValueError('active retirement winner refused')
        if dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'"))!=TRIGGERS:
            raise ValueError('active retirement fences refused')

    def verify(self,db):
        if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
            raise ValueError('retired active integrity refused')
        n,pending,head=self._scan(db)
        if pending or (n,head.hex())!=(self.count,self.head):
            raise ValueError('retired active history refused')

def retire_active_generation(journal,successor,new_key,entries,archives,catalog_key,stream,*,
                             expected_segments,expected_tip,generation_ids,successor_id,authorized=False):
    if authorized is not True:raise PermissionError('explicit active retirement required')
    if type(journal) is not ActiveJournal:raise ValueError('admitted active predecessor required')
    fields=mixed_context(entries,archives,catalog_key,stream,expected_segments=expected_segments,
                         expected_tip=expected_tip,generation_ids=generation_ids,successor_id=successor_id)
    key_check(new_key,catalog_key,archives)
    if not hmac.compare_digest(journal._key,archives[-1][1]) or journal._fields!=_fields(entries[:-1],stream,generation_ids[-1]):
        raise ValueError('active predecessor generation refused')
    dst=ordinary(successor)
    parent_check(dst)
    if dst==journal.path:raise ValueError('distinct successor required')
    # The admitted source handle already binds the physical identity. Permit
    # only bounded ordinary native rollback journal for interrupted retirement.
    if _identity(journal.path)!=journal._identity:raise ValueError('active identity refused')
    _no_sidecars(journal.path,rollback_recovery=True)
    count,head=entries[-1]['events'],entries[-1]['head']
    with journal.connection() as db:
        db.execute('BEGIN IMMEDIATE')
        genesis,digest=_candidate(dst,new_key,fields)
        inspector=RetiredInspector(journal,fields,count,head,genesis,digest)
        version=db.execute('PRAGMA user_version').fetchone()
        if version==(ACTIVE,):
            if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
                raise ValueError('active integrity refused')
            n,pending,last=journal._scan(db)
            if pending or (n,last.hex())!=(count,head):
                raise ValueError('active predecessor changed or unresolved')
            db.execute('CREATE TABLE retirement(singleton INTEGER PRIMARY KEY CHECK(singleton=1),successor_id TEXT NOT NULL,genesis TEXT NOT NULL,digest TEXT NOT NULL,mac BLOB NOT NULL)')
            db.execute('INSERT INTO retirement VALUES(1,?,?,?,?)',(successor_id,genesis,digest,
                retirement_mac(journal._key,journal._fields,fields,count,head,genesis,digest,journal._identity)))
            for sql in TRIGGERS.values():db.execute(sql)
            db.execute(f'PRAGMA user_version={RETIRED_ACTIVE}')
        elif version!=(RETIRED_ACTIVE,):raise ValueError('active retirement schema refused')
        inspector.verify(db)
    _no_sidecars(journal.path)
    with journal.connection() as db:
        db.execute('BEGIN')
        inspector.verify(db)
    return dict(retired=True,activated=False,successor_id=successor_id,successor_sha256=digest,
                predecessor_events=count,predecessor_head=head,cumulative_events=fields[2],
                external_freshness_verified=False)
