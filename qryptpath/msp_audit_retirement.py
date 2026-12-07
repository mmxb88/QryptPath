"""Durable predecessor retirement, before successor activation.

Exclusive offline maintenance only. No live successor writes or deletion.
The retired database is the local single-winner authority; restoring an old
copy can bypass it. A trusted independent checkpoint is still required.
"""
import hmac
import json
from .msp_audit_successor import context,key_check,Prepared
from .msp_archive_admission import fingerprint
from .msp_audit_archive import ordinary,parent_check
from .msp_service_audit import AuditJournal,SCHEMA as LIVE_SCHEMA

RETIRED_SCHEMA=204
DOMAIN=b'QryptPath audit retirement v1'
TABLES=('audit','head','retirement')
TRIGGERS={f'qp_retire_{table}_{verb.lower()}':
    f"CREATE TRIGGER qp_retire_{table}_{verb.lower()} BEFORE {verb} ON {table} BEGIN SELECT RAISE(ABORT,'retired audit'); END"
    for table in TABLES for verb in ('INSERT','UPDATE','DELETE')}

def _mac(key,fields,count,head,genesis,digest):
    data=json.dumps([RETIRED_SCHEMA,*fields,count,head,genesis,digest],separators=(',',':')).encode('ascii')
    return hmac.digest(hmac.digest(key,DOMAIN,'sha256'),data,'sha256')

def _candidate(path,key,fields):
    before=fingerprint(path)
    proof=Prepared(path,key).verify(fields)
    after=fingerprint(path)
    if not hmac.compare_digest(before,after):
        raise ValueError('successor changed during admission')
    return proof['genesis'],after

def _verify_retired(db,j,fields,count,head,genesis,digest):
    valid,n,pending,last=j._scan(db)
    if not valid or pending or (n,last.hex())!=(count,head):
        raise ValueError('retired predecessor history refused')
    if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
        raise ValueError('retired predecessor integrity refused')
    rows=db.execute('SELECT singleton,successor_id,genesis,digest,mac FROM retirement LIMIT 2').fetchall()
    expected=(1,fields[-1],genesis,digest)
    if len(rows)!=1 or rows[0][:-1]!=expected or type(rows[0][-1]) is not bytes or not hmac.compare_digest(rows[0][-1],_mac(j._key,fields,count,head,genesis,digest)):
        raise ValueError('retirement winner or authentication refused')
    actual=dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'"))
    if actual!=TRIGGERS:
        raise ValueError('retirement write fences refused')

def retire_predecessor(source,successor,source_key,new_key,entries,archives,catalog_key,stream,*,expected_segments,expected_tip,successor_id,authorized=False):
    if authorized is not True:
        raise PermissionError('explicit offline retirement required')
    fields=context(entries,catalog_key,stream,archives,expected_segments,expected_tip,successor_id)
    key_check(new_key,catalog_key,archives)
    if type(source_key) is not bytes or not hmac.compare_digest(source_key,archives[-1][1]):
        raise ValueError('predecessor key mismatch')
    src=ordinary(source);parent_check(src)
    dst=ordinary(successor);parent_check(dst)
    if src==dst:
        raise ValueError('distinct successor required')
    count,head=entries[-1]['events'],fields[3]
    # Construct an inspector without admitting a retired schema as live.
    j=AuditJournal.__new__(AuditJournal)
    j.path=src
    j._key=source_key
    j._mac_key=hmac.digest(source_key,b'QryptPath MSP service audit v1','sha256')
    from .msp_encrypted_workspace import driver
    j._driver=driver()
    with j.connection() as db:
        db.execute('BEGIN IMMEDIATE')
        genesis,digest=_candidate(dst,new_key,fields)
        version=db.execute('PRAGMA user_version').fetchone()
        if version==(LIVE_SCHEMA,):
            valid,n,pending,last=j._scan(db)
            if not valid or pending or (n,last.hex())!=(count,head):
                raise ValueError('predecessor changed or unresolved')
            if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
                raise ValueError('predecessor integrity refused')
            db.execute('CREATE TABLE retirement(singleton INTEGER PRIMARY KEY CHECK(singleton=1),successor_id TEXT NOT NULL,genesis TEXT NOT NULL,digest TEXT NOT NULL,mac BLOB NOT NULL)')
            db.execute('INSERT INTO retirement VALUES(1,?,?,?,?)',(successor_id,genesis,digest,_mac(source_key,fields,count,head,genesis,digest)))
            for sql in TRIGGERS.values():db.execute(sql)
            db.execute(f'PRAGMA user_version={RETIRED_SCHEMA}')
        elif version!=(RETIRED_SCHEMA,):
            raise ValueError('predecessor schema refused')
        _verify_retired(db,j,fields,count,head,genesis,digest)
    # Reopen after commit: confirmation must survive a new connection.
    with j.connection() as db:
        db.execute('BEGIN')
        if db.execute('PRAGMA user_version').fetchone()!=(RETIRED_SCHEMA,):
            raise ValueError('retirement commit not proven')
        _verify_retired(db,j,fields,count,head,genesis,digest)
    return dict(retired=True,activated=False,successor_id=successor_id,successor_sha256=digest,
                predecessor_events=count,predecessor_head=head,external_freshness_verified=False)
