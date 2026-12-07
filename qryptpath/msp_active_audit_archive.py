"""Non-destructive archive of an activated audit segment (schema 207).

Preserves original rows, nonzero genesis, predecessor seal and event MACs.
Caller must independently retain the expected generation fields, count and
head, and provision distinct keys and private directories. No retirement,
activation, deletion or automatic rotation; legacy schema 202 is not reused.
"""
import hmac
import json
import os
from pathlib import Path
from .msp_audit_activation import ActiveJournal,DOMAIN as EVENT_DOMAIN
from .msp_audit_successor import FIELDS,seal
from .msp_audit_archive import ordinary,parent_check,key_pair,ROWS
from .msp_archive_admission import fingerprint,_no_sidecars
from .msp_archive_chain import HEX64,ZERO,MAX_SEGMENTS
from .msp_service_audit import MAX_EVENTS
from .msp_encrypted_workspace import EncryptedWorkspace,driver
from .msp_audit_digest import digest

SCHEMA=207
DOMAIN=b'QryptPath active audit archive v1'

def _hex(v):
    return type(v) is str and HEX64.fullmatch(v) is not None and v!=ZERO

def _anchors(fields,count,head):
    if type(fields) is not tuple or len(fields)!=len(FIELDS):
        raise ValueError('independent generation anchor required')
    stream,ordinal,prior,predecessor,tip,archive,successor=fields
    if not all(_hex(v) for v in (stream,predecessor,tip,archive,successor)):
        raise ValueError('generation digest refused')
    if type(ordinal) is not int or not 2<=ordinal<=MAX_SEGMENTS+1 or type(prior) is not int or not ordinal-1<=prior<=(ordinal-1)*MAX_EVENTS:
        raise ValueError('generation range refused')
    if type(count) is not int or not 1<=count<=MAX_EVENTS or not _hex(head):
        raise ValueError('independent nonempty segment anchor required')

def _manifest(key,fields,count,head,genesis):
    data=json.dumps([SCHEMA,*fields,count,head,genesis],separators=(',',':')).encode('ascii')
    return hmac.digest(hmac.digest(key,DOMAIN,'sha256'),data,'sha256')

class ActiveArchive:
    connection=EncryptedWorkspace.connection
    digest=digest
    _scan=ActiveJournal._scan

    def __init__(self,path,source_key,archive_key):
        key_pair(source_key,archive_key)
        self.path=ordinary(path)
        parent_check(self.path)
        self._key=archive_key
        self._source_key=source_key
        self._driver=driver()

    def verify(self,*,expected_fields,expected_count,expected_head):
        _anchors(expected_fields,expected_count,expected_head)
        before=fingerprint(self.path)
        # Each verification uses an isolated scanner instance; do not mutate
        # the caller's object or share per-verification state across threads.
        scan=ActiveArchive(self.path,self._source_key,self._key)
        scan._fields=expected_fields
        scan._count=expected_count
        scan._head=expected_head
        scan._seal,scan._seed=seal(self._source_key,expected_fields)
        scan._mac_key=hmac.digest(self._source_key,EVENT_DOMAIN+b' event '+scan._seed,'sha256')
        with scan.connection() as db:
            db.execute('BEGIN')
            if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
                raise ValueError('active archive integrity refused')
            count,pending,head=scan._scan(db)
            if pending or (count,head.hex())!=(expected_count,expected_head):
                raise ValueError('active archive anchor mismatch')
        after=fingerprint(self.path)
        if not hmac.compare_digest(before,after):
            raise ValueError('active archive changed during verification')
        return dict(valid=True,events=count,head=head.hex(),genesis=scan._seed.hex(),
                    cumulative_events=expected_fields[2]+count,archive_sha256=after,
                    unresolved_intents=0,external_freshness_verified=False)

    def _check(self,db):
        if db.execute('PRAGMA user_version').fetchone()!=(SCHEMA,):
            raise ValueError('active archive schema refused')
        rows=db.execute('SELECT singleton,'+','.join(FIELDS)+',mac FROM predecessor LIMIT 2').fetchall()
        if rows!=[(1,*self._fields,self._seal)]:
            raise ValueError('active archive predecessor refused')
        expected=_manifest(self._key,self._fields,self._count,self._head,self._seed.hex())
        rows=db.execute('SELECT singleton,events,head,genesis,mac FROM archive_manifest LIMIT 2').fetchall()
        if len(rows)!=1 or rows[0][:-1]!=(1,self._count,self._head,self._seed.hex()) or type(rows[0][-1]) is not bytes or not hmac.compare_digest(rows[0][-1],expected):
            raise ValueError('active archive manifest refused')

def create_active_archive(journal,destination,archive_key,*,expected_fields,expected_count,expected_head,authorized=False):
    if authorized is not True:raise PermissionError('explicit offline active archive authorization required')
    if type(journal) is not ActiveJournal:raise ValueError('activated source required')
    key_pair(journal._key,archive_key)
    _anchors(expected_fields,expected_count,expected_head)
    if journal._fields!=expected_fields:raise ValueError('source generation mismatch')
    dst=Path(destination).absolute()
    parent_check(dst)
    if os.path.lexists(dst):raise ValueError('new active archive destination required')
    _no_sidecars(journal.path)
    _no_sidecars(dst)
    # Hold source write reservation throughout copy and readback. The
    # original journal remains active; a later append invalidates the
    # snapshot as a retirement candidate, but not as a historical archive.
    with journal.connection() as old:
        old.execute('BEGIN IMMEDIATE')
        if old.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or old.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
            raise ValueError('active source integrity refused')
        count,pending,head=journal._scan(old)
        if pending or (count,head.hex())!=(expected_count,expected_head):
            raise ValueError('resolved exact source anchor required')
        fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        arc=ActiveArchive(dst,journal._key,archive_key)
        with arc.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE audit(seq INTEGER PRIMARY KEY, stamp TEXT NOT NULL, correlation TEXT NOT NULL, operation TEXT NOT NULL, state TEXT NOT NULL, previous BLOB NOT NULL, mac BLOB NOT NULL)')
            db.execute('CREATE TABLE head(singleton INTEGER PRIMARY KEY CHECK(singleton=1),seq INTEGER NOT NULL,mac BLOB NOT NULL)')
            db.execute('CREATE TABLE predecessor(singleton INTEGER PRIMARY KEY CHECK(singleton=1),stream TEXT NOT NULL,ordinal INTEGER NOT NULL,prior_events INTEGER NOT NULL,predecessor_head TEXT NOT NULL,catalog_tip TEXT NOT NULL,archive_sha256 TEXT NOT NULL,successor_id TEXT NOT NULL,mac BLOB NOT NULL)')
            db.execute('CREATE TABLE archive_manifest(singleton INTEGER PRIMARY KEY CHECK(singleton=1),events INTEGER NOT NULL,head TEXT NOT NULL,genesis TEXT NOT NULL,mac BLOB NOT NULL)')
            db.executemany('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',old.execute(ROWS))
            db.execute('INSERT INTO head VALUES(1,?,?)',(count,head))
            db.execute('INSERT INTO predecessor VALUES(?,?,?,?,?,?,?,?,?)',(1,*expected_fields,seal(journal._key,expected_fields)[0]))
            genesis=journal._seed.hex()
            db.execute('INSERT INTO archive_manifest VALUES(1,?,?,?,?)',(count,head.hex(),genesis,_manifest(archive_key,expected_fields,count,head.hex(),genesis)))
            db.execute(f'PRAGMA user_version={SCHEMA}')
        return arc.verify(expected_fields=expected_fields,expected_count=expected_count,expected_head=expected_head)
