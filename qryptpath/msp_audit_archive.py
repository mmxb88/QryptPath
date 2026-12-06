"""Non-destructive, independently verified SQLCipher audit archives.

Trusted offline operator only. No rotation, deletion, restoration or freshness claim.
Archive encryption uses a distinct key; original audit MACs are preserved.
"""
import hmac
import json
import os
import re
import stat
from pathlib import Path
from .msp_encrypted_workspace import EncryptedWorkspace,driver
from .msp_service_audit import AuditJournal,MAX_EVENTS

ARCHIVE_SCHEMA=202
HEX64=re.compile(r'[0-9a-f]{64}\Z')
ROWS='SELECT seq,stamp,correlation,operation,state,previous,mac FROM audit ORDER BY seq'

def key_pair(source_key,archive_key):
    if any(type(k) is not bytes or len(k)!=32 for k in (source_key,archive_key)):
        raise ValueError('two 32-byte keys required')
    if hmac.compare_digest(source_key,archive_key):
        raise ValueError('independent archive key required')

def ordinary(path):
    p=Path(path).absolute()
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or getattr(st,'st_file_attributes',0)&0x400:
        raise ValueError('ordinary single-link file required')
    return p

def parent_check(path):
    # Caller must separately provision private ACLs on Windows.
    for p in path.parents:
        st=p.lstat()
        if not stat.S_ISDIR(st.st_mode) or getattr(st,'st_file_attributes',0)&0x400:
            raise ValueError('ordinary directory chain required')
    if os.name=='posix' and path.parent.stat().st_mode&0o077:
        raise ValueError('private destination directory required')

def manifest_mac(key,count,head):
    domain=hmac.digest(key,b'QryptPath audit archive manifest v1','sha256')
    return hmac.digest(domain,json.dumps([ARCHIVE_SCHEMA,count,head.hex()],separators=(',',':')).encode('ascii'),'sha256')

class Archive:
    connection=EncryptedWorkspace.connection
    digest=AuditJournal.digest
    _scan=AuditJournal._scan

    def __init__(self,path,source_key,archive_key):
        key_pair(source_key,archive_key)
        self.path=ordinary(path)
        parent_check(self.path)
        self._key=archive_key
        self._mac_key=hmac.digest(source_key,b'QryptPath MSP service audit v1','sha256')
        self._driver=driver()

    def verify(self,*,expected_count,expected_head):
        if type(expected_count) is not int or not 0<=expected_count<=MAX_EVENTS or type(expected_head) is not str or not HEX64.fullmatch(expected_head):
            raise ValueError('independent expected archive anchor required')
        with self.connection() as db:
            db.execute('BEGIN')
            if db.execute('PRAGMA user_version').fetchone()!=(ARCHIVE_SCHEMA,):
                raise ValueError('archive schema refused')
            if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
                raise ValueError('archive integrity refused')
            valid,count,pending,head=self._scan(db)
            rows=db.execute('SELECT singleton,events,head,mac FROM archive_manifest LIMIT 2').fetchall()
            if not valid or pending or len(rows)!=1:
                raise ValueError('archive history refused')
            singleton,n,digest,mac=rows[0]
            if (singleton,n,digest)!=(1,count,head) or type(mac) is not bytes or not hmac.compare_digest(manifest_mac(self._key,count,head),mac):
                raise ValueError('archive manifest refused')
            if count!=expected_count or not hmac.compare_digest(head.hex(),expected_head):
                raise ValueError('archive anchor mismatch')
        return dict(valid=True,events=count,head=head.hex(),unresolved_intents=0,external_freshness_verified=False)

def create_archive(source,destination,source_key,archive_key,*,authorized=False):
    if authorized is not True:
        raise PermissionError('explicit offline archive authorization required')
    key_pair(source_key,archive_key)
    src=ordinary(source)
    parent_check(src)
    dst=Path(destination).absolute()
    parent_check(dst)
    if src==dst or os.path.lexists(dst):
        raise ValueError('new archive destination required')
    journal=AuditJournal(src,source_key)
    # Lock source against writers while taking and independently checking a snapshot.
    # A failed or interrupted destination is retained, never silently reused/deleted.
    with journal.connection() as old:
        old.execute('BEGIN IMMEDIATE')
        valid,count,pending,head=journal._scan(old)
        if not valid or pending:
            raise ValueError('resolved authenticated source required')
        if old.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or old.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
            raise ValueError('source integrity refused')
        fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        archive=Archive(dst,source_key,archive_key)
        with archive.connection() as new:
            new.execute('BEGIN IMMEDIATE')
            new.execute('CREATE TABLE audit(seq INTEGER PRIMARY KEY, stamp TEXT NOT NULL, correlation TEXT NOT NULL, operation TEXT NOT NULL, state TEXT NOT NULL, previous BLOB NOT NULL, mac BLOB NOT NULL)')
            new.execute('CREATE TABLE head(singleton INTEGER PRIMARY KEY CHECK(singleton=1), seq INTEGER NOT NULL, mac BLOB NOT NULL)')
            new.execute('CREATE TABLE archive_manifest(singleton INTEGER PRIMARY KEY CHECK(singleton=1),events INTEGER NOT NULL,head BLOB NOT NULL,mac BLOB NOT NULL)')
            new.executemany('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',old.execute(ROWS))
            new.execute('INSERT INTO head VALUES(1,?,?)',(count,head))
            new.execute('INSERT INTO archive_manifest VALUES(1,?,?,?)',(count,head,manifest_mac(archive_key,count,head)))
            new.execute(f'PRAGMA user_version={ARCHIVE_SCHEMA}')
        return archive.verify(expected_count=count,expected_head=head.hex())
