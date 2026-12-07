"""Prepare a sealed successor journal. No activation, rotation, deletion or live writes.

Requires an exclusive offline operator, private directories and independently
retained catalog checkpoint and successor ID. Preparing two candidates is not
prevented; a future durable activation authority must choose exactly one.
"""
import hmac
import json
import os
from pathlib import Path
from .msp_archive_admission import verify_physical
from .msp_archive_chain import HEX64,ZERO
from .msp_audit_archive import ordinary,parent_check
from .msp_encrypted_workspace import EncryptedWorkspace,driver
from .msp_service_audit import AuditJournal

SCHEMA=203
DOMAIN=b'QryptPath sealed audit successor v1'
FIELDS=('stream','ordinal','prior_events','predecessor_head','catalog_tip',
        'archive_sha256','successor_id')

def context(entries,key,stream,archives,expected_segments,expected_tip,successor_id):
    if type(successor_id) is not str or not HEX64.fullmatch(successor_id) or successor_id==ZERO:
        raise ValueError('independent successor ID required')
    proof=verify_physical(entries,archives,key,stream,expected_segments=expected_segments,expected_tip=expected_tip)
    if not entries:
        raise ValueError('archived predecessor required')
    last=entries[-1]
    return (stream,len(entries)+1,proof['events'],last['head'],proof['tip'],last['archive_sha256'],successor_id)

def key_check(new_key,catalog_key,archives):
    if type(new_key) is not bytes or len(new_key)!=32:
        raise ValueError('successor key required')
    if any(hmac.compare_digest(new_key,k) for k in [catalog_key]+[k for _,sk,ak in archives for k in (sk,ak)]):
        raise ValueError('independent successor key required')

def seal(key,fields):
    data=json.dumps([SCHEMA,*fields],separators=(',',':')).encode('ascii')
    mac=hmac.digest(hmac.digest(key,DOMAIN,'sha256'),data,'sha256')
    seed=hmac.digest(hmac.digest(key,DOMAIN+b' genesis','sha256'),data,'sha256')
    return mac,seed

class Prepared:
    connection=EncryptedWorkspace.connection
    def __init__(self,path,key):
        self.path=ordinary(path)
        parent_check(self.path)
        self._key=key
        self._driver=driver()

    def verify(self,fields):
        mac,seed=seal(self._key,fields)
        with self.connection() as db:
            db.execute('BEGIN')
            if db.execute('PRAGMA user_version').fetchone()!=(SCHEMA,):
                raise ValueError('sealed successor schema required')
            if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
                raise ValueError('successor integrity refused')
            expected=(1,*fields,mac)
            actual=db.execute('SELECT singleton,'+','.join(FIELDS)+',mac FROM predecessor LIMIT 2').fetchall()
            if len(actual)!=1 or actual[0][:-1]!=expected[:-1] or type(actual[0][-1]) is not bytes or not hmac.compare_digest(actual[0][-1],mac):
                raise ValueError('successor predecessor seal refused')
            if db.execute('SELECT singleton,seq,mac FROM head LIMIT 2').fetchall()!=[(1,0,seed)] or db.execute('SELECT COUNT(*) FROM audit').fetchone()!=(0,):
                raise ValueError('successor must be empty and sealed')
        return dict(prepared=True,activated=False,ordinal=fields[1],prior_events=fields[2],successor_id=fields[-1],genesis=seed.hex(),external_freshness_verified=False)

def verify_prepared(path,new_key,entries,archives,catalog_key,stream,*,expected_segments,expected_tip,successor_id):
    fields=context(entries,catalog_key,stream,archives,expected_segments,expected_tip,successor_id)
    key_check(new_key,catalog_key,archives)
    return Prepared(path,new_key).verify(fields)

def prepare_successor(source,destination,source_key,new_key,entries,archives,catalog_key,stream,*,expected_segments,expected_tip,successor_id,authorized=False):
    if authorized is not True:
        raise PermissionError('explicit offline successor preparation required')
    fields=context(entries,catalog_key,stream,archives,expected_segments,expected_tip,successor_id)
    key_check(new_key,catalog_key,archives)
    if type(source_key) is not bytes or not hmac.compare_digest(source_key,archives[-1][1]):
        raise ValueError('predecessor key mismatch')
    src=ordinary(source)
    parent_check(src)
    dst=Path(destination).absolute()
    parent_check(dst)
    if os.path.lexists(dst):
        raise ValueError('new successor destination required')
    journal=AuditJournal(src,source_key)
    # The predecessor must still match the last independently verified archive.
    # Retain the write lock until the new sealed candidate has been verified.
    with journal.connection() as old:
        old.execute('BEGIN IMMEDIATE')
        valid,count,pending,head=journal._scan(old)
        if not valid or pending or (count,head.hex())!=(entries[-1]['events'],fields[3]):
            raise ValueError('predecessor changed or unresolved')
        if old.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or old.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
            raise ValueError('predecessor integrity refused')
        mac,seed=seal(new_key,fields)
        fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        p=Prepared(dst,new_key)
        with p.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE audit(seq INTEGER PRIMARY KEY, stamp TEXT NOT NULL, correlation TEXT NOT NULL, operation TEXT NOT NULL, state TEXT NOT NULL, previous BLOB NOT NULL, mac BLOB NOT NULL)')
            db.execute('CREATE TABLE head(singleton INTEGER PRIMARY KEY CHECK(singleton=1),seq INTEGER NOT NULL,mac BLOB NOT NULL)')
            db.execute('CREATE TABLE predecessor(singleton INTEGER PRIMARY KEY CHECK(singleton=1),stream TEXT NOT NULL,ordinal INTEGER NOT NULL,prior_events INTEGER NOT NULL,predecessor_head TEXT NOT NULL,catalog_tip TEXT NOT NULL,archive_sha256 TEXT NOT NULL,successor_id TEXT NOT NULL,mac BLOB NOT NULL)')
            db.execute('INSERT INTO predecessor VALUES(?,?,?,?,?,?,?,?,?)',(1,*fields,mac))
            db.execute('INSERT INTO head VALUES(1,0,?)',(seed,))
            db.execute(f'PRAGMA user_version={SCHEMA}')
        return p.verify(fields)
