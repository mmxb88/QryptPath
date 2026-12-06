"""Logical encrypted snapshot copying; no plaintext file, overwrite or rollback claim."""
import hashlib
import json
import re
from pathlib import Path
from .msp_encrypted_workspace import EncryptedWorkspace
from .msp_pilot import assess, MAX_BYTES
from .core import identifier, integer
from .msp_workspace import MAX_REVISIONS

MAX_TOTAL_BYTES=256*1024*1024
MAX_ROWS=10000
COLUMNS='tenant,revision,created,source_hash,format,raw,lo,hi'


def validated_rows(db):
    previous={}
    total=0
    count=0
    for row in db.execute('SELECT '+COLUMNS+' FROM snapshots ORDER BY tenant,revision'):
        tenant,rev,created,digest,fmt,raw,lo,hi=row
        identifier(tenant)
        integer(rev,1,MAX_REVISIONS)
        if rev!=previous.get(tenant,0)+1: raise ValueError('revision gap')
        previous[tenant]=rev
        if type(created) is not str or len(created)>64: raise ValueError('invalid timestamp')
        if type(digest) is not str or not re.fullmatch('[0-9a-f]{64}',digest): raise ValueError('invalid digest')
        if type(raw) is not bytes or len(raw)>MAX_BYTES or hashlib.sha256(raw).hexdigest()!=digest:
            raise ValueError('snapshot integrity mismatch')
        count+=1
        total+=len(raw)
        if count>MAX_ROWS or total>MAX_TOTAL_BYTES: raise ValueError('copy limit exceeded')
        report=assess(raw,fmt,[lo,hi],tenant if fmt=='csv' else None)
        if report['analysis']['tenant']!=tenant: raise ValueError('tenant mismatch')
        yield row


def fingerprint_row(h,row):
    tenant,rev,created,digest,fmt,raw,lo,hi=row
    meta=json.dumps([tenant,rev,created,digest,fmt,lo,hi],ensure_ascii=True,separators=(',',':')).encode()
    for field in (meta,raw):
        h.update(len(field).to_bytes(8,'big'))
        h.update(field)


def inventory_digest(db):
    h=hashlib.sha256()
    count=0
    for row in validated_rows(db):
        fingerprint_row(h,row)
        count+=1
    return count,h.hexdigest()


def check_integrity(db):
    if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:
        raise ValueError('database integrity failed')
    if db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
        raise ValueError('cipher integrity failed')


def copy_workspace(source,destination,destination_key):
    """Copy a consistent, validated logical snapshot into a NEW encrypted DB.

    A failed copy after destination creation may leave an empty or unqualified
    encrypted file. Never treat such a file as a completed backup.
    """
    if not isinstance(source,EncryptedWorkspace):
        raise ValueError('encrypted source required')
    destination=Path(destination).absolute()
    if destination.exists() or destination.is_symlink():
        raise FileExistsError('new destination required')
    # First validate the source before any output exists. Keep the read
    # transaction open so the copy is of the same snapshot.
    with source.connection() as src:
        src.execute('BEGIN')
        check_integrity(src)
        expected=inventory_digest(src)
        target=EncryptedWorkspace.create(destination,destination_key)
        with target.connection() as dst:
            dst.execute('BEGIN IMMEDIATE')
            for row in validated_rows(src):
                dst.execute('INSERT INTO snapshots VALUES(?,?,?,?,?,?,?,?)',row)
            if inventory_digest(dst)!=expected:
                raise ValueError('copy mismatch')
    # Reopen with the requested destination key; verify persisted data.
    target=EncryptedWorkspace(destination,destination_key)
    with target.connection() as dst:
        dst.execute('BEGIN')
        check_integrity(dst)
        if inventory_digest(dst)!=expected:
            raise ValueError('persisted copy mismatch')
    return {'schema':'qryptpath-encrypted-copy-1','snapshots':expected[0],
            'logical_sha256':expected[1],'integrity_checked':True,
            'new_encrypted_database':True,'freshness_verified':False,
            'rollback_protection':False,'migration_authorized':False}
