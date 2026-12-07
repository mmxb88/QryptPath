"""Offline preparation of a sealed successor to an active audit generation.

Only the already admitted mixed archive prefix may authorize preparation.
The active predecessor remains writable until a separate retirement step.
No activation, source mutation, deletion, or automatic rotation.
"""
import hmac
import os
from pathlib import Path
from .msp_audit_activation import ActiveJournal
from .msp_audit_successor import Prepared,SCHEMA,seal,key_check
from .msp_mixed_archive_catalog import verify_mixed,_fields,_generation_ids
from .msp_audit_archive import parent_check
from .msp_archive_admission import fingerprint,_no_sidecars
from .msp_archive_chain import MAX_SEGMENTS

def mixed_context(entries,archives,catalog_key,stream,*,expected_segments,
                  expected_tip,generation_ids,successor_id):
    verify_mixed(entries,archives,catalog_key,stream,expected_segments=expected_segments,
                 expected_tip=expected_tip,generation_ids=generation_ids)
    if not 2<=len(entries)<MAX_SEGMENTS:
        raise ValueError('mixed predecessor or catalog capacity refused')
    _generation_ids([*generation_ids,successor_id],len(entries)+1)
    return _fields(entries,stream,successor_id)

def verify_mixed_prepared(path,new_key,entries,archives,catalog_key,stream,*,expected_segments,
                          expected_tip,generation_ids,successor_id):
    fields=mixed_context(entries,archives,catalog_key,stream,expected_segments=expected_segments,
                         expected_tip=expected_tip,generation_ids=generation_ids,successor_id=successor_id)
    key_check(new_key,catalog_key,archives)
    before=fingerprint(path)
    proof=Prepared(path,new_key).verify(fields)
    after=fingerprint(path)
    if not hmac.compare_digest(before,after):
        raise ValueError('sealed successor changed during verification')
    return dict(proof,sealed_sha256=after)

def prepare_mixed_successor(journal,destination,new_key,entries,archives,catalog_key,stream,*,
                            expected_segments,expected_tip,generation_ids,successor_id,authorized=False):
    if authorized is not True:raise PermissionError('explicit mixed successor preparation required')
    if type(journal) is not ActiveJournal:raise ValueError('active predecessor required')
    fields=mixed_context(entries,archives,catalog_key,stream,expected_segments=expected_segments,
                         expected_tip=expected_tip,generation_ids=generation_ids,successor_id=successor_id)
    key_check(new_key,catalog_key,archives)
    if not hmac.compare_digest(journal._key,archives[-1][1]) or journal._fields!=_fields(entries[:-1],stream,generation_ids[-1]):
        raise ValueError('active predecessor generation refused')
    dst=Path(destination).absolute()
    parent_check(dst)
    if os.path.lexists(dst):raise ValueError('new successor destination required')
    _no_sidecars(dst)
    _no_sidecars(journal.path)
    # Source write reservation is held through candidate readback. Any later
    # source append requires a fresh archive/catalog and retirement must recheck.
    with journal.connection() as old:
        old.execute('BEGIN IMMEDIATE')
        if old.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or old.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
            raise ValueError('active predecessor integrity refused')
        count,pending,head=journal._scan(old)
        if pending or (count,head.hex())!=(entries[-1]['events'],entries[-1]['head']):
            raise ValueError('active predecessor changed or unresolved')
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
        before=fingerprint(dst)
        proof=p.verify(fields)
        after=fingerprint(dst)
        if not hmac.compare_digest(before,after):raise ValueError('sealed successor changed during verification')
        return dict(proof,sealed_sha256=after)
