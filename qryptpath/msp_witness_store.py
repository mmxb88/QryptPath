"""Durable single-generation witness custody with serialized publication.

Run under a trusted custodian, in a separately protected directory/host.
This is a local storage adapter, not a network protocol or immutable service.
A whole-custodian rollback is outside the guarantee; callers must retain the
latest receipt independently. The publisher must have read access to the
active journal and use a distinct witness key and custody encryption key.
"""
import hmac
import json
import os
from pathlib import Path
from .msp_audit_archive import ordinary,parent_check
from .msp_archive_admission import _handle_identity,_no_sidecars
from .msp_audit_checkpoint import authenticate,issue_checkpoint,_key
from .msp_archive_chain import HEX64,ZERO
from .msp_encrypted_workspace import EncryptedWorkspace,driver

SCHEMA=206
DOMAIN=b'QryptPath durable witness custody v1'
MAX_PUBLICATIONS=100001

def _hex(v):
    return type(v) is str and HEX64.fullmatch(v) is not None

def _identity(path):
    with ordinary(path).open('rb') as f:
        return _handle_identity(f)[0]

def _keys(storage,witness):
    if any(type(k) is not bytes or len(k)!=32 for k in (storage,witness)) or hmac.compare_digest(storage,witness):
        raise ValueError('independent custody and witness keys required')

def _receipt(key,stream,seq,previous,record):
    raw=json.dumps([1,stream,seq,previous,record['tag']],separators=(',',':')).encode('ascii')
    return hmac.digest(hmac.digest(key,DOMAIN,'sha256'),raw,'sha256').hex()

class WitnessStore:
    connection=EncryptedWorkspace.connection

    def __init__(self,path,storage_key,witness_key,stream):
        _keys(storage_key,witness_key)
        if not _hex(stream) or stream==ZERO:raise ValueError('independent stream required')
        self.path=ordinary(path)
        parent_check(self.path)
        self._identity=_identity(self.path)
        self._key=storage_key
        self._witness=witness_key
        self._driver=driver()
        self.stream=stream

    @classmethod
    def create(cls,path,storage_key,witness_key,stream,*,authorized=False):
        if authorized is not True:raise PermissionError('explicit witness provisioning required')
        _keys(storage_key,witness_key)
        if not _hex(stream) or stream==ZERO:raise ValueError('independent stream required')
        path=Path(path).absolute()
        parent_check(path)
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        obj=cls(path,storage_key,witness_key,stream)
        with obj.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE custody(singleton INTEGER PRIMARY KEY CHECK(singleton=1),stream TEXT NOT NULL,seq INTEGER NOT NULL,receipt TEXT NOT NULL)')
            db.execute('CREATE TABLE publications(seq INTEGER PRIMARY KEY,record TEXT NOT NULL,previous TEXT NOT NULL,receipt TEXT NOT NULL UNIQUE)')
            db.execute('INSERT INTO custody VALUES(1,?,0,?)',(stream,ZERO))
            db.execute(f'PRAGMA user_version={SCHEMA}')
        return obj

    def _scan(self,db):
        if _identity(self.path)!=self._identity or db.execute('PRAGMA user_version').fetchone()!=(SCHEMA,):
            raise ValueError('custody identity or schema refused')
        if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
            raise ValueError('custody integrity refused')
        seq=0
        tip=ZERO
        last=None
        for n,raw,previous,receipt in db.execute('SELECT seq,record,previous,receipt FROM publications ORDER BY seq LIMIT ?',(MAX_PUBLICATIONS+1,)):
            seq+=1
            if seq>MAX_PUBLICATIONS or n!=seq or previous!=tip or type(raw) is not str or len(raw)>4096:
                raise ValueError('custody chain refused')
            record=json.loads(raw)
            record=authenticate(record,self._witness,expected_tag=record['tag'])
            if record['stream']!=self.stream or not _hex(receipt) or not hmac.compare_digest(receipt,_receipt(self._key,self.stream,seq,tip,record)):
                raise ValueError('custody authentication refused')
            if last is not None:
                if any(record[k]!=last[k] for k in ('stream','ordinal','catalog_tip','successor_id','genesis','prior_events')) or record['events']<=last['events']:
                    raise ValueError('custody succession refused')
            last=record
            tip=receipt
        if db.execute('SELECT singleton,stream,seq,receipt FROM custody LIMIT 2').fetchall()!=[(1,self.stream,seq,tip)]:
            raise ValueError('custody head refused')
        return seq,tip,last

    def latest(self,*,expected_receipt):
        if not _hex(expected_receipt):raise ValueError('independent expected custody receipt required')
        _no_sidecars(self.path,rollback_recovery=True)
        with self.connection() as db:
            db.execute('BEGIN')
            seq,tip,record=self._scan(db)
            if not hmac.compare_digest(tip,expected_receipt):
                raise ValueError('custody receipt mismatch')
        return dict(sequence=seq,receipt=tip,record=record,external_freshness_verified=False)

    def publish(self,journal,*,expected_receipt,initialize=False,authorized=False):
        if authorized is not True:raise PermissionError('explicit checkpoint publication required')
        if type(initialize) is not bool or not _hex(expected_receipt):
            raise ValueError('independent expected custody receipt required')
        _key(self._witness,journal)
        if hmac.compare_digest(self._key,journal._key):
            raise ValueError('custody encryption key must be independent')
        if self.path.parent==journal.path.parent:
            raise ValueError('separate custody directory required')
        _no_sidecars(self.path,rollback_recovery=True)
        # Serialize custody first, then authenticate the entire source and
        # previous prefix under the journal's read transaction.
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            seq,tip,prior=self._scan(db)
            if not hmac.compare_digest(tip,expected_receipt):
                raise ValueError('custody compare-and-swap refused')
            if initialize!=(seq==0):
                raise ValueError('explicit initial enrollment required')
            record=issue_checkpoint(journal,self._witness,prior=prior,
                expected_tag=prior['tag'] if prior else None,initialize=initialize,authorized=True)
            if record['stream']!=self.stream:raise ValueError('custody stream mismatch')
            if prior is not None and record['tag']==prior['tag']:
                return dict(sequence=seq,receipt=tip,record=prior,advanced=False)
            if seq>=MAX_PUBLICATIONS:raise ValueError('custody capacity reached')
            receipt=_receipt(self._key,self.stream,seq+1,tip,record)
            db.execute('INSERT INTO publications VALUES(?,?,?,?)',(seq+1,json.dumps(record,sort_keys=True,separators=(',',':')),tip,receipt))
            db.execute('UPDATE custody SET seq=?,receipt=? WHERE singleton=1',(seq+1,receipt))
            if self._scan(db)!=(seq+1,receipt,record):raise ValueError('publication readback refused')
        return dict(sequence=seq+1,receipt=receipt,record=record,advanced=True)
