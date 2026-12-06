"""Experimental SQLCipher save receipts. No automatic audit reconciliation or migration."""
import hashlib
import hmac
import json
import re
from datetime import datetime,timezone
from .core import identifier,integer
from .msp_pilot import assess
from .msp_workspace import MAX_REVISIONS
from .msp_encrypted_workspace import EncryptedWorkspace

SCHEMA="""CREATE TABLE save_receipts_v1(
 correlation TEXT PRIMARY KEY NOT NULL,
 audit_binding TEXT NOT NULL,
 tenant TEXT NOT NULL,
 revision INTEGER NOT NULL,
 source_hash TEXT NOT NULL,
 format TEXT NOT NULL,
 lo INTEGER NOT NULL,
 hi INTEGER NOT NULL,
 mac BLOB NOT NULL,
 UNIQUE(tenant,revision))"""
HEX32=re.compile(r'[0-9a-f]{32}\Z')
HEX64=re.compile(r'[0-9a-f]{64}\Z')

def validate_context(correlation,binding):
    if type(correlation) is not str or not HEX32.fullmatch(correlation):
        raise ValueError('invalid correlation')
    if type(binding) is not str or not HEX64.fullmatch(binding):
        raise ValueError('invalid audit binding')

class ReceiptWorkspace(EncryptedWorkspace):
    def initialize_receipts(self,*,authorized=False):
        if authorized is not True:
            raise PermissionError('explicit experimental schema authorization required')
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute(SCHEMA)

    def _mac(self,fields):
        key=hmac.digest(self._key,b'QryptPath save receipt v1','sha256')
        return hmac.digest(key,json.dumps(fields,ensure_ascii=True,separators=(',',':')).encode('ascii'),'sha256')

    def _receipt(self,db,correlation,binding):
        row=db.execute('SELECT correlation,audit_binding,tenant,revision,source_hash,format,lo,hi,mac FROM save_receipts_v1 WHERE correlation=?',(correlation,)).fetchone()
        if row is None:
            return None
        fields,mac=row[:-1],row[-1]
        if fields[1]!=binding or type(mac) is not bytes or not hmac.compare_digest(self._mac(fields),mac):
            raise ValueError('receipt authentication refused')
        _,_,tenant,revision,digest,fmt,lo,hi=fields
        snapshot=db.execute('SELECT source_hash,format,raw,lo,hi FROM snapshots WHERE tenant=? AND revision=?',(tenant,revision)).fetchone()
        if snapshot is None or (snapshot[0],snapshot[1],snapshot[3],snapshot[4])!=(digest,fmt,lo,hi) or type(snapshot[2]) is not bytes or hashlib.sha256(snapshot[2]).hexdigest()!=digest:
            raise ValueError('receipt snapshot mismatch')
        return fields

    def receipt(self,correlation,binding):
        validate_context(correlation,binding)
        with self.connection() as db:
            db.execute('BEGIN')
            fields=self._receipt(db,correlation,binding)
        if fields is None:
            return None  # No proof of commit; never proof of rollback.
        return dict(correlation=fields[0],audit_binding=fields[1],tenant=fields[2],
                    revision=fields[3],source_sha256=fields[4],format=fields[5],horizon=[fields[6],fields[7]])

    def save_with_receipt(self,tenant,raw,fmt,horizon,expected_revision,*,correlation,binding):
        validate_context(correlation,binding)
        identifier(tenant)
        integer(expected_revision,0,MAX_REVISIONS-1)
        report=assess(raw,fmt,horizon,tenant if fmt=='csv' else None)
        if report['analysis']['tenant']!=tenant:
            raise ValueError('tenant mismatch')
        lo,hi=report['analysis']['horizon_months']
        fields=(correlation,binding,tenant,expected_revision+1,hashlib.sha256(raw).hexdigest(),fmt,lo,hi)
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            prior=self._receipt(db,correlation,binding)
            if prior is not None:
                if prior!=fields:
                    raise ValueError('correlation reuse refused')
                return prior[3]
            current=db.execute('SELECT COALESCE(MAX(revision),0) FROM snapshots WHERE tenant=?',(tenant,)).fetchone()[0]
            if current!=expected_revision:
                raise ValueError('revision conflict')
            db.execute('INSERT INTO snapshots VALUES(?,?,?,?,?,?,?,?)',
                (tenant,current+1,datetime.now(timezone.utc).isoformat(),fields[4],fmt,raw,lo,hi))
            db.execute('INSERT INTO save_receipts_v1 VALUES(?,?,?,?,?,?,?,?,?)',(*fields,self._mac(fields)))
        return current+1
