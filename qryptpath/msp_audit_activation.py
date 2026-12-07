"""Experimental active successor journal with durable local activation claim.

Only trusted exclusive local maintenance, no RPC or automatic rotation. The
retired predecessor chooses one physical file before the successor can write.
A rollback of the entire trusted directory or privileged database modification
is outside this local authority's threat model.
"""
import hmac
import json
from datetime import datetime,timezone
from .msp_audit_successor import Prepared,context,key_check,seal,FIELDS,SCHEMA as SEALED
from .msp_audit_retirement import RETIRED_SCHEMA,_verify_retired,_mac,TRIGGERS
from .msp_archive_admission import fingerprint,_handle_identity,_fingerprint,_no_sidecars
from .msp_audit_archive import ordinary,parent_check
from .msp_service_audit import AuditJournal,MAX_EVENTS,OPS,STATES
from .msp_encrypted_workspace import driver
from .msp_audit_digest import digest,CORRELATION

ACTIVE=205
DOMAIN=b'QryptPath audit activation v1'

def _identity(path):
    p=ordinary(path)
    parent_check(p)
    with p.open('rb') as f:
        volume,identifier=_handle_identity(f)[0]
    return json.dumps([volume,identifier.hex() if type(identifier) is bytes else identifier],separators=(',',':'))

def _tag(key,domain,fields,genesis,digest,identity):
    data=json.dumps([ACTIVE,*fields,genesis,digest,identity],separators=(',',':')).encode('ascii')
    return hmac.digest(hmac.digest(key,DOMAIN+domain,'sha256'),data,'sha256')

class ActiveJournal(Prepared):
    digest=digest

    def __init__(self,path,key,fields,genesis,digest,identity,*,authority):
        super().__init__(path,key)
        if not callable(authority):raise ValueError('activation authority required')
        self._authority=authority
        self._fields=fields
        self._seed=bytes.fromhex(genesis)
        self._identity=identity
        self._digest=digest
        self._activation=_tag(key,b' successor',fields,genesis,digest,identity)
        self._mac_key=hmac.digest(key,DOMAIN+b' event '+self._seed,'sha256')

    def _check(self,db):
        self._authority()
        if _identity(self.path)!=self._identity or db.execute('PRAGMA user_version').fetchone()!=(ACTIVE,):
            raise ValueError('active successor identity or schema refused')
        mac,_=seal(self._key,self._fields)
        rows=db.execute('SELECT singleton,'+','.join(FIELDS)+',mac FROM predecessor LIMIT 2').fetchall()
        if len(rows)!=1 or rows[0][:-1]!=(1,*self._fields) or type(rows[0][-1]) is not bytes or not hmac.compare_digest(rows[0][-1],mac):
            raise ValueError('active predecessor seal refused')
        rows=db.execute('SELECT singleton,digest,identity,mac FROM activation LIMIT 2').fetchall()
        if len(rows)!=1 or rows[0][:-1]!=(1,self._digest,self._identity) or type(rows[0][-1]) is not bytes or not hmac.compare_digest(rows[0][-1],self._activation):
            raise ValueError('active activation seal refused')

    def _scan(self,db):
        self._check(db)
        previous=self._seed
        count=0
        pending={}
        for seq,stamp,corr,op,state,prev,mac in db.execute('SELECT seq,stamp,correlation,operation,state,previous,mac FROM audit ORDER BY seq LIMIT ?',(MAX_EVENTS+1,)):
            count+=1
            if count>MAX_EVENTS or seq!=count or prev!=previous or op not in OPS or state not in STATES or type(corr) is not str or not CORRELATION.fullmatch(corr) or type(mac) is not bytes or not hmac.compare_digest(self.digest(seq,stamp,corr,op,state,prev),mac):
                raise ValueError('active history refused')
            if state=='intent':
                if corr in pending:raise ValueError('duplicate pending intent')
                pending[corr]=(op,seq,mac)
            elif (state=='recovered-commit' and op!='save-receipt-v1') or pending.pop(corr,(None,))[0]!=op:
                raise ValueError('terminal reservation mismatch')
            previous=mac
        if db.execute('SELECT singleton,seq,mac FROM head LIMIT 2').fetchall()!=[(1,count,previous)]:
            raise ValueError('active head refused')
        return count,pending,previous

    def verify(self):
        with self.connection() as db:
            db.execute('BEGIN')
            if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
                raise ValueError('active integrity refused')
            n,pending,head=self._scan(db)
        return dict(valid=True,activated=True,events=n,cumulative_events=self._fields[2]+n,
                    head=head.hex(),unresolved_intents=len(pending),external_freshness_verified=False)

    def pending_receipt(self):
        with self.connection() as db:
            db.execute('BEGIN')
            count,pending,head=self._scan(db)
            if len(pending)!=1:
                raise ValueError('single verified intent required')
            correlation,(operation,seq,mac)=next(iter(pending.items()))
            if operation!='save-receipt-v1' or seq!=count or mac!=head:
                raise ValueError('receipt intent refused')
            return correlation,mac.hex(),(seq,mac)

    def events(self):
        with self.connection() as db:
            db.execute('BEGIN')
            self._scan(db)
            return [dict(seq=s,stamp=t,correlation=c,operation=o,state=v)
                    for s,t,c,o,v in db.execute('SELECT seq,stamp,correlation,operation,state FROM audit ORDER BY seq LIMIT ?',(MAX_EVENTS,))]

    def append(self,correlation,operation,state,*,expected_head=None):
        if type(correlation) is not str or not CORRELATION.fullmatch(correlation) or type(operation) is not str or operation not in OPS or type(state) is not str or state not in STATES:
            raise ValueError('invalid audit event')
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            n,pending,previous=self._scan(db)
            if expected_head is not None and expected_head!=(n,previous):
                raise ValueError('audit head changed')
            if state=='intent':
                if correlation in pending or n+len(pending)+2>MAX_EVENTS:
                    raise ValueError('intent or capacity refused')
            elif pending.get(correlation,(None,))[0]!=operation:
                raise ValueError('terminal reservation mismatch')
            if state=='recovered-commit' and (operation!='save-receipt-v1' or expected_head is None or pending[correlation][1:]!=(n,previous)):
                raise ValueError('recovery tail refused')
            if n>=MAX_EVENTS:raise ValueError('audit capacity reached')
            stamp=datetime.now(timezone.utc).isoformat()
            mac=self.digest(n+1,stamp,correlation,operation,state,previous)
            db.execute('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',(n+1,stamp,correlation,operation,state,previous,mac))
            db.execute('UPDATE head SET seq=?,mac=? WHERE singleton=1',(n+1,mac))
        return n+1

def activate_successor(source,successor,source_key,new_key,entries,archives,catalog_key,stream,*,expected_segments,expected_tip,successor_id,authorized=False):
    if authorized is not True:raise PermissionError('explicit offline activation required')
    fields=context(entries,catalog_key,stream,archives,expected_segments,expected_tip,successor_id)
    key_check(new_key,catalog_key,archives)
    if type(source_key) is not bytes or not hmac.compare_digest(source_key,archives[-1][1]):
        raise ValueError('predecessor key mismatch')
    src=ordinary(source);parent_check(src)
    dst=ordinary(successor);parent_check(dst)
    if src==dst:raise ValueError('distinct successor required')
    identity=_identity(dst)
    _,seed=seal(new_key,fields)
    genesis=seed.hex()
    count,head=entries[-1]['events'],fields[3]
    j=AuditJournal.__new__(AuditJournal)
    j.path=src
    j._key=source_key
    j._mac_key=hmac.digest(source_key,b'QryptPath MSP service audit v1','sha256')
    j._driver=driver()
    # Commit the unique physical-file claim first. No successor writes before
    # this transaction has committed. A crash here leaves a resumable claim.
    with j.connection() as old:
        old.execute('BEGIN IMMEDIATE')
        if old.execute('PRAGMA user_version').fetchone()!=(RETIRED_SCHEMA,):
            raise ValueError('retired predecessor required')
        row=old.execute('SELECT digest FROM retirement WHERE singleton=1').fetchone()
        if not row or type(row[0]) is not str:raise ValueError('retirement digest refused')
        digest=row[0]
        _verify_retired(old,j,fields,count,head,genesis,digest)
        claim=_tag(source_key,b' authority',fields,genesis,digest,identity)
        old.execute('CREATE TABLE IF NOT EXISTS activation_claim(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL,mac BLOB NOT NULL)')
        rows=old.execute('SELECT singleton,identity,mac FROM activation_claim LIMIT 2').fetchall()
        if not rows:
            if not hmac.compare_digest(fingerprint(dst),digest):
                raise ValueError('selected sealed bytes required')
            Prepared(dst,new_key).verify(fields)
            if _identity(dst)!=identity:raise ValueError('successor identity changed')
            old.execute('INSERT INTO activation_claim VALUES(1,?,?)',(identity,claim))
        elif len(rows)!=1 or rows[0][:-1]!=(1,identity) or type(rows[0][-1]) is not bytes or not hmac.compare_digest(rows[0][-1],claim):
            raise ValueError('physical activation claim refused')
    # Only an authenticated, committed claim allows a native DELETE-mode
    # rollback journal. Reject WAL/SHM, links and oversized sidecars before
    # opening SQLCipher. Never manually remove or rewrite a rollback journal.
    _no_sidecars(dst,rollback_recovery=True)
    source_identity=_identity(src)
    # Fast local authority check on every read/write. Full predecessor and
    # archive authentication was performed at admission; this does not
    # replace an independently retained anti-rollback checkpoint.
    def authority():
        if _identity(src)!=source_identity:
            raise ValueError('retired authority identity refused')
        with j.connection() as old:
            old.execute('BEGIN')
            if old.execute('PRAGMA user_version').fetchone()!=(RETIRED_SCHEMA,):
                raise ValueError('retired authority schema refused')
            if old.execute('SELECT singleton,seq,mac FROM head LIMIT 2').fetchall()!=[(1,count,bytes.fromhex(head))]:
                raise ValueError('retired authority head refused')
            if old.execute('SELECT singleton,successor_id,genesis,digest,mac FROM retirement LIMIT 2').fetchall()!=[(1,successor_id,genesis,digest,_mac(source_key,fields,count,head,genesis,digest))]:
                raise ValueError('retired authority seal refused')
            if dict(old.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'"))!=TRIGGERS:
                raise ValueError('retired authority fences refused')
            if old.execute('SELECT singleton,identity,mac FROM activation_claim LIMIT 2').fetchall()!=[(1,identity,claim)]:
                raise ValueError('physical activation claim refused')
    active=ActiveJournal(dst,new_key,fields,genesis,digest,identity,authority=authority)
    # After claim commit, a sealed candidate may be activated exactly once.
    # Reopening an already active candidate verifies the authenticated chain.
    with active.connection() as db:
        db.execute('BEGIN IMMEDIATE')
        version=db.execute('PRAGMA user_version').fetchone()
        if version==(SEALED,):
            if _identity(dst)!=identity or not hmac.compare_digest(_fingerprint(dst,rollback_recovery=True),digest):
                raise ValueError('selected sealed bytes required')
            mac,_=seal(new_key,fields)
            if db.execute('SELECT singleton,'+','.join(FIELDS)+',mac FROM predecessor LIMIT 2').fetchall()!=[(1,*fields,mac)] or db.execute('SELECT singleton,seq,mac FROM head LIMIT 2').fetchall()!=[(1,0,seed)] or db.execute('SELECT COUNT(*) FROM audit').fetchone()!=(0,):
                raise ValueError('sealed candidate changed')
            db.execute('CREATE TABLE activation(singleton INTEGER PRIMARY KEY CHECK(singleton=1),digest TEXT NOT NULL,identity TEXT NOT NULL,mac BLOB NOT NULL)')
            db.execute('INSERT INTO activation VALUES(1,?,?,?)',(digest,identity,active._activation))
            db.execute(f'PRAGMA user_version={ACTIVE}')
        elif version!=(ACTIVE,):
            raise ValueError('successor activation schema refused')
        active._scan(db)
    _no_sidecars(dst)
    active.verify()
    return active
