"""Encrypted service audit journal; local chain, not an external freshness witness."""
import hmac
import json
import os
import re
from datetime import datetime,timezone
from pathlib import Path
from .msp_encrypted_workspace import EncryptedWorkspace,driver

SCHEMA=201
MAX_EVENTS=100000
ZERO=b'\0'*32
OPS=frozenset(('login','logout','clients','history','read','compare','save','list_users','add_user','revoke_user','invalid','save-receipt-v1'))
STATES=frozenset(('intent','success','permission-refused','invalid-request','connection-refused','operation-refused','recovered-commit'))

class AuditJournal:
    connection=EncryptedWorkspace.connection

    def __init__(self,path,key):
        self.path=Path(path).absolute()
        if type(key) is not bytes or len(key)!=32:raise ValueError('invalid audit key')
        self._key=key
        self._mac_key=hmac.digest(key,b'QryptPath MSP service audit v1','sha256')
        self._driver=driver()
        if self.path.is_symlink() or not self.path.is_file() or not self.path.stat().st_size:
            raise ValueError('existing journal required')
        with self.connection() as db:
            if db.execute('PRAGMA user_version').fetchone()!=(SCHEMA,):raise ValueError('audit schema mismatch')
        if not self.verify()['valid']:raise ValueError('audit verification failed')

    @classmethod
    def create(cls,path,key):
        if type(key) is not bytes or len(key)!=32:raise ValueError('invalid audit key')
        obj=cls.__new__(cls)
        obj.path=Path(path).absolute()
        obj._key=key
        obj._driver=driver()
        fd=os.open(obj.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        os.close(fd)
        with obj.connection() as db:
            db.execute('CREATE TABLE audit(seq INTEGER PRIMARY KEY, stamp TEXT NOT NULL, correlation TEXT NOT NULL, operation TEXT NOT NULL, state TEXT NOT NULL, previous BLOB NOT NULL, mac BLOB NOT NULL)')
            db.execute('CREATE TABLE head(singleton INTEGER PRIMARY KEY CHECK(singleton=1), seq INTEGER NOT NULL, mac BLOB NOT NULL)')
            db.execute('INSERT INTO head VALUES(1,0,?)',(ZERO,))
            db.execute('PRAGMA user_version=201')
        return cls(path,key)

    def digest(self,seq,stamp,correlation,operation,state,previous):
        raw=json.dumps([seq,stamp,correlation,operation,state,previous.hex()],ensure_ascii=True,separators=(',',':')).encode()
        return hmac.digest(self._mac_key,raw,'sha256')

    def append(self,correlation,operation,state,*,expected_head=None):
        if type(correlation) is not str or not re.fullmatch('[0-9a-f]{32}',correlation):raise ValueError('invalid correlation')
        if type(operation) is not str or operation not in OPS or type(state) is not str or state not in STATES:raise ValueError('invalid audit event')
        if state=='recovered-commit' and (operation!='save-receipt-v1' or expected_head is None):raise ValueError('recovery context required')
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            seq,previous=db.execute('SELECT seq,mac FROM head WHERE singleton=1').fetchone()
            last=db.execute('SELECT seq,mac FROM audit ORDER BY seq DESC LIMIT 1').fetchone()
            if (last or (0,ZERO))!=(seq,previous):raise ValueError('audit head mismatch')
            if expected_head is not None and expected_head!=(seq,previous):raise ValueError('audit head changed')
            if state=='recovered-commit':
                tail=db.execute('SELECT correlation,operation,state FROM audit WHERE seq=?',(seq,)).fetchone()
                if tail!=(correlation,operation,'intent'):raise ValueError('recovery tail refused')
            # At low occupancy, even if every existing event were an intent,
            # two slots plus every outstanding terminal still fit. Above that
            # bound, authenticate the chain and reserve actual pending capacity.
            if 2*seq+2>MAX_EVENTS:
                valid,count,pending,head=self._scan(db)
                if not valid or count!=seq or head!=previous:
                    raise ValueError('audit capacity verification refused')
                if state=='intent':
                    if correlation in pending:
                        raise ValueError('duplicate pending intent')
                    if seq+len(pending)+2>MAX_EVENTS:
                        raise ValueError('audit terminal capacity reserved')
                elif pending.get(correlation,(None,))[0]!=operation:
                    raise ValueError('terminal reservation mismatch')
            seq+=1
            if seq>MAX_EVENTS:raise ValueError('audit capacity reached')
            stamp=datetime.now(timezone.utc).isoformat()
            mac=self.digest(seq,stamp,correlation,operation,state,previous)
            db.execute('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',(seq,stamp,correlation,operation,state,previous,mac))
            db.execute('UPDATE head SET seq=?,mac=? WHERE singleton=1',(seq,mac))
        return seq

    def _scan(self,db):
        previous=ZERO
        count=0
        pending={}
        valid=True
        for seq,stamp,correlation,operation,state,prev,mac in db.execute('SELECT seq,stamp,correlation,operation,state,previous,mac FROM audit ORDER BY seq LIMIT ?',(MAX_EVENTS+1,)):
            count+=1
            if (count>MAX_EVENTS or seq!=count or prev!=previous
                    or type(stamp) is not str or not 1<=len(stamp)<=64
                    or type(correlation) is not str or not re.fullmatch('[0-9a-f]{32}',correlation)
                    or operation not in OPS or state not in STATES
                    or type(prev) is not bytes or len(prev)!=32
                    or type(mac) is not bytes or len(mac)!=32):
                valid=False;break
            if not hmac.compare_digest(self.digest(seq,stamp,correlation,operation,state,prev),mac):
                valid=False;break
            if state=='intent':
                if correlation in pending:valid=False;break
                pending[correlation]=(operation,seq,mac)
            elif (state=='recovered-commit' and operation!='save-receipt-v1') or pending.pop(correlation,(None,))[0]!=operation:
                valid=False;break
            previous=mac
        if db.execute('SELECT singleton,seq,mac FROM head LIMIT 2').fetchall()!=[(1,count,previous)]:valid=False
        return valid,count,pending,previous

    def verify(self):
        with self.connection() as db:
            db.execute('BEGIN')
            valid,count,pending,_=self._scan(db)
        return dict(valid=valid,events=count,unresolved_intents=len(pending),external_freshness_verified=False)

    def pending_receipt(self):
        with self.connection() as db:
            db.execute('BEGIN')
            valid,count,pending,head=self._scan(db)
            if not valid or len(pending)!=1:raise ValueError('single verified intent required')
            correlation,(operation,seq,mac)=next(iter(pending.items()))
            if operation!='save-receipt-v1' or seq!=count or mac!=head:
                raise ValueError('receipt intent refused')
            return correlation,mac.hex(),(seq,mac)

    def events(self):
        """Return only locally authenticated history from a single read snapshot."""
        with self.connection() as db:
            db.execute('BEGIN')
            valid,_,_,_=self._scan(db)
            if not valid:
                raise ValueError('audit history verification refused')
            return [dict(seq=s,stamp=t,correlation=c,operation=o,state=v)
                    for s,t,c,o,v in db.execute('SELECT seq,stamp,correlation,operation,state FROM audit ORDER BY seq LIMIT ?',(MAX_EVENTS,))]


def main(argv=None):
    import argparse
    from .msp_encrypted_workspace import load_key
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation',choices=('create','verify'))
    p.add_argument('--audit',required=True,type=Path)
    p.add_argument('--audit-key',required=True,type=Path)
    a=p.parse_args(argv)
    try:
        key=load_key(a.audit_key)
        j=AuditJournal.create(a.audit,key) if a.operation=='create' else AuditJournal(a.audit,key)
        print(json.dumps(j.verify(),sort_keys=True))
    except (ValueError,OSError):return 2
    return 0


if __name__=='__main__':raise SystemExit(main())
