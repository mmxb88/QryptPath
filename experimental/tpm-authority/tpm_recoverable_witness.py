"""Experimental single-writer witness recovery; simulator only.
No server admission, CRL file reconciliation or application recovery.
All access must use this wrapper; raw store/anchor access is forbidden.
"""
import fcntl
import hmac
import json
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from tpm_recoverable_nv import RecoverableAnchor
from tpm_sim_anchor import canonical,chain,_hex,_receipt
from qryptpath.msp_authority_state_anchor import _commitment,_sequence
from qryptpath.msp_witness_authority_ipc import WitnessStore,_private,MAX_SCOPES
from qryptpath.msp_sqlite import MAX_REV

LIMIT=32768

class RecoverableWitness:
    def __init__(self,store,anchor,*,journal_key):
        if type(store) is not WitnessStore or type(anchor) is not RecoverableAnchor:
            raise PermissionError('explicit recovery profile required')
        if (type(journal_key) is not bytes or len(journal_key)!=32 or
                journal_key in (store.key,anchor._journal_key)):
            raise ValueError('independent outer journal key required')
        self.local=store; self.anchor=anchor; self.identity=anchor.identity
        self._key=journal_key
        self.intent=Path(str(store.path)+'.recovery-intent')
        self.lock=Path(str(store.path)+'.recovery-lock')
        paths=[store.path,self.intent,self.lock,anchor.path,anchor.intent,anchor.lock]
        if len({p.resolve() for p in paths})!=len(paths) or anchor.path.parent.resolve()!=store.path.parent.resolve():
            raise PermissionError('distinct paths in dedicated private directory required')
        _private(store.path)

    @contextmanager
    def _locked(self):
        _private(self.local.path)
        fd=os.open(self.lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600:
                raise PermissionError('unsafe recovery lock')
            fcntl.flock(fd,fcntl.LOCK_EX)
            yield
        finally: os.close(fd)

    def _sync(self):
        fd=os.open(self.intent.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def _pending(self):
        return os.path.lexists(self.intent)

    def _tag(self,body):
        return hmac.digest(self._key,b'QryptPath R9.4b witness intent\0'+canonical(body),'sha256').hex()

    def _receipt_for(self,rows):
        return _sequence(rows),_commitment(self.identity,rows)

    def _next(self,rows,scope,expected,digest):
        _hex(scope); _receipt(expected); _hex(digest)
        if scope not in rows or rows[scope]!=expected or expected[0]==MAX_REV or _sequence(rows)==MAX_REV or digest==expected[1]:
            raise PermissionError('exact successor required')
        successor=dict(rows); successor[scope]=(expected[0]+1,digest)
        return successor

    def _prepare(self,rows,scope,digest):
        body=[self.identity,[[s,*rows[s]] for s in sorted(rows)],scope,digest]
        raw=canonical([body,self._tag(body)])
        if self._pending() or len(raw)>LIMIT:
            raise PermissionError('pending or oversize intent')
        with tempfile.NamedTemporaryFile(dir=self.intent.parent,delete=False) as f:
            temp=Path(f.name)
            try:
                f.write(raw); f.flush(); os.fsync(f.fileno())
                os.link(temp,self.intent); temp.unlink()
                self._sync()
            finally: temp.unlink(missing_ok=True)

    def _load(self):
        fd=os.open(self.intent,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600:
                raise PermissionError('unsafe witness intent')
            raw=f.read(LIMIT+1)
        if len(raw)>LIMIT: raise PermissionError('oversize witness intent')
        try:
            obj=json.loads(raw)
            if type(obj) is not list or len(obj)!=2 or canonical(obj)!=raw: raise ValueError('encoding')
            body,tag=obj
            if type(body) is not list or len(body)!=4 or body[0]!=self.identity: raise ValueError('identity')
            if not hmac.compare_digest(_hex(tag),self._tag(body)): raise ValueError('tag')
            _,entries,scope,digest=body
            if type(entries) is not list or not 1<=len(entries)<=MAX_SCOPES: raise ValueError('entries')
            rows={}
            for row in entries:
                if type(row) is not list or len(row)!=3: raise ValueError('row')
                s,n,d=row
                rows[_hex(s)]=_receipt((n,d))
            if set(rows)!=self.local.scopes or entries!=[[s,*rows[s]] for s in sorted(rows)]:
                raise ValueError('scope inventory')
            successor=self._next(rows,scope,rows.get(scope),digest)
        except (ValueError,TypeError,UnicodeError,RecursionError) as e:
            raise PermissionError('invalid witness intent') from e
        return rows,successor,scope

    def _clear(self):
        self.intent.unlink()
        self._sync()

    def _check(self,rows):
        if self._pending(): raise PermissionError('explicit witness recovery required')
        expected=self._receipt_for(rows)
        if self.anchor.read(self.identity)!=expected:
            raise PermissionError('witness anchor mismatch')
        return expected

    def _update(self,db,old,new,scope):
        n,d=new[scope]; s=self.local
        if db.execute('UPDATE witness SET counter=?,digest=?,tag=? WHERE scope=? AND counter=? AND digest=?',
                      (n,d,s._tag(s.key,(scope,n,d)),scope,*old[scope])).rowcount!=1:
            raise PermissionError('local CAS conflict')
        if s._validate(db)!=new: raise PermissionError('local successor mismatch')

    def read(self,scope):
        _hex(scope)
        with self._locked(),self.local._transaction() as db:
            rows=self.local._validate(db)
            self._check(rows)
            if scope not in rows: raise PermissionError('unknown scope')
            return rows[scope]

    def advance(self,scope,expected,digest):
        with self._locked():
            with self.local._transaction() as db:
                rows=self.local._validate(db)
                current=self._check(rows)
                successor=self._next(rows,scope,expected,digest)
                target=self._receipt_for(successor)
                self._prepare(rows,scope,digest)
                if self.anchor.advance(self.identity,current,target[1])!=target or self.anchor.read(self.identity)!=target:
                    raise PermissionError('anchor advancement uncertain')
                self._update(db,rows,successor,scope)
            # SQLite commit has completed; keep the outer lock through cleanup.
            self._clear()
            return successor[scope]

    def recover(self,*,expected):
        """Explicit offline reconciliation, requires prior global receipt.
        No NV extension or new application transaction.
        """
        _receipt(expected)
        with self._locked():
            old,new,scope=self._load()
            prior,target=self._receipt_for(old),self._receipt_for(new)
            if prior!=expected: raise PermissionError('operator predecessor mismatch')
            with self.local._transaction() as db:
                rows=self.local._validate(db)
                if rows not in (old,new): raise PermissionError('unrelated SQLite state')
                if self.anchor._pending():
                    # Inspect the inner journal before allowing it to change
                    # history. Exclusive ownership is required across both calls.
                    with self.anchor.locked():
                        history,digest=self.anchor._load_intent()
                        if (len(history)-1,history[-1])!=prior or digest!=target[1]:
                            raise PermissionError('inner/outer intent mismatch')
                        observed=self.anchor.nv.read()
                        if rows==new and not hmac.compare_digest(observed,chain(self.identity,history+[digest])):
                            raise PermissionError('SQLite successor without matching NV')
                    _,receipt=self.anchor.recover(self.identity,expected=prior)
                else:
                    receipt=self.anchor.read(self.identity)
                if receipt==prior and rows==old:
                    outcome='not_committed'; result=old[scope]
                elif receipt==target:
                    if rows==old: self._update(db,old,new,scope)
                    outcome='committed'; result=new[scope]
                else: raise PermissionError('ambiguous witness recovery')
                if self.anchor.read(self.identity)!=receipt:
                    raise PermissionError('anchor changed during recovery')
            self._clear()
            return outcome,result
