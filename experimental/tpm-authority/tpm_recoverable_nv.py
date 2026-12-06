"""R9.4: explicit history-only recovery, simulator and trusted host only.
Does not reconcile a higher-level SQLite/CRL/application transaction.
No automatic recovery, extend retry, reset or physical TPM path.
"""
import hashlib
import hmac
import json
import os
import stat
import tempfile
from pathlib import Path
from tpm_native_nv import NativeAnchor
from tpm_sim_anchor import canonical,chain,event,LIMIT,_hex,_receipt

MAX_INTENT=32768

class RecoverableAnchor(NativeAnchor):
    def __init__(self,path,identity,nv,*,journal_key):
        super().__init__(path,identity,nv)
        if type(journal_key) is not bytes or len(journal_key)!=32:
            raise ValueError('separate 32-byte journal key required')
        self._journal_key=journal_key
        self.intent=self.path.with_suffix('.intent')

    def _sync_parent(self):
        fd=os.open(self.path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def _pending(self):
        return os.path.lexists(self.intent)

    def _tag(self,body):
        return hmac.digest(self._journal_key,b'QryptPath R9.4 intent\0'+canonical(body),'sha256').hex()

    def _prepare(self,rows,digest):
        if self._pending(): raise PermissionError('pending recovery required')
        body=[self.identity,rows,digest]
        raw=canonical([body,self._tag(body)])
        if len(raw)>MAX_INTENT: raise PermissionError('oversize intent')
        with tempfile.NamedTemporaryFile(dir=self.path.parent,delete=False) as f:
            tmp=Path(f.name)
            try:
                f.write(raw); f.flush(); os.fsync(f.fileno())
                # Exclusive publication: never overwrite an existing intent.
                os.link(tmp,self.intent)
                tmp.unlink()
                self._sync_parent()
            finally: tmp.unlink(missing_ok=True)

    def _load_intent(self):
        fd=os.open(self.intent,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid() or s.st_mode&0o077:
                raise PermissionError('unsafe intent file')
            raw=f.read(MAX_INTENT+1)
        if len(raw)>MAX_INTENT: raise PermissionError('oversize intent')
        try:
            obj=json.loads(raw)
            if type(obj) is not list or len(obj)!=2 or canonical(obj)!=raw:
                raise ValueError('invalid encoding')
            body,tag=obj
            if type(body) is not list or len(body)!=3 or body[0]!=self.identity:
                raise ValueError('wrong identity')
            if not hmac.compare_digest(_hex(tag),self._tag(body)):
                raise ValueError('wrong tag')
            _,rows,digest=body
            if type(rows) is not list or not 1<=len(rows)<LIMIT:
                raise ValueError('invalid predecessor')
            for row in rows: _hex(row)
            _hex(digest)
            if digest==rows[-1]: raise ValueError('unchanged successor')
        except (ValueError,TypeError,UnicodeError,RecursionError) as exc:
            raise PermissionError('invalid recovery intent') from exc
        return rows,digest

    def _local_raw(self):
        fd=os.open(self.path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid() or s.st_mode&0o077:
                raise PermissionError('unsafe history file')
            raw=f.read(32769)
        if len(raw)>32768: raise PermissionError('oversize history')
        return raw

    def _clear(self):
        self.intent.unlink()
        self._sync_parent()

    def initialize(self,digest,*,owner_secret):
        # Only fresh genesis. No recovery of uncertain provisioning.
        if self._pending(): raise PermissionError('pending intent')
        super().initialize(digest,owner_secret=owner_secret)

    def validate(self):
        if self._pending(): raise PermissionError('explicit recovery required')
        return super().validate()

    def advance(self,identity,expected,digest):
        if _hex(identity)!=self.identity: raise PermissionError('wrong identity')
        _receipt(expected); digest=_hex(digest)
        with self.locked():
            rows,head=self.validate()
            if expected!=(len(rows)-1,rows[-1]) or digest==rows[-1] or len(rows)>=LIMIT:
                raise PermissionError('exact successor required')
            addition=event(self.identity,len(rows),digest)
            self._prepare(rows,digest)
            self.nv.extend(addition)
            target=hashlib.sha256(head+addition).digest()
            if not hmac.compare_digest(self.nv.read(),target):
                raise PermissionError('TPM advancement uncertain')
            self.write(rows+[digest])
            self._clear()
            return len(rows),digest

    def recover(self,identity,*,expected):
        """Explicit offline action. Return exact observed receipt and outcome.
        Operator must supply the independently recorded predecessor receipt.
        Never performs an NV write. Missing or inconsistent evidence refuses.
        """
        if _hex(identity)!=self.identity: raise PermissionError('wrong identity')
        _receipt(expected)
        with self.locked():
            rows,digest=self._load_intent()
            if expected!=(len(rows)-1,rows[-1]):
                raise PermissionError('operator predecessor mismatch')
            successor=rows+[digest]
            old=canonical([self.identity,rows])
            new=canonical([self.identity,successor])
            local=self._local_raw()
            observed=self.nv.read()
            if hmac.compare_digest(observed,chain(self.identity,rows)) and local==old:
                self._sync_parent()
                self._clear()
                return 'not_committed',expected
            if not hmac.compare_digest(observed,chain(self.identity,successor)) or local not in (old,new):
                raise PermissionError('ambiguous recovery evidence')
            if local==old: self.write(successor)
            else: self._sync_parent()
            self._clear()
            return 'committed',(len(rows),digest)
