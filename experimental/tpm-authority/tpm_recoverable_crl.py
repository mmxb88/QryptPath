"""Offline experimental CRL rotation with content-addressed signed lists.
No network transport admission, automatic cleanup or physical TPM.
Trusted dedicated directory, CA configuration and exclusive writer.
"""
import hmac
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from crl_registry import _scope,_snapshot,_digest,_number,LIMIT
from tpm_recoverable_witness import RecoverableWitness
from tpm_sim_anchor import _hex,_receipt

class RecoverableCRL:
    def __init__(self,witness,*,ca_file,directory):
        if type(witness) is not RecoverableWitness:
            raise PermissionError('explicit recoverable witness required')
        self.witness=witness
        self.ca=Path(ca_file).resolve(strict=True)
        self.scope=_scope(self.ca)
        if witness.local.scopes!={self.scope}:
            raise PermissionError('dedicated CRL scope required')
        self.directory=Path(directory)
        self._bound()

    def _bound(self):
        p=self.directory.lstat()
        if not stat.S_ISDIR(p.st_mode) or p.st_uid!=os.geteuid() or stat.S_IMODE(p.st_mode)!=0o700:
            raise PermissionError('private CRL directory required')
        if not hmac.compare_digest(_scope(self.ca),self.scope):
            raise PermissionError('CA changed')

    def _sync(self):
        fd=os.open(self.directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(fd)
        finally: os.close(fd)

    def _read(self,digest,*,fresh):
        self._bound()
        p=self.directory/(_hex(digest)+'.crl')
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600:
                raise PermissionError('unsafe staged CRL')
            raw=f.read(LIMIT+1)
        if not 1<=len(raw)<=LIMIT or not hmac.compare_digest(_digest(raw),digest):
            raise PermissionError('staged CRL digest mismatch')
        return raw,_number(self.ca,raw,fresh=fresh)

    def stage(self,source):
        """Explicitly retain exact signed fresh bytes. Staging is not admission."""
        self._bound()
        raw=_snapshot(source)
        _number(self.ca,raw,fresh=True)
        digest=_digest(raw)
        p=self.directory/(digest+'.crl')
        if not os.path.lexists(p):
            with tempfile.NamedTemporaryFile(dir=self.directory,delete=False) as f:
                tmp=Path(f.name)
                try:
                    f.write(raw); f.flush(); os.fsync(f.fileno())
                    os.link(tmp,p); tmp.unlink()
                    self._sync()
                finally: tmp.unlink(missing_ok=True)
        retained,_=self._read(digest,fresh=True)
        if retained!=raw: raise PermissionError('staged bytes changed')
        self._sync()
        return digest

    def _rotation(self,old,new):
        _,n=self._read(old,fresh=False)
        _,m=self._read(new,fresh=True)
        if m<=n: raise PermissionError('CRL number must strictly increase')

    def rotate(self,new_file):
        self._bound()
        w=self.witness
        expected=w.read(self.scope)
        new=self.stage(new_file)
        self._rotation(expected[1],new)
        return w.advance(self.scope,expected,new)

    def recover(self,*,expected):
        """Offline only: operator excludes every other writer and reader.
        Verify both retained signed lists before changing either journal.
        The recovered witness selects the active bytes; no file pointer.
        """
        _receipt(expected)
        self._bound()
        w=self.witness
        with w._locked():
            old,new,scope=w._load()
            if scope!=self.scope or w._receipt_for(old)!=expected:
                raise PermissionError('wrong recovery predecessor')
            self._rotation(old[scope][1],new[scope][1])
        # Exclusive offline ownership across these two lock acquisitions.
        return w.recover(expected=expected)

    @contextmanager
    def guard(self):
        """Retain exact admitted CRL snapshot while holding witness locks."""
        self._bound()
        w=self.witness
        with w._locked(),w.local._transaction() as db:
            rows=w.local._validate(db)
            w._check(rows)
            digest=rows[self.scope][1]
            raw,_=self._read(digest,fresh=True)
            yield raw,bytes.fromhex(digest)
