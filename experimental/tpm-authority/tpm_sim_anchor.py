"""Simulator-only experiment; not a physical TPM or production security boundary.
Single trusted writer, protected configuration and simulator state required.
No real device, automatic reset, re-enrollment, recovery or retry.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import tempfile
from contextlib import contextmanager
import fcntl

from qryptpath.msp_authority_state_anchor import AuthorityAnchor
from qryptpath.msp_external_store import _hex
from qryptpath.msp_root_replay_witness import _receipt

INDEX='0x1500016'
LIMIT=256

def canonical(x):
    return json.dumps(x,separators=(',',':'),ensure_ascii=True).encode('ascii')

def event(identity,sequence,digest):
    return hashlib.sha256(canonical(['qryptpath-tpm-sim-v1',identity,sequence,digest])).digest()

def chain(identity,rows):
    head=bytes(32)
    for i,digest in enumerate(rows):
        head=hashlib.sha256(head+event(identity,i,_hex(digest))).digest()
    return head

class SimNV:
    def __init__(self,socket_path):
        p=Path(socket_path).resolve(strict=True)
        if not p.is_socket():
            raise PermissionError('dedicated simulator socket required')
        self.socket=p

    def run(self,tool,*args,data=None):
        if tool not in ('tpm2_nvdefine','tpm2_nvread','tpm2_nvextend'):
            raise PermissionError('unexpected lab command')
        if not self.socket.is_socket():
            raise PermissionError('simulator unavailable')
        result=subprocess.run([tool,'-T','swtpm:path='+str(self.socket),*args],
            input=data,capture_output=True,timeout=5,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        if result.returncode:
            raise OSError('TPM command refused or outcome uncertain: '+result.stderr.decode(errors='replace')[-1000:])
        return result.stdout

    def define(self):
        self.run('tpm2_nvdefine','-C','o','-s','32','-g','sha256',
                 '-a','nt=extend|ownerread|ownerwrite',INDEX)

    def read(self):
        raw=self.run('tpm2_nvread','-C','o','-s','32',INDEX)
        if len(raw)!=32:
            raise PermissionError('unexpected NV digest size')
        return raw

    def extend(self,data):
        if len(data)!=32:
            raise ValueError('fixed event digest required')
        self.run('tpm2_nvextend','-C','o','-i','-',INDEX,data=data)

class SimAnchor(AuthorityAnchor):
    def __init__(self,path,identity,nv):
        self.path=Path(path)
        self.identity=_hex(identity)
        if type(nv) is not SimNV:
            raise PermissionError('simulator only')
        self.nv=nv
        self.lock=self.path.with_suffix('.lock')

    @contextmanager
    def locked(self):
        fd=os.open(self.lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def write(self,rows):
        # Commit the complete bounded history via durable replacement.
        raw=canonical([self.identity,rows])
        with tempfile.NamedTemporaryFile(dir=self.path.parent,delete=False) as f:
            temp=Path(f.name)
            try:
                f.write(raw); f.flush(); os.fsync(f.fileno())
                os.replace(temp,self.path)
                fd=os.open(self.path.parent,os.O_RDONLY|os.O_DIRECTORY)
                try: os.fsync(fd)
                finally: os.close(fd)
            finally:
                temp.unlink(missing_ok=True)

    def validate(self):
        with self.path.open('rb') as f:
            raw=f.read(32769)
        if len(raw)>32768:
            raise PermissionError('oversize history')
        try: obj=json.loads(raw)
        except (ValueError,UnicodeError) as e: raise PermissionError('invalid history') from e
        if (type(obj) is not list or len(obj)!=2 or obj[0]!=self.identity
                or type(obj[1]) is not list or not 1<=len(obj[1])<=LIMIT
                or canonical(obj)!=raw):
            raise PermissionError('invalid history shape')
        rows=obj[1]
        expected=chain(self.identity,rows)
        if not hmac.compare_digest(self.nv.read(),expected):
            raise PermissionError('TPM/history mismatch')
        return rows,expected

    def initialize(self,digest):
        """Explicit fresh simulated NV provisioning only; never called by read."""
        digest=_hex(digest)
        with self.locked():
            if self.path.exists():
                raise PermissionError('history already exists')
            self.nv.define()  # existing index must refuse, never undefine.
            self.nv.extend(event(self.identity,0,digest))
            if self.nv.read()!=chain(self.identity,[digest]):
                raise PermissionError('genesis mismatch')
            self.write([digest])

    def read(self,identity):
        if _hex(identity)!=self.identity: raise PermissionError('wrong identity')
        with self.locked():
            rows,_=self.validate()
            return len(rows)-1,rows[-1]

    def advance(self,identity,expected,digest):
        if _hex(identity)!=self.identity: raise PermissionError('wrong identity')
        _receipt(expected); digest=_hex(digest)
        with self.locked():
            rows,head=self.validate()
            if expected!=(len(rows)-1,rows[-1]) or digest==rows[-1] or len(rows)>=LIMIT:
                raise PermissionError('exact successor required')
            addition=event(self.identity,len(rows),digest)
            self.nv.extend(addition)
            target=hashlib.sha256(head+addition).digest()
            if not hmac.compare_digest(self.nv.read(),target):
                raise PermissionError('TPM advancement uncertain')
            self.write(rows+[digest])
            return len(rows),digest
