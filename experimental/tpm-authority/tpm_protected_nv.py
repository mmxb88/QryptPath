"""Isolated simulator only. Trusted socket, writer and verifier host.
No physical devices, automatic recovery, reset or deletion API.
"""
import hashlib
import hmac
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from tpm_sim_anchor import SimAnchor,chain,event,_hex

INDEX='0x1500018'
ATTR=0x02040044  # authread|authwrite|nt=extend|no_da (lab only)
WRITTEN=0x20000000

def secret_ok(secret):
    # Fixed 32 ASCII hex characters; file-based authorization, not argv secrets.
    if type(secret) is not bytes or re.fullmatch(b'[0-9a-f]{32}',secret) is None:
        raise ValueError('explicit laboratory authorization required')

def public_name(written):
    raw=struct.pack('>IHIHH',int(INDEX,16),11,ATTR|(WRITTEN if written else 0),0,32)
    return '000b'+hashlib.sha256(raw).hexdigest()

def validate_public(raw,written):
    if type(raw) is not bytes or len(raw)>4096:
        raise PermissionError('unexpected NV metadata')
    attrs=ATTR|(WRITTEN if written else 0)
    # Numeric metadata and computed Name are authoritative; friendly attribute
    # string is display-only. Empty authPolicy may be omitted by the tool.
    pattern=(rb'0x1500018:\n  name: ([0-9a-f]{68})\n'
             rb'  hash algorithm:\n    friendly: sha256\n    value: 0x[Bb]\n'
             rb'  attributes:\n    friendly: [a-zA-Z0-9_=|]+\n'
             rb'    value: 0x([0-9A-Fa-f]+)\n  size: 32'
             rb'(?:\n  authorization policy: *)?\n*')
    m=re.fullmatch(pattern,raw)
    if m is None or int(m[2],16)!=attrs or not hmac.compare_digest(m[1].decode(),public_name(written)):
        raise PermissionError('unexpected NV public profile')

class ProtectedNV:
    def __init__(self,socket_path,index_secret):
        self.socket=Path(socket_path).resolve(strict=True)
        if not self.socket.is_socket():
            raise PermissionError('dedicated simulator socket required')
        secret_ok(index_secret)
        self._secret=index_secret

    def _call(self,tool,*args,data=None):
        if tool not in ('nvdefine','nvreadpublic','nvread','nvextend') or not self.socket.is_socket():
            raise PermissionError('unexpected command or unavailable simulator')
        try:
            r=subprocess.run(['/usr/bin/tpm2_'+tool,'-T','swtpm:path='+str(self.socket),*args],
                input=data,capture_output=True,timeout=5,
                env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        except subprocess.TimeoutExpired as exc:
            raise OSError('NV command outcome uncertain') from exc
        if r.returncode:
            raise PermissionError('NV command denied or outcome uncertain')
        return r.stdout

    def check(self,written):
        validate_public(self._call('nvreadpublic',INDEX),written)

    def define(self,owner_secret):
        secret_ok(owner_secret)
        if owner_secret==self._secret:
            raise PermissionError('separate owner authorization required')
        with tempfile.TemporaryDirectory(prefix='qp-nv-auth-') as tmp:
            p=Path(tmp); (p/'owner').write_bytes(owner_secret); (p/'index').write_bytes(self._secret)
            (p/'owner').chmod(0o600); (p/'index').chmod(0o600)
            self._call('nvdefine','-C','o','-P','file:'+str(p/'owner'),'-p','file:'+str(p/'index'),
                       '-g','sha256','-s','32','-a','nt=extend|authread|authwrite|no_da',INDEX)
        self.check(False)

    def _authorized(self,tool,*args,data=None):
        with tempfile.TemporaryDirectory(prefix='qp-nv-auth-') as tmp:
            p=Path(tmp)/'index'; p.write_bytes(self._secret); p.chmod(0o600)
            return self._call(tool,'-C',INDEX,'-P','file:'+str(p),*args,INDEX,data=data)

    def read(self):
        self.check(True)
        raw=self._authorized('nvread','-s','32')
        if len(raw)!=32:
            raise PermissionError('unexpected NV size')
        return raw

    def extend(self,data,*,genesis=False):
        if type(data) is not bytes or len(data)!=32:
            raise ValueError('fixed event digest required')
        self.check(not genesis)
        self._authorized('nvextend','-i','-',data=data)
        self.check(True)

class ProtectedAnchor(SimAnchor):
    """Separate opt-in adapter, not accepted by the historical CRL adapter."""
    def __init__(self,path,identity,nv):
        if type(nv) is not ProtectedNV:
            raise PermissionError('authenticated simulator profile required')
        self.path=Path(path); self.identity=_hex(identity); self.nv=nv
        self.lock=self.path.with_suffix('.lock')

    def initialize(self,digest,*,owner_secret):
        digest=_hex(digest)
        with self.locked():
            if self.path.exists():
                raise PermissionError('history already exists')
            self.nv.define(owner_secret)
            self.nv.extend(event(self.identity,0,digest),genesis=True)
            if self.nv.read()!=chain(self.identity,[digest]):
                raise PermissionError('genesis mismatch')
            self.write([digest])
