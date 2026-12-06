"""Explicit, bounded synthetic inventory import. No background upload or retry."""
import base64
import hashlib
import stat
from dataclasses import dataclass
from pathlib import Path
from .core import identifier,integer
from .msp_pilot import assess
from .msp_windows_rpc import encode_frame
from .msp_windows_overlapped import LIMIT,check_frame

MAX_IMPORT_BYTES=LIMIT*3//4-4096

@dataclass(frozen=True)
class PreparedImport:
    tenant:str
    expected_revision:int
    fmt:str
    horizon:tuple
    raw:bytes
    sha256:str
    assets:int

def prepare(raw,fmt,tenant,revision,horizon):
    identifier(tenant);integer(revision,0,999)
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_IMPORT_BYTES or fmt not in ('csv','json'):
        raise ValueError('invalid inventory input')
    if type(horizon) not in (tuple,list) or len(horizon)!=2:raise ValueError('invalid horizon')
    lo,hi=horizon
    integer(lo,1,1200);integer(hi,lo,1200)
    report=assess(raw,fmt,[lo,hi],tenant if fmt=='csv' else None)
    if report['analysis']['tenant']!=tenant:raise ValueError('tenant mismatch')
    p=PreparedImport(tenant,revision,fmt,(lo,hi),raw,hashlib.sha256(raw).hexdigest(),report['inventory_size'])
    # Bound both the save request and the expected subsequent read response.
    check_frame(encode_frame({'operation':'save','args':arguments(p,'x'*43)}))
    check_frame(encode_frame({'ok':True,'result':dict(tenant=tenant,revision=revision+1,created='x'*64,report=report)}))
    return p

def arguments(p,token):
    return dict(token=token,tenant=p.tenant,fmt=p.fmt,horizon=list(p.horizon),
                expected_revision=p.expected_revision,raw_b64=base64.b64encode(p.raw).decode('ascii'))

def prepare_file(path,tenant,revision,horizon):
    p=Path(path)
    fmt=p.suffix.lower().lstrip('.')
    s=p.lstat()
    if not p.is_absolute() or not stat.S_ISREG(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400 or not 1<=s.st_size<=MAX_IMPORT_BYTES:
        raise ValueError('regular bounded local file required')
    with p.open('rb') as f:raw=f.read(MAX_IMPORT_BYTES+1)
    return prepare(raw,fmt,tenant,revision,horizon)
