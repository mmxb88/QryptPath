"""Windows current-user DPAPI key envelopes; no TPM guarantee."""
import ctypes
import os
from pathlib import Path
from ctypes import wintypes

MAGIC=b'QRYPTPATH-DPAPI-USER-1\0'
MAX_ENVELOPE=65536
CRYPTPROTECT_UI_FORBIDDEN=1


class Blob(ctypes.Structure):
    _fields_=[('cbData',wintypes.DWORD),('pbData',ctypes.POINTER(ctypes.c_ubyte))]


def transform(data,protect):
    if os.name!='nt':raise ValueError('Windows DPAPI required')
    if type(data) is not bytes or not 1<=len(data)<=MAX_ENVELOPE:raise ValueError('invalid data length')
    crypt=ctypes.WinDLL('crypt32',use_last_error=True)
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    buf=(ctypes.c_ubyte*len(data)).from_buffer_copy(data)
    src=Blob(len(data),ctypes.cast(buf,ctypes.POINTER(ctypes.c_ubyte)))
    dst=Blob()
    # No optional entropy, no machine-wide flag and no interactive prompts.
    ptr=ctypes.POINTER(Blob)
    if protect:
        func=crypt.CryptProtectData
        func.argtypes=[ptr,wintypes.LPCWSTR,ptr,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ptr]
        desc='QryptPath workspace key'
    else:
        func=crypt.CryptUnprotectData
        func.argtypes=[ptr,ctypes.c_void_p,ptr,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ptr]
        desc=None
    func.restype=wintypes.BOOL
    kernel.LocalFree.argtypes=[ctypes.c_void_p]
    kernel.LocalFree.restype=ctypes.c_void_p
    try:
        if not func(ctypes.byref(src),desc,None,None,None,CRYPTPROTECT_UI_FORBIDDEN,ctypes.byref(dst)):
            raise ValueError('DPAPI operation refused')
        if not dst.pbData or not 1<=dst.cbData<=MAX_ENVELOPE:raise ValueError('invalid DPAPI output')
        return ctypes.string_at(dst.pbData,dst.cbData)
    finally:
        ctypes.memset(buf,0,len(data))
        if dst.pbData:
            ctypes.memset(dst.pbData,0,dst.cbData)
            kernel.LocalFree(ctypes.cast(dst.pbData,ctypes.c_void_p))


def protect_key(key,destination):
    if type(key) is not bytes or len(key)!=32:raise ValueError('32-byte key required')
    envelope=MAGIC+transform(key,True)
    fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(envelope);f.flush();os.fsync(f.fileno())


def load_protected_key(path):
    p=Path(path)
    if p.is_symlink() or not p.is_file():raise ValueError('existing protected key required')
    with p.open('rb') as f:raw=f.read(MAX_ENVELOPE+len(MAGIC)+1)
    if not raw.startswith(MAGIC) or len(raw)>MAX_ENVELOPE+len(MAGIC):raise ValueError('invalid protected key envelope')
    key=transform(raw[len(MAGIC):],False)
    if len(key)!=32:raise ValueError('invalid decrypted key')
    return key


def main(argv=None):
    import argparse
    import secrets
    from .msp_encrypted_workspace import load_key
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation',choices=('generate','wrap','verify'))
    p.add_argument('destination',type=Path)
    p.add_argument('--source-key',type=Path)
    a=p.parse_args(argv)
    try:
        if a.operation=='generate' and a.source_key is None:protect_key(secrets.token_bytes(32),a.destination)
        elif a.operation=='wrap' and a.source_key is not None:protect_key(load_key(a.source_key),a.destination)
        elif a.operation=='verify' and a.source_key is None:load_protected_key(a.destination)
        else:return 2
    except (OSError,ValueError):return 2
    print('DPAPI operation completed')
    return 0


if __name__=='__main__':raise SystemExit(main())
