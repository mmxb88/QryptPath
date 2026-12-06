"""Experimental Windows platform-KSP RSA key wrapping; no physical TPM attestation."""
import ctypes
import os
import re
import sys
import hmac
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path
from .msp_windows_tpm import PROVIDER,probe

MAGIC=b'QRYPTPATH-CNG-TPM-RSA-OAEP256-1\0'
PREFIX='QryptPath-TPM-'
NAME=re.compile(r'QryptPath-TPM-[0-9a-f]{32}\Z')
SILENT=0x40
OAEP=4
SIZE=256
HANDLE=ctypes.c_size_t
DWORD=wintypes.DWORD
PTR=ctypes.c_void_p

class NativeRefusal(ValueError):pass

class Padding(ctypes.Structure):
    _fields_=[('pszAlgId',wintypes.LPCWSTR),('pbLabel',PTR),('cbLabel',DWORD)]

def name_bytes(name):
    if type(name) is not str or not NAME.fullmatch(name):raise ValueError('invalid QryptPath key name')
    return name.encode('ascii')

def encode(name,ciphertext):
    n=name_bytes(name)
    if type(ciphertext) is not bytes or len(ciphertext)!=SIZE:raise ValueError('invalid ciphertext')
    return MAGIC+n+ciphertext

def decode(raw):
    length=len(PREFIX)+32
    if type(raw) is not bytes or len(raw)!=len(MAGIC)+length+SIZE or not raw.startswith(MAGIC):
        raise ValueError('invalid TPM envelope')
    try:name=raw[len(MAGIC):len(MAGIC)+length].decode('ascii')
    except UnicodeDecodeError:raise ValueError('invalid key name') from None
    name_bytes(name)
    return name,raw[-SIZE:]

def bind(lib,name,args):
    f=getattr(lib,name);f.argtypes=args;f.restype=ctypes.c_long
    return f

def checked(status):
    if status:raise NativeRefusal(f'platform provider refused (0x{status & 0xffffffff:08x})')

class PlatformKeyStore:
    """Current-user, silent Microsoft Platform Crypto Provider only."""
    def __init__(self):
        if sys.platform!='win32':raise NativeRefusal('Windows required')
        r=probe()
        if r['status']!='hardware-reported' or r['virtual_isolation_reported']:
            raise NativeRefusal('unambiguous hardware-reporting provider required')
        self.lib=ctypes.WinDLL('ncrypt.dll',winmode=0x800)
        self.handle=HANDLE()
        self.free=bind(self.lib,'NCryptFreeObject',[HANDLE])
        self.open_provider=bind(self.lib,'NCryptOpenStorageProvider',[ctypes.POINTER(HANDLE),wintypes.LPCWSTR,DWORD])
        self.create=bind(self.lib,'NCryptCreatePersistedKey',[HANDLE,ctypes.POINTER(HANDLE),wintypes.LPCWSTR,wintypes.LPCWSTR,DWORD,DWORD])
        self.open=bind(self.lib,'NCryptOpenKey',[HANDLE,ctypes.POINTER(HANDLE),wintypes.LPCWSTR,DWORD,DWORD])
        self.set=bind(self.lib,'NCryptSetProperty',[HANDLE,wintypes.LPCWSTR,PTR,DWORD,DWORD])
        self.get=bind(self.lib,'NCryptGetProperty',[HANDLE,wintypes.LPCWSTR,PTR,DWORD,ctypes.POINTER(DWORD),DWORD])
        self.finalize=bind(self.lib,'NCryptFinalizeKey',[HANDLE,DWORD])
        self.enc=bind(self.lib,'NCryptEncrypt',[HANDLE,PTR,DWORD,PTR,PTR,DWORD,ctypes.POINTER(DWORD),DWORD])
        self.dec=bind(self.lib,'NCryptDecrypt',[HANDLE,PTR,DWORD,PTR,PTR,DWORD,ctypes.POINTER(DWORD),DWORD])
        checked(self.open_provider(ctypes.byref(self.handle),PROVIDER,0))
        if not self.handle.value:raise NativeRefusal('empty provider handle')
        try:
            flags=self.prop(self.handle,'Impl Type')
            if not flags&1 or flags&(2|32):raise NativeRefusal('provider policy mismatch')
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.handle.value:self.free(self.handle);self.handle=HANDLE()

    def __enter__(self):return self
    def __exit__(self,*args):self.close()

    def prop(self,key,name):
        v=DWORD();n=DWORD()
        checked(self.get(key,name,ctypes.byref(v),ctypes.sizeof(v),ctypes.byref(n),SILENT))
        if n.value!=ctypes.sizeof(v):raise NativeRefusal('invalid provider property')
        return v.value

    def set_dword(self,key,name,value):
        v=DWORD(value)
        checked(self.set(key,name,ctypes.byref(v),ctypes.sizeof(v),SILENT))

    def validate(self,key):
        alg=ctypes.create_unicode_buffer(32);n=DWORD()
        checked(self.get(key,'Algorithm Name',ctypes.byref(alg),ctypes.sizeof(alg),ctypes.byref(n),SILENT))
        if n.value>ctypes.sizeof(alg) or alg.value!='RSA':
            raise NativeRefusal('algorithm mismatch')
        if self.prop(key,'Length')!=2048 or self.prop(key,'Export Policy')!=0 or self.prop(key,'Key Usage')!=1:
            raise NativeRefusal('key policy mismatch')

    def provision(self,name):
        name_bytes(name)
        key=HANDLE()
        # No overwrite flag, no machine scope. A provider error can leave a
        # newly named key; never delete another key automatically.
        checked(self.create(self.handle,ctypes.byref(key),'RSA',name,0,SILENT))
        if not key.value:raise NativeRefusal('empty key handle')
        try:
            self.set_dword(key,'Length',2048)
            self.set_dword(key,'Export Policy',0)
            self.set_dword(key,'Key Usage',1)
            checked(self.finalize(key,SILENT))
            self.validate(key)
        finally:self.free(key)

    @contextmanager
    def existing(self,name):
        name_bytes(name)
        key=HANDLE()
        checked(self.open(self.handle,ctypes.byref(key),name,0,SILENT))
        if not key.value:raise NativeRefusal('empty key handle')
        try:
            self.validate(key)
            yield key
        finally:self.free(key)

    def transform(self,name,data,encrypt):
        if type(data) is not bytes or len(data)!=(32 if encrypt else SIZE):raise ValueError('invalid input')
        inp=(ctypes.c_ubyte*len(data)).from_buffer_copy(data)
        out=(ctypes.c_ubyte*SIZE)()
        n=DWORD()
        label=ctypes.create_string_buffer(MAGIC[:-1])
        padding=Padding('SHA256',ctypes.cast(label,PTR),len(MAGIC)-1)
        try:
            with self.existing(name) as key:
                f=self.enc if encrypt else self.dec
                checked(f(key,inp,len(data),ctypes.byref(padding),out,SIZE,ctypes.byref(n),OAEP|SILENT))
                if n.value!=(SIZE if encrypt else 32):raise NativeRefusal('invalid output size')
                return bytes(out[:n.value])
        finally:
            ctypes.memset(inp,0,len(data));ctypes.memset(out,0,SIZE)

    def wrap(self,name,key):return self.transform(name,key,True)
    def unwrap(self,name,ciphertext):return self.transform(name,ciphertext,False)

def protect_key(key,name,destination,*,authorized=False):
    if authorized is not True:raise ValueError('explicit consent required')
    if type(key) is not bytes or len(key)!=32:raise ValueError('32-byte key required')
    name_bytes(name)
    p=Path(destination)
    if p.exists() or p.is_symlink():raise FileExistsError('choose a new envelope path')
    with PlatformKeyStore() as store:
        ciphertext=store.wrap(name,key)
        if not hmac.compare_digest(store.unwrap(name,ciphertext),key):raise NativeRefusal('roundtrip failed')
    envelope=encode(name,ciphertext)
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(fd,'wb') as f:f.write(envelope);f.flush();os.fsync(f.fileno())

def load_protected_key(path):
    p=Path(path)
    if not p.is_file() or p.is_symlink():raise ValueError('existing regular TPM envelope required')
    with p.open('rb') as f:raw=f.read(len(MAGIC)+len(PREFIX)+32+SIZE+1)
    name,ciphertext=decode(raw)
    with PlatformKeyStore() as store:key=store.unwrap(name,ciphertext)
    if type(key) is not bytes or len(key)!=32:raise NativeRefusal('invalid unwrapped key')
    return key

def provision(name,*,authorized=False):
    if authorized is not True:raise ValueError('explicit consent required')
    name_bytes(name)
    with PlatformKeyStore() as store:store.provision(name)

def main(argv=None):
    import argparse,secrets
    from .msp_encrypted_workspace import load_key
    p=argparse.ArgumentParser(description=__doc__)
    s=p.add_subparsers(dest='op',required=True)
    a=s.add_parser('provision');a.add_argument('name');a.add_argument('--authorize',action='store_true')
    a=s.add_parser('wrap');a.add_argument('name');a.add_argument('source',type=Path);a.add_argument('destination',type=Path);a.add_argument('--authorize',action='store_true')
    a=s.add_parser('generate');a.add_argument('name');a.add_argument('destination',type=Path);a.add_argument('--authorize',action='store_true')
    a=s.add_parser('verify');a.add_argument('envelope',type=Path)
    a=p.parse_args(argv)
    try:
        if a.op=='provision':provision(a.name,authorized=a.authorize)
        elif a.op=='wrap':
            if not a.authorize:return 2
            protect_key(load_key(a.source),a.name,a.destination,authorized=True)
        elif a.op=='generate':protect_key(secrets.token_bytes(32),a.name,a.destination,authorized=a.authorize)
        else:load_protected_key(a.envelope)
    except (OSError,ValueError):return 2
    print('Platform KSP operation completed; no physical TPM attestation')
    return 0

if __name__=='__main__':raise SystemExit(main())
