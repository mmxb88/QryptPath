"""Native local named-pipe admission primitive; no credentials or service dispatch yet."""
import ctypes
import re
import sys
import time
from ctypes import wintypes as W

SID=re.compile(r'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}\Z')
NAME=re.compile(r'QryptPath-MSP-[0-9a-f]{32}\Z')
CLIENT_ACCESS=0x00120083 # SYNCHRONIZE, READ_CONTROL, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA
FIRST_INSTANCE=0x00080000
REJECT_REMOTE=8
PIPE_NOWAIT=1
INVALID=ctypes.c_void_p(-1).value
PROBE_ACK=b'QryptPath-ACK-v1'

def sid(value):
    if type(value) is not str or not SID.fullmatch(value):raise ValueError('explicit local/domain account SID required')
    nums=value.split('-')[4:]
    if any(str(int(n))!=n or int(n)>0xffffffff for n in nums) or int(nums[-1])<1000:
        raise ValueError('noncanonical or built-in SID')
    return value

def descriptor(owner,client):
    owner,client=sid(owner),sid(client)
    if owner==client:raise ValueError('separate service and client identities required')
    # No generic write for client: it would include FILE_CREATE_PIPE_INSTANCE.
    return f'O:{owner}D:P(A;;GA;;;{owner})(A;;0x{CLIENT_ACCESS:08x};;;{client})'

def pipe_path(name):
    if type(name) is not str or not NAME.fullmatch(name):raise ValueError('invalid pipe name')
    return '\\\\.\\pipe\\'+name

class SA(ctypes.Structure):
    _fields_=[('nLength',W.DWORD),('lpSecurityDescriptor',ctypes.c_void_p),('bInheritHandle',W.BOOL)]

def bind(lib,name,args,result):
    f=getattr(lib,name);f.argtypes=args;f.restype=result
    return f

class Native:
    def __init__(self):
        if sys.platform!='win32':raise OSError('Windows required')
        k=ctypes.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
        a=ctypes.WinDLL('advapi32.dll',use_last_error=True,winmode=0x800)
        P=ctypes.c_void_p;D=W.DWORD;H=W.HANDLE;B=W.BOOL
        self.close=bind(k,'CloseHandle',[H],B)
        self.local_free=bind(k,'LocalFree',[P],P)
        self.convert=bind(a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',[W.LPCWSTR,D,ctypes.POINTER(P),ctypes.POINTER(D)],B)
        self.create=bind(k,'CreateNamedPipeW',[W.LPCWSTR,D,D,D,D,D,D,ctypes.POINTER(SA)],H)
        self.connect=bind(k,'ConnectNamedPipe',[H,P],B)
        self.disconnect=bind(k,'DisconnectNamedPipe',[H],B)
        self.open=bind(k,'CreateFileW',[W.LPCWSTR,D,D,P,D,D,H],H)
        self.read=bind(k,'ReadFile',[H,P,D,ctypes.POINTER(D),P],B)
        self.write=bind(k,'WriteFile',[H,P,D,ctypes.POINTER(D),P],B)
        self.peek=bind(k,'PeekNamedPipe',[H,P,D,ctypes.POINTER(D),ctypes.POINTER(D),ctypes.POINTER(D)],B)
        self.current=bind(k,'GetCurrentProcess',[],H)
        self.token=bind(a,'OpenProcessToken',[H,D,ctypes.POINTER(H)],B)
        self.token_info=bind(a,'GetTokenInformation',[H,D,P,D,ctypes.POINTER(D)],B)
        self.sid_string=bind(a,'ConvertSidToStringSidW',[P,ctypes.POINTER(P)],B)
        self.get_security=bind(a,'GetSecurityInfo',[H,D,D,ctypes.POINTER(P),ctypes.POINTER(P),ctypes.POINTER(P),ctypes.POINTER(P),ctypes.POINTER(P)],D)
        self.get_control=bind(a,'GetSecurityDescriptorControl',[P,ctypes.POINTER(W.WORD),ctypes.POINTER(D)],B)
        self.get_ace=bind(a,'GetAce',[P,D,ctypes.POINTER(P)],B)

    def string_sid(self,p):
        s=ctypes.c_void_p()
        if not self.sid_string(p,ctypes.byref(s)):raise ctypes.WinError(ctypes.get_last_error())
        try:return ctypes.wstring_at(s)
        finally:self.local_free(s)

    def inspect(self,h):
        owner=ctypes.c_void_p();dacl=ctypes.c_void_p();sd=ctypes.c_void_p()
        status=self.get_security(h,6,5,ctypes.byref(owner),None,ctypes.byref(dacl),None,ctypes.byref(sd))
        if status:raise ctypes.WinError(status)
        try:
            if not owner.value or not dacl.value:raise OSError('missing owner or DACL')
            control=W.WORD();revision=W.DWORD()
            if not self.get_control(sd,ctypes.byref(control),ctypes.byref(revision)):raise ctypes.WinError(ctypes.get_last_error())
            header=ctypes.string_at(dacl,8)
            count=int.from_bytes(header[4:6],'little')
            if count!=2:raise OSError('unexpected ACE count')
            entries=[]
            for i in range(count):
                ace=ctypes.c_void_p()
                if not self.get_ace(dacl,i,ctypes.byref(ace)):raise ctypes.WinError(ctypes.get_last_error())
                head=ctypes.string_at(ace,8)
                if head[0]!=0 or head[1]!=0:raise OSError('unexpected ACE type or flags')
                entries.append((self.string_sid(ace.value+8),int.from_bytes(head[4:8],'little')))
            return self.string_sid(owner),bool(control.value&0x1000),entries
        finally:self.local_free(sd)

    def current_sid(self):
        h=W.HANDLE()
        if not self.token(self.current(),8,ctypes.byref(h)):raise ctypes.WinError(ctypes.get_last_error())
        try:
            n=W.DWORD()
            self.token_info(h,1,None,0,ctypes.byref(n))
            if not 0<n.value<=65536:raise OSError('token size')
            b=ctypes.create_string_buffer(n.value)
            if not self.token_info(h,1,b,n.value,ctypes.byref(n)):raise ctypes.WinError(ctypes.get_last_error())
            p=ctypes.cast(b,ctypes.POINTER(ctypes.c_void_p))[0]
            s=ctypes.c_void_p()
            if not self.sid_string(p,ctypes.byref(s)):raise ctypes.WinError(ctypes.get_last_error())
            try:return ctypes.wstring_at(s)
            finally:self.local_free(s)
        finally:self.close(h)

class Endpoint:
    """One server instance, no TCP, no default DACL, no remote clients."""
    _max_instances=1
    _open_flags=0
    _pipe_mode=PIPE_NOWAIT|REJECT_REMOTE
    def __init__(self,name,client_sid):
        self.api=Native()
        self.path=pipe_path(name)
        owner=self.api.current_sid()
        self.sddl=descriptor(owner,client_sid)
        p=ctypes.c_void_p()
        if not self.api.convert(self.sddl,1,ctypes.byref(p),None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            attrs=SA(ctypes.sizeof(SA),p,False)
            h=self.api.create(self.path,3|FIRST_INSTANCE|self._open_flags,self._pipe_mode,self._max_instances,65536,65536,0,ctypes.byref(attrs))
            if h in (None,INVALID):raise ctypes.WinError(ctypes.get_last_error())
            self.handle=h
        finally:self.api.local_free(p)
        try:
            actual_owner,protected,entries=self.api.inspect(self.handle)
            masks=dict(entries)
            if actual_owner!=owner or not protected or len(masks)!=2 or masks.get(owner) not in (0x10000000,0x1f01ff) or masks.get(client_sid)!=CLIENT_ACCESS:
                raise OSError('named pipe DACL readback mismatch')
            self.acl_verified=True
        except BaseException:
            self.close()
            raise

    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def close(self):
        if self.handle is not None:
            self.api.close(self.handle)
            self.handle=None

    def accept(self,timeout=3):
        if not 0<timeout<=15:raise ValueError('invalid timeout')
        until=time.monotonic()+timeout
        while time.monotonic()<until:
            ok=self.api.connect(self.handle,None)
            if ok:return
            if not ok:
                err=ctypes.get_last_error()
                if err==535:return # ERROR_PIPE_CONNECTED
                if err!=536:raise ctypes.WinError(err) # ERROR_PIPE_LISTENING
            time.sleep(.01)
        raise TimeoutError('pipe accept timed out')

    def receive_probe(self,timeout=3):
        # Fixed-size synthetic probe, not credential transport.
        if not 0<timeout<=15:raise ValueError('invalid timeout')
        until=time.monotonic()+timeout
        result=bytearray()
        while time.monotonic()<until and len(result)<16:
            b=ctypes.create_string_buffer(16-len(result));n=W.DWORD()
            if self.api.read(self.handle,b,len(b),ctypes.byref(n),None):
                if n.value:result.extend(b.raw[:n.value])
            else:
                err=ctypes.get_last_error()
                if err!=232:raise ctypes.WinError(err)
            if len(result)<16:time.sleep(.01)
        if len(result)!=16:raise TimeoutError('probe incomplete')
        return bytes(result)

    def acknowledge_probe(self):
        # Small bounded synthetic reply. Client holds its handle until ACK.
        n=W.DWORD();b=ctypes.create_string_buffer(PROBE_ACK)
        if not self.api.write(self.handle,b,len(PROBE_ACK),ctypes.byref(n),None):
            raise ctypes.WinError(ctypes.get_last_error())
        if n.value!=len(PROBE_ACK):raise OSError('incomplete acknowledgement')
        if self.receive_probe(10)!=PROBE_ACK:raise ValueError('missing receipt')

def synthetic_client(name,payload,*,expected_owner):
    if type(payload) is not bytes or len(payload)!=16:raise ValueError('synthetic probe requires 16 bytes')
    api=Native()
    expected_owner=sid(expected_owner)
    client_sid=sid(api.current_sid())
    if expected_owner==client_sid:raise ValueError('distinct server identity required')
    # SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION; no server impersonation.
    h=api.open(pipe_path(name),CLIENT_ACCESS,0,None,3,0x00110000,None)
    if h in (None,INVALID):raise ctypes.WinError(ctypes.get_last_error())
    try:
        owner,protected,entries=api.inspect(h)
        masks=dict(entries)
        if owner!=expected_owner or not protected or len(masks)!=2 or masks.get(owner) not in (0x10000000,0x1f01ff) or masks.get(client_sid)!=CLIENT_ACCESS:
            raise PermissionError('unexpected server owner or access policy')
        n=W.DWORD();b=ctypes.create_string_buffer(payload)
        if not api.write(h,b,len(payload),ctypes.byref(n),None):raise ctypes.WinError(ctypes.get_last_error())
        if n.value!=len(payload):raise OSError('probe write incomplete')
        deadline=time.monotonic()+15
        available=W.DWORD()
        while time.monotonic()<deadline:
            if not api.peek(h,None,0,None,ctypes.byref(available),None):raise ctypes.WinError(ctypes.get_last_error())
            if available.value>=len(PROBE_ACK):break
            time.sleep(.01)
        else:raise TimeoutError('probe acknowledgement timeout')
        b=ctypes.create_string_buffer(len(PROBE_ACK));n=W.DWORD()
        if not api.read(h,b,len(PROBE_ACK),ctypes.byref(n),None):raise ctypes.WinError(ctypes.get_last_error())
        if n.value!=len(PROBE_ACK) or b.raw!=PROBE_ACK:raise ValueError('invalid probe acknowledgement')
        if not api.write(h,b,len(PROBE_ACK),ctypes.byref(n),None):raise ctypes.WinError(ctypes.get_last_error())
        if n.value!=len(PROBE_ACK):raise OSError('incomplete receipt')
    finally:api.close(h)
