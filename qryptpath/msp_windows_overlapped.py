"""Experimental overlapped Windows pipe I/O; cancellation is drained before release.

No hard guarantee of driver cancellation latency; no permanent service.
One outstanding I/O per handle. The caller must serialize handle access.
"""
import ctypes
import math
import struct
import time
from ctypes import wintypes as W
from .msp_windows_pipe import Native,Endpoint,bind,REJECT_REMOTE,INVALID,CLIENT_ACCESS,pipe_path,sid
from .msp_windows_rpc import encode_frame,decode_frame

# Native pipe buffer stays 64 KiB; bounded user-space transfers are 32 KiB.
# Legacy synchronous transport keeps its independent 16 KiB limit.
LIMIT=1024*1024
CHUNK=32*1024

def check_frame(raw):
    if type(raw) is not bytes or not 5<=len(raw)<=LIMIT+4:raise ValueError('transport frame limit')
    if struct.unpack('!I',raw[:4])[0]!=len(raw)-4:raise ValueError('transport frame mismatch')

OVERLAPPED_FLAG=0x40000000
PENDING=997
CONNECTED=535
WAIT_TIMEOUT=258
INCOMPLETE=996
NOT_FOUND=1168

class Overlapped(ctypes.Structure):
    _fields_=[('Internal',ctypes.c_size_t),('InternalHigh',ctypes.c_size_t),
              ('Offset',W.DWORD),('OffsetHigh',W.DWORD),('hEvent',W.HANDLE)]

class Stopped(OSError):pass

class IO:
    def __init__(self,api):
        self.api=api
        k=ctypes.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
        P=ctypes.c_void_p;D=W.DWORD;H=W.HANDLE;B=W.BOOL
        self.event=bind(k,'CreateEventW',[P,B,B,W.LPCWSTR],H)
        self.result=bind(k,'GetOverlappedResultEx',[H,P,ctypes.POINTER(D),D,B],B)
        self.drain=bind(k,'GetOverlappedResult',[H,P,ctypes.POINTER(D),B],B)
        self.cancel=bind(k,'CancelIoEx',[H,P],B)

    def call(self,h,op,deadline,*,data=None,size=None,stop=None):
        if stop is not None and stop.is_set():raise Stopped('stop requested')
        if time.monotonic()>=deadline:raise TimeoutError('I/O deadline')
        if op=='read':
            if type(size) is not int or not 1<=size<=CHUNK:raise ValueError('read size')
            buf=ctypes.create_string_buffer(size)
        elif op=='write':
            if type(data) is not bytes or not 1<=len(data)<=CHUNK:raise ValueError('write size')
            size=len(data);buf=ctypes.create_string_buffer(data)
        elif op=='connect':buf=None
        else:raise ValueError('operation')
        event=self.event(None,True,False,None)
        if not event:raise ctypes.WinError(ctypes.get_last_error())
        ov=Overlapped();ov.hEvent=event
        n=W.DWORD();pending=False
        try:
            if op=='connect':ok=self.api.connect(h,ctypes.byref(ov))
            else:
                f=self.api.read if op=='read' else self.api.write
                ok=f(h,buf,size,ctypes.byref(n),ctypes.byref(ov))
            if not ok:
                error=ctypes.get_last_error()
                if op=='connect' and error==CONNECTED:return None
                if error!=PENDING:raise ctypes.WinError(error)
                pending=True
                while True:
                    if stop is not None and stop.is_set():raise Stopped('stop requested')
                    left=deadline-time.monotonic()
                    if left<=0:raise TimeoutError('I/O deadline')
                    ms=max(1,min(100,math.ceil(left*1000)))
                    if self.result(h,ctypes.byref(ov),ctypes.byref(n),ms,False):
                        pending=False;break
                    error=ctypes.get_last_error()
                    if error in (WAIT_TIMEOUT,INCOMPLETE):continue
                    # Completed error (e.g. broken pipe).
                    pending=False
                    raise ctypes.WinError(error)
            if op=='connect':return None
            if not 1<=n.value<=size:raise OSError('invalid I/O count')
            if op=='read':return bytes(buf.raw[:n.value])
            if n.value!=size:raise OSError('partial write; no replay')
        finally:
            if pending:
                # Keep OVERLAPPED and buffer alive until the kernel completes.
                # This drain may exceed deadline if the driver does not cancel.
                self.cancel(h,ctypes.byref(ov))
                self.drain(h,ctypes.byref(ov),ctypes.byref(n),True)
            self.api.close(event)

    def read_exact(self,h,size,deadline,stop=None):
        if type(size) is not int or not 1<=size<=LIMIT:raise ValueError('read size')
        out=bytearray()
        while len(out)<size:
            out.extend(self.call(h,'read',deadline,size=min(CHUNK,size-len(out)),stop=stop))
        return bytes(out)

    def send(self,h,raw,deadline,stop=None):
        check_frame(raw)
        for offset in range(0,len(raw),CHUNK):
            # Shared deadline for the entire frame, not a fresh timeout per chunk.
            self.call(h,'write',deadline,data=raw[offset:offset+CHUNK],stop=stop)

    def receive(self,h,deadline,stop=None):
        head=self.read_exact(h,4,deadline,stop)
        size=struct.unpack('!I',head)[0]
        if not 1<=size<=LIMIT:raise ValueError('transport frame limit')
        return head+self.read_exact(h,size,deadline,stop)

class OverlappedEndpoint(Endpoint):
    _open_flags=OVERLAPPED_FLAG
    _pipe_mode=REJECT_REMOTE # byte mode, blocking mode with overlapped operations
    def __init__(self,name,client_sid):
        super().__init__(name,client_sid)
        try:self.io=IO(self.api)
        except BaseException:self.close();raise

    def accept(self,timeout=3,stop=None):
        if not 0<timeout<=15:raise ValueError('timeout')
        self.io.call(self.handle,'connect',time.monotonic()+timeout,stop=stop)

    def receive_probe(self,*args,**kwargs):raise ValueError('use overlapped IO')
    def acknowledge_probe(self,*args,**kwargs):raise ValueError('use overlapped IO')

    def exchange_once(self,dispatcher,*,timeout=15,stop=None):
        if not 0<timeout<=15:raise ValueError('timeout')
        try:
            self.accept(timeout,stop)
            raw=self.io.receive(self.handle,time.monotonic()+timeout,stop)
            if stop is not None and stop.is_set():raise Stopped('stop requested')
            response=dispatcher.exchange(raw)
            check_frame(response)
            self.io.send(self.handle,response,time.monotonic()+timeout,stop)
            if self.io.read_exact(self.handle,1,time.monotonic()+timeout,stop)!=b'\x06':
                raise ValueError('response receipt missing')
        finally:
            if not self.api.disconnect(self.handle):
                error=ctypes.get_last_error()
                if error not in (232,233):raise ctypes.WinError(error)

def open_lab_client(api,name):
    """Test helper; callers must verify owner/DACL before sending credentials."""
    h=api.open(pipe_path(name),CLIENT_ACCESS,0,None,3,0x00110000|OVERLAPPED_FLAG,None)
    if h in (None,INVALID):raise ctypes.WinError(ctypes.get_last_error())
    return h


def request(name,expected_owner,operation,**args):
    """Lab-only client; native I/O cancellation and owner/DACL readback."""
    raw=encode_frame({'operation':operation,'args':args})
    check_frame(raw)
    api=Native()
    client=sid(api.current_sid());owner=sid(expected_owner)
    if client==owner:raise ValueError('distinct identities required')
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        try:h=open_lab_client(api,name);break
        except OSError as exc:
            if exc.winerror!=231:raise
            time.sleep(.02)
    else:raise TimeoutError('pipe busy')
    try:
        actual,protected,entries=api.inspect(h);masks=dict(entries)
        if actual!=owner or not protected or len(masks)!=2 or masks.get(owner) not in (0x10000000,0x1f01ff) or masks.get(client)!=CLIENT_ACCESS:
            raise PermissionError('server identity or DACL mismatch')
        io=IO(api)
        io.send(h,raw,time.monotonic()+15)
        response=decode_frame(io.receive(h,time.monotonic()+15))
        if type(response) is not dict or not ((set(response)=={'ok','result'} and response['ok'] is True) or (set(response)=={'ok','error'} and response['ok'] is False)):
            raise ValueError('invalid response')
        io.call(h,'write',time.monotonic()+15,data=b'\x06')
        return response
    finally:api.close(h)
