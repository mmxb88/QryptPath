"""Experimental local RPC over qualified named-pipe primitive, lab only.

16 KiB frames, one request per connection, no automatic replay, no service
registration. Native synchronous client writes are not hard-deadline I/O.
"""
import ctypes
import struct
import time
from ctypes import wintypes as W
from .msp_windows_pipe import Native,Endpoint,sid,pipe_path,CLIENT_ACCESS,INVALID,PROBE_ACK
from .msp_windows_rpc import encode_frame,decode_frame

LIMIT=16384

def write_exact(api,h,data):
    if type(data) is not bytes or not 1<=len(data)<=LIMIT+4:raise ValueError('transport length')
    b=ctypes.create_string_buffer(data);n=W.DWORD()
    if not api.write(h,b,len(data),ctypes.byref(n),None):raise ctypes.WinError(ctypes.get_last_error())
    if n.value!=len(data):raise OSError('partial write; do not replay')

def read_exact(api,h,size,deadline):
    if not 1<=size<=LIMIT:raise ValueError('transport length')
    result=bytearray()
    while len(result)<size and time.monotonic()<deadline:
        available=W.DWORD()
        if not api.peek(h,None,0,None,ctypes.byref(available),None):raise ctypes.WinError(ctypes.get_last_error())
        count=min(size-len(result),available.value)
        if not count:
            time.sleep(.01)
            continue
        b=ctypes.create_string_buffer(count);n=W.DWORD()
        if not api.read(h,b,count,ctypes.byref(n),None):raise ctypes.WinError(ctypes.get_last_error())
        if not 1<=n.value<=count:raise OSError('invalid read')
        result.extend(b.raw[:n.value])
    if len(result)!=size:raise TimeoutError('incomplete frame')
    return bytes(result)

def receive_frame(api,h,deadline):
    head=read_exact(api,h,4,deadline)
    size=struct.unpack('!I',head)[0]
    if not 1<=size<=LIMIT:raise ValueError('transport frame exceeds limit')
    return head+read_exact(api,h,size,deadline)

def check_frame(raw):
    if type(raw) is not bytes or not 5<=len(raw)<=LIMIT+4:raise ValueError('transport frame exceeds limit')
    if struct.unpack('!I',raw[:4])[0]!=len(raw)-4:raise ValueError('transport frame mismatch')

class LabTransport(Endpoint):
    def serve_once(self,dispatcher,timeout=15):
        self.accept(timeout)
        try:
            raw=receive_frame(self.api,self.handle,time.monotonic()+timeout)
            response=dispatcher.exchange(raw)
            check_frame(response)
            write_exact(self.api,self.handle,response)
            if self.receive_probe(timeout)!=PROBE_ACK:raise ValueError('response receipt missing')
        finally:
            if not self.api.disconnect(self.handle):
                error=ctypes.get_last_error()
                if error not in (232,233):raise ctypes.WinError(error)

def request(name,expected_owner,operation,**args):
    raw=encode_frame({'operation':operation,'args':args})
    check_frame(raw)
    api=Native()
    client=sid(api.current_sid());owner=sid(expected_owner)
    if client==owner:raise ValueError('distinct identities required')
    # Retry only a busy pipe before any request bytes have been sent.
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        h=api.open(pipe_path(name),CLIENT_ACCESS,0,None,3,0x00110000,None)
        if h not in (None,INVALID):break
        error=ctypes.get_last_error()
        if error!=231:raise ctypes.WinError(error)
        time.sleep(.02)
    else:raise TimeoutError('pipe busy')
    try:
        actual,protected,entries=api.inspect(h)
        masks=dict(entries)
        if actual!=owner or not protected or len(masks)!=2 or masks.get(owner) not in (0x10000000,0x1f01ff) or masks.get(client)!=CLIENT_ACCESS:
            raise PermissionError('server identity or DACL mismatch')
        write_exact(api,h,raw)
        response=decode_frame(receive_frame(api,h,time.monotonic()+15))
        if type(response) is not dict or not ((set(response)=={'ok','result'} and response['ok'] is True) or (set(response)=={'ok','error'} and response['ok'] is False)):
            raise ValueError('invalid response')
        write_exact(api,h,PROBE_ACK)
        return response
    finally:api.close(h)
