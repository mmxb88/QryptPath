"""Strict bounded RPC framing and audited dispatch for the Windows service candidate.

No listener, OS service registration or production credential transport here.
"""
import binascii
import json
import secrets
import struct
import threading
from .__main__ import unique_pairs
from .msp_rpc_operations import OPERATIONS,dispatch,MAX_FRAME

def invalid_constant(value):
    raise ValueError('nonfinite JSON number')

def encode_frame(value):
    body=json.dumps(value,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('utf-8')
    if not 1<=len(body)<=MAX_FRAME:raise ValueError('frame size')
    return struct.pack('!I',len(body))+body

def decode_frame(raw):
    if type(raw) is not bytes or not 5<=len(raw)<=MAX_FRAME+4:raise ValueError('frame size')
    n=struct.unpack('!I',raw[:4])[0]
    if not 1<=n<=MAX_FRAME or len(raw)!=n+4:raise ValueError('frame length mismatch')
    return json.loads(raw[4:].decode('utf-8'),object_pairs_hook=unique_pairs,parse_constant=invalid_constant)

def failure(code):
    return encode_frame({'ok':False,'error':code})

class AuditedDispatcher:
    """Mandatory verified journal; serial operation and sticky audit failure."""
    def __init__(self,broker,audit):
        if audit is None:raise ValueError('audit required')
        verified=audit.verify()
        if verified.get('valid') is not True or verified.get('unresolved_intents')!=0:
            raise ValueError('audit admission refused')
        self.broker=broker
        self.audit=audit
        self.failed=False
        self.lock=threading.Lock()

    def exchange(self,raw):
        with self.lock:
            if self.failed:return failure('operation-refused')
            correlation=secrets.token_hex(16)
            op='invalid';request=None;error=None
            try:
                request=decode_frame(raw)
                if type(request) is dict and type(request.get('operation')) is str and request['operation'] in OPERATIONS:
                    op=request['operation']
            except (ValueError,TypeError,KeyError,OverflowError,RecursionError):error='invalid-request'
            except Exception:error='operation-refused'
            try:self.audit.append(correlation,op,'intent')
            except Exception:
                self.failed=True
                return failure('operation-refused')
            if error is None:
                try:
                    result=dispatch(self.broker,request)
                    response=encode_frame({'ok':True,'result':result})
                except PermissionError:error='permission-refused'
                except (ValueError,TypeError,KeyError,OverflowError,RecursionError,binascii.Error):error='invalid-request'
                except (OSError,EOFError):error='connection-refused'
                except Exception:error='operation-refused'
            try:self.audit.append(correlation,op,error or 'success')
            except Exception:
                self.failed=True
                return failure('operation-refused')
            return failure(error) if error else response
