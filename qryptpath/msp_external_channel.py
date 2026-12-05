"""Authenticated private IPC contract; no listener or production sandbox."""
import hmac
import json
from threading import Lock
from .msp_approval import _key
from .msp_external_store import _hex
from .msp_sqlite import encode, MAX_REV

LIMIT = 4096


def frame(key, session, direction, seq, body):
    payload = ['qryptpath-ipc-v1', _hex(session), direction, seq, body]
    return (encode([payload, hmac.digest(_key(key), encode(payload).encode(), 'sha256').hex()])+'\n').encode()


def receive(reader, key, session, direction, seq):
    raw = reader.readline(LIMIT+1)
    if not raw:
        raise EOFError('channel closed')
    if len(raw)>LIMIT or not raw.endswith(b'\n'):
        raise ValueError('invalid frame size')
    message = json.loads(raw)
    if type(message) is not list or len(message)!=2:
        raise ValueError('invalid frame')
    p, tag = message
    if (type(p) is not list or len(p)!=5 or p[:3]!=['qryptpath-ipc-v1',session,direction]
            or type(p[3]) is not int or p[3]!=seq):
        raise PermissionError('channel scope mismatch')
    if not hmac.compare_digest(_hex(tag),hmac.digest(_key(key),encode(p).encode(),'sha256').hex()):
        raise PermissionError('channel authentication failed')
    return p[4]


def send(writer, key, session, direction, seq, body):
    data = frame(key,session,direction,seq,body)
    if len(data)>LIMIT: raise ValueError('invalid frame size')
    writer.write(data); writer.flush()


def serve(reader, writer, store, key, session):
    """Run once on an independently provisioned fresh session, in a trusted process."""
    _key(key); _hex(session)
    for seq in range(1, MAX_REV):
        try: body = receive(reader,key,session,'request',seq)
        except (EOFError,ValueError,PermissionError,RecursionError): return
        try:
            if type(body) is not list or not body: raise ValueError('bad operation')
            if body == ['read']: result = store.read()
            elif len(body)==2 and body[0]=='claim' and type(body[1]) is list:
                result = store.claim(tuple(body[1]))
            elif len(body)==3 and body[0]=='finish': result = store.finish(body[1],body[2])
            else: raise ValueError('bad operation')
            reply = [True,result]
        except (ValueError,PermissionError): reply = [False,None]
        send(writer,key,session,'response',seq,reply)


class ExternalChannel:
    """Client only retains channel key; errors never trigger an automatic retry."""
    def __init__(self,reader,writer,key,session):
        self.reader,self.writer=reader,writer
        self.key,self.session=_key(key),_hex(session)
        self.seq=0; self.failed=False; self.lock=Lock()

    def _call(self,body):
        with self.lock:
            if self.failed or self.seq>=MAX_REV-1: raise PermissionError('channel unavailable')
            self.seq+=1
            try:
                send(self.writer,self.key,self.session,'request',self.seq,body)
                reply=receive(self.reader,self.key,self.session,'response',self.seq)
                if type(reply) is not list or len(reply)!=2 or type(reply[0]) is not bool:
                    raise ValueError('invalid response')
                if not reply[0]: raise PermissionError('service denied')
                return reply[1]
            except BaseException:
                self.failed=True
                raise

    def read(self):
        value=self._call(['read'])
        if (type(value) is not list or len(value)!=3 or type(value[0]) is not int
                or not 0<=value[0]<=MAX_REV or type(value[2]) is not bool):
            self.failed=True; raise ValueError('invalid state response')
        _hex(value[1])
        return tuple(value)

    def claim(self,expected): return _hex(self._call(['claim',list(expected)]))

    def finish(self,claim,new_mac):
        if self._call(['finish',claim,new_mac]) is not None:
            self.failed=True; raise ValueError('invalid finish response')
