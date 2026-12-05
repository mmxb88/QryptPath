"""Bounded client I/O over a privately provisioned connected socket."""
import io
import math
import select
import socket
import time
from threading import Lock
from .msp_approval import _key
from .msp_external_store import _hex
from .msp_external_channel import frame, receive, LIMIT
from .msp_sqlite import MAX_REV


class DeadlineChannel:
    """Owns the socket. Any uncertain exchange permanently closes this session.

    No retry or reconnect. Provision fresh sessions out of band. Not a launcher,
    OS sandbox or confidential network transport.
    """
    def __init__(self, sock, key, session, timeout=2.0):
        if (type(timeout) not in (int, float) or not math.isfinite(timeout)
                or not 0 < timeout <= 30):
            raise ValueError('invalid deadline')
        if type(sock) is not socket.socket:
            raise ValueError('connected socket required')
        self.key, self.session = _key(key), _hex(session)
        sock.getpeername()
        self.sock = sock
        self.sock.setblocking(False)
        self.timeout = timeout
        self.seq = 0
        self.failed = False
        self.lock = Lock()

    def _wait(self, deadline, writing=False):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('channel deadline')
        r, w, _ = select.select([] if writing else [self.sock],
                                [self.sock] if writing else [], [], remaining)
        if not (r or w):
            raise TimeoutError('channel deadline')
        if time.monotonic() >= deadline:
            raise TimeoutError('channel deadline')

    def _exchange(self, data, deadline):
        view = memoryview(data)
        while view:
            self._wait(deadline, True)
            try: n = self.sock.send(view)
            except BlockingIOError: continue
            if not n: raise EOFError('channel closed')
            view = view[n:]
        buf = bytearray()
        while True:
            self._wait(deadline)
            try: chunk = self.sock.recv(LIMIT+1-len(buf))
            except BlockingIOError: continue
            if not chunk: raise EOFError('channel closed')
            buf.extend(chunk)
            if len(buf) > LIMIT: raise ValueError('invalid frame size')
            if b'\n' in buf:
                if buf.count(b'\n') != 1 or not buf.endswith(b'\n'):
                    raise ValueError('unexpected trailing data')
                return receive(io.BytesIO(buf), self.key, self.session, 'response', self.seq)

    def _call(self, body, check):
        if not self.lock.acquire(blocking=False):
            raise PermissionError('channel busy; request not sent')
        try:
            if self.failed or self.seq >= MAX_REV-1:
                raise PermissionError('channel unavailable')
            deadline = time.monotonic() + self.timeout
            self.seq += 1
            try:
                data = frame(self.key, self.session, 'request', self.seq, body)
                if len(data)>LIMIT: raise ValueError('invalid frame size')
                reply = self._exchange(data, deadline)
                if type(reply) is not list or len(reply)!=2 or reply[0] is not True:
                    raise PermissionError('service denied or invalid response')
                result = check(reply[1])
                if time.monotonic() >= deadline: raise TimeoutError('channel deadline')
                return result
            except BaseException:
                self.failed = True
                self.sock.close()
                raise
        finally:
            self.lock.release()

    def close(self):
        with self.lock:
            self.failed = True
            self.sock.close()

    def read(self):
        def check(value):
            if (type(value) is not list or len(value)!=3 or type(value[0]) is not int
                    or not 0<=value[0]<=MAX_REV or type(value[2]) is not bool):
                raise ValueError('invalid state response')
            _hex(value[1])
            return tuple(value)
        return self._call(['read'], check)

    def claim(self, expected):
        return self._call(['claim',list(expected)], _hex)

    def finish(self, claim, new_mac):
        def check(value):
            if value is not None: raise ValueError('invalid finish response')
        return self._call(['finish',claim,new_mac], check)
