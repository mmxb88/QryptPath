import secrets
import socket
import tempfile
import time
import unittest
from pathlib import Path
from threading import Thread
from qryptpath.msp_external_channel import frame, serve
from qryptpath.msp_external_deadline import DeadlineChannel
from qryptpath.msp_external_store import PersistentExternal


class DeadlineTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.session, self.old, self.new = [secrets.token_hex(32) for _ in range(3)]
        self.a,self.b=socket.socketpair()
        self.addCleanup(self.b.close)
        self.c=DeadlineChannel(self.a,self.key,self.session,0.2)
        self.addCleanup(self.c.close)

    def respond(self, data):
        def worker():
            try:
                self.b.recv(4096)
                self.b.sendall(data)
            except OSError: pass
        t=Thread(target=worker); t.start(); self.addCleanup(t.join,2)

    def test_roundtrip(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        store=PersistentExternal.initialize(Path(tmp.name)/'root.db',self.session,secrets.token_bytes(32),secrets.token_bytes(32),self.old)
        self.c.timeout=2
        def worker():
            with self.b.makefile('rb') as r, self.b.makefile('wb') as w:
                serve(r,w,store,self.key,self.session)
        t=Thread(target=worker); t.start()
        try:
            ticket=self.c.claim(self.c.read()); self.c.finish(ticket,self.new)
            self.assertEqual(self.c.read(),(1,self.new,False))
        finally:
            self.c.close(); t.join(3)
        self.assertFalse(t.is_alive())

    def test_no_response(self):
        start=time.monotonic()
        with self.assertRaises(TimeoutError): self.c.read()
        self.assertLess(time.monotonic()-start,2)
        self.assertTrue(self.c.failed)
        with self.assertRaises(PermissionError): self.c.read()
        self.assertEqual(self.c.seq,1)

    def test_partial_frame(self):
        self.respond(b'[')
        with self.assertRaises(TimeoutError): self.c.read()
        self.assertTrue(self.c.failed)

    def test_invalid_response(self):
        self.respond(frame(self.key,self.session,'response',1,[True,[0,'bad',False]]))
        with self.assertRaises(ValueError): self.c.read()
        self.assertTrue(self.c.failed)

    def test_forged_response(self):
        self.respond(frame(secrets.token_bytes(32),self.session,'response',1,[True,[0,self.old,False]]))
        with self.assertRaises(PermissionError): self.c.read()
        self.assertTrue(self.c.failed)

    def test_busy_not_sent(self):
        with self.c.lock:
            with self.assertRaisesRegex(PermissionError,'busy'): self.c.read()
        self.assertEqual(self.c.seq,0)
        self.assertFalse(self.c.failed)

    def test_peer_closed(self):
        self.b.close()
        with self.assertRaises((OSError,EOFError)): self.c.read()
        self.assertTrue(self.c.failed)

    def test_bounds(self):
        for timeout in (0,-1,31,float('inf'),float('nan'),True):
            with self.assertRaises(ValueError): DeadlineChannel(self.a,self.key,self.session,timeout)
