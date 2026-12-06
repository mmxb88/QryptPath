"""Native overlapped I/O tests under a disposable standard account; synthetic only."""
import secrets
import struct
import sys
import threading
import time
import unittest
from qryptpath.msp_windows_pipe import Native
from qryptpath.msp_windows_overlapped import IO,OverlappedEndpoint,Stopped,open_lab_client
from qryptpath.msp_windows_rpc import encode_frame,decode_frame

@unittest.skipUnless(sys.platform=='win32','Windows required')
class OverlappedTests(unittest.TestCase):
    def setUp(self):
        self.api=Native()
        self.owner=self.api.current_sid()
        self.client=self.owner.rsplit('-',1)[0]+'-4294967294'
        self.name='QryptPath-MSP-'+secrets.token_hex(16)
        self.server=OverlappedEndpoint(self.name,self.client)
        self.addCleanup(self.server.close)

    def open(self):
        h=open_lab_client(self.api,self.name)
        self.addCleanup(self.api.close,h)
        self.server.accept()
        return h,IO(self.api)

    def test_connect_timeout(self):
        start=time.monotonic()
        with self.assertRaises(TimeoutError):self.server.accept(.15)
        self.assertLess(time.monotonic()-start,3)
        print('OVERLAPPED_CONNECT_CANCELLED',flush=True)

    def test_read_timeout(self):
        h,io=self.open()
        start=time.monotonic()
        with self.assertRaises(TimeoutError):
            self.server.io.read_exact(self.server.handle,4,time.monotonic()+.15)
        self.assertLess(time.monotonic()-start,3)
        # Native handle reusable only after cancelled operation completed.
        io.call(h,'write',time.monotonic()+2,data=b'test')
        self.assertEqual(self.server.io.read_exact(self.server.handle,4,time.monotonic()+2),b'test')
        print('OVERLAPPED_READ_CANCELLED_REUSE_OK',flush=True)

    def test_stop_during_pending_read(self):
        self.open()
        stop=threading.Event()
        t=threading.Timer(.15,stop.set);t.start()
        try:
            with self.assertRaises(Stopped):
                self.server.io.read_exact(self.server.handle,4,time.monotonic()+3,stop)
        finally:t.cancel();t.join()
        print('OVERLAPPED_STOP_CANCELLED',flush=True)

    def test_frame_roundtrip(self):
        h,io=self.open()
        raw=encode_frame({'synthetic':'hello'})
        io.call(h,'write',time.monotonic()+2,data=raw)
        self.assertEqual(self.server.io.receive(self.server.handle,time.monotonic()+2),raw)
        self.server.io.call(self.server.handle,'write',time.monotonic()+2,data=raw)
        self.assertEqual(decode_frame(io.receive(h,time.monotonic()+2)),{'synthetic':'hello'})
        print('OVERLAPPED_BIDIRECTIONAL_OK',flush=True)

    def test_oversize_rejected(self):
        h,io=self.open()
        io.call(h,'write',time.monotonic()+2,data=struct.pack('!I',16385))
        with self.assertRaisesRegex(ValueError,'frame limit'):
            self.server.io.receive(self.server.handle,time.monotonic()+2)

    def test_peer_closed(self):
        h=open_lab_client(self.api,self.name)
        self.server.accept()
        self.api.close(h)
        with self.assertRaises(OSError):
            self.server.io.read_exact(self.server.handle,4,time.monotonic()+2)

if __name__=='__main__':unittest.main()
