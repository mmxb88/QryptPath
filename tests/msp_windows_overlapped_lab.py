"""Native overlapped I/O tests under a disposable standard account; synthetic only."""
import secrets
from concurrent.futures import ThreadPoolExecutor
import struct
import sys
import threading
import time
import unittest
from qryptpath.msp_windows_pipe import Native
from qryptpath.msp_windows_overlapped import IO,OverlappedEndpoint,Stopped,open_lab_client,LIMIT,CHUNK,check_frame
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
        io.call(h,'write',time.monotonic()+2,data=struct.pack('!I',LIMIT+1))
        with self.assertRaisesRegex(ValueError,'frame limit'):
            self.server.io.receive(self.server.handle,time.monotonic()+2)

    def test_maximum_frame_both_directions(self):
        h,io=self.open()
        raw=struct.pack('!I',LIMIT)+b'x'*LIMIT
        with ThreadPoolExecutor(max_workers=1) as pool:
            sending=pool.submit(io.send,h,raw,time.monotonic()+5)
            self.assertEqual(self.server.io.receive(self.server.handle,time.monotonic()+5),raw)
            sending.result(timeout=6)
            sending=pool.submit(self.server.io.send,self.server.handle,raw,time.monotonic()+5)
            self.assertEqual(io.receive(h,time.monotonic()+5),raw)
            sending.result(timeout=6)
        print('OVERLAPPED_MAX_FRAME_BIDIRECTIONAL bytes=1048576',flush=True)

    def test_blocked_write_deadline(self):
        h,io=self.open()
        raw=struct.pack('!I',LIMIT)+b'x'*LIMIT
        start=time.monotonic()
        # No consumer drains the server handle. Do not reuse a partial stream.
        with self.assertRaises(TimeoutError):io.send(h,raw,start+.3)
        self.assertLess(time.monotonic()-start,4)
        print('OVERLAPPED_BLOCKED_WRITE_CANCELLED',flush=True)

    def test_frame_validation(self):
        check_frame(struct.pack('!I',LIMIT)+b'x'*LIMIT)
        for raw in (b'',struct.pack('!I',0),struct.pack('!I',2)+b'x',struct.pack('!I',LIMIT+1)+b'x'*(LIMIT+1)):
            with self.assertRaises(ValueError):check_frame(raw)

    def test_incomplete_large_frame_deadline(self):
        h,io=self.open()
        io.call(h,'write',time.monotonic()+2,data=struct.pack('!I',LIMIT)+b'x'*100)
        with self.assertRaises(TimeoutError):self.server.io.receive(self.server.handle,time.monotonic()+.15)

    def test_peer_closed(self):
        h=open_lab_client(self.api,self.name)
        self.server.accept()
        self.api.close(h)
        with self.assertRaises(OSError):
            self.server.io.read_exact(self.server.handle,4,time.monotonic()+2)

if __name__=='__main__':unittest.main()
