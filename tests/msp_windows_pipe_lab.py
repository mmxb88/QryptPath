import ctypes
import secrets
import sys
import unittest
from ctypes import wintypes as W
from qryptpath.msp_windows_pipe import (Native,Endpoint,descriptor,pipe_path,CLIENT_ACCESS,INVALID)

OWNER='S-1-5-21-100-200-300-1001'
CLIENT='S-1-5-21-100-200-300-1002'
NAME='QryptPath-MSP-'+'a'*32

class PipePolicyTests(unittest.TestCase):
    def test_narrow_mask(self):
        self.assertEqual(CLIENT_ACCESS&4,0)
        self.assertEqual(CLIENT_ACCESS&0x000c0000,0)
        self.assertEqual(CLIENT_ACCESS&0x80,0x80)
        self.assertEqual(CLIENT_ACCESS&0x40000000,0)
        self.assertEqual(descriptor(OWNER,CLIENT),f'O:{OWNER}D:P(A;;GA;;;{OWNER})(A;;0x00120083;;;{CLIENT})')
    def test_reject_broad_or_injected_identity(self):
        for s in ('S-1-1-0','S-1-5-32-545',OWNER,'S-1-5-21-1-2-3-0500',CLIENT+')(A;;GA;;;WD','S-1-5-21-1-2-3-4294967296'):
            with self.assertRaises(ValueError):descriptor(OWNER,s)
    def test_name_scope(self):
        self.assertEqual(pipe_path(NAME),'\\\\.\\pipe\\'+NAME)
        for s in ('other',NAME+'x',NAME.upper(),'\\\\remote\\pipe\\'+NAME):
            with self.assertRaises(ValueError):pipe_path(s)

@unittest.skipUnless(sys.platform=='win32','Windows required')
class NativePipeTests(unittest.TestCase):
    def setUp(self):
        self.api=Native()
        self.owner=self.api.current_sid()
        self.client=self.owner.rsplit('-',1)[0]+'-4294967294'
        self.name='QryptPath-MSP-'+secrets.token_hex(16)
    def test_native_owner_dacl_and_first_instance(self):
        with Endpoint(self.name,self.client) as server:
            self.assertTrue(server.acl_verified)
            owner,protected,entries=self.api.inspect(server.handle)
            self.assertEqual(owner,self.owner)
            self.assertTrue(protected)
            self.assertEqual(dict(entries)[self.client],CLIENT_ACCESS)
            with self.assertRaises(OSError):Endpoint(self.name,self.client)
            print('PIPE_DACL_READBACK_OK exact_aces=2 client_create_instance=false first_instance=true')
    def test_native_synthetic_bytes(self):
        with Endpoint(self.name,self.client) as server:
            # Service identity opens its own endpoint in this test. This does
            # not exercise access by the separate client SID.
            h=self.api.open(pipe_path(self.name),CLIENT_ACCESS,0,None,3,0x00110000,None)
            self.assertNotIn(h,(None,INVALID))
            try:
                server.accept()
                b=ctypes.create_string_buffer(b'0123456789abcdef')
                n=W.DWORD()
                self.assertTrue(self.api.write(h,b,16,ctypes.byref(n),None))
                self.assertEqual(n.value,16)
                self.assertEqual(server.receive_probe(),b'0123456789abcdef')
                print('PIPE_SYNTHETIC_BYTES_OK same_identity=true')
            finally:self.api.close(h)
    def test_accept_deadline(self):
        with Endpoint(self.name,self.client) as server:
            with self.assertRaises(TimeoutError):server.accept(.1)

if __name__=='__main__':unittest.main()
