"""Local socket service acceptance with synthetic databases."""
import base64
import json
import secrets
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from qryptpath.msp_access import AccessRegistry,AccessBroker
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace
from qryptpath.msp_local_service import LocalService,request,receive,MAX_FRAME

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/'examples/synthetic.json').read_bytes()
PW='synthetic-only-password'
ADMIN='synthetic-admin-password'

class ServiceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.w=EncryptedWorkspace.create(self.base/'workspace.db',secrets.token_bytes(32))
        self.w.save('demo-only',RAW,'json',[60,180],0)
        r=AccessRegistry.create(self.base/'registry.db',secrets.token_bytes(32),'admin',ADMIN,workspace=self.w)
        self.b=AccessBroker(self.w,r)
        self.sock=self.base/'api.sock'
        self.s=LocalService(self.sock,self.b,mode=0o600)
        self.t=threading.Thread(target=self.s.serve_forever,daemon=True)
        self.t.start()
        self.addCleanup(self.stop)
        self.admin=self.call('login',username='admin',password=ADMIN)['result']

    def stop(self):
        self.s.shutdown()
        self.t.join(5)
        self.s.server_close()
        self.b.close()

    def call(self,op,**kwargs):return request(self.sock,op,**kwargs)

    def viewer(self):
        self.assertTrue(self.call('add_user',token=self.admin,username='reader',password=PW,role='viewer',tenant='demo-only')['ok'])
        return self.call('login',username='reader',password=PW)['result']

    def test_read_scope(self):
        t=self.viewer()
        self.assertEqual(self.call('clients',token=t)['result'],[{'tenant':'demo-only','revision':1}])
        self.assertEqual(self.call('read',token=t,tenant='demo-only',revision=1)['result']['report']['inventory_size'],5)
        self.assertEqual(self.call('history',token=t,tenant='other')['error'],'permission-refused')
        self.assertEqual(self.call('save',token=t,tenant='demo-only',raw_b64=base64.b64encode(RAW).decode(),fmt='json',horizon=[60,180],expected_revision=1)['error'],'permission-refused')

    def test_analyst_save_and_revocation(self):
        self.assertTrue(self.call('add_user',token=self.admin,username='analyst',password=PW,role='analyst',tenant='demo-only')['ok'])
        t=self.call('login',username='analyst',password=PW)['result']
        self.assertEqual(self.call('save',token=t,tenant='demo-only',raw_b64=base64.b64encode(RAW).decode(),fmt='json',horizon=[60,180],expected_revision=1)['result'],2)
        self.assertTrue(self.call('revoke_user',token=self.admin,username='analyst')['ok'])
        self.assertEqual(self.call('clients',token=t)['error'],'permission-refused')

    def test_allowlist(self):
        for op,args in [('connection',{}),('_authorize',{}),('clients',{'token':self.admin,'extra':True}),('login',{'username':'admin'})]:
            self.assertEqual(self.call(op,**args)['error'],'invalid-request')
        self.assertTrue(self.call('clients',token=self.admin)['ok'])

    def test_frame_limit_and_duplicate_keys(self):
        for body in (None,b'{"operation":"clients","operation":"login","args":{}}'):
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(str(self.sock))
                s.sendall(struct.pack('!I',MAX_FRAME+1) if body is None else struct.pack('!I',len(body))+body)
                self.assertEqual(receive(s)['error'],'invalid-request')
        self.assertTrue(self.call('clients',token=self.admin)['ok'])

    def test_socket_permissions_and_occupied_path(self):
        self.assertEqual(self.sock.stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError):LocalService(self.sock,self.b)
        self.assertTrue(self.call('clients',token=self.admin)['ok'])

    def test_logout(self):
        t=self.viewer()
        self.assertTrue(self.call('logout',token=t)['ok'])
        self.assertEqual(self.call('clients',token=t)['error'],'permission-refused')

if __name__=='__main__':unittest.main()
