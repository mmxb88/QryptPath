"""SQLCipher backed Windows dispatch lab, without native credential transport."""
import base64
import json
import secrets
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_access import AccessRegistry,AccessBroker
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_windows_rpc import AuditedDispatcher,encode_frame,decode_frame

RAW=(Path(__file__).resolve().parents[1]/'examples/synthetic.json').read_bytes()
PW='fictional-test-password'

def raw_for(tenant):
    data=json.loads(RAW);data['tenant']=tenant
    return json.dumps(data).encode()

class RPCFrameTests(unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(decode_frame(encode_frame({'a':[1,'x']})),{'a':[1,'x']})
    def test_invalid_frames(self):
        for body in (b'{"a":1,"a":2}',b'{"a":NaN}',b'{"a":Infinity}',b'\xff'):
            with self.assertRaises(ValueError):decode_frame(struct.pack('!I',len(body))+body)
        for raw in (b'',b'\0'*4,encode_frame({'a':1})+b'x',struct.pack('!I',2**32-1)+b'x'):
            with self.assertRaises(ValueError):decode_frame(raw)

class RPCAuditTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        p=Path(tmp.name)
        self.w=EncryptedWorkspace.create(p/'workspace.db',secrets.token_bytes(32))
        for tenant in ('alpha','beta'):self.w.save(tenant,raw_for(tenant),'json',[60,180],0)
        r=AccessRegistry.create(p/'registry.db',secrets.token_bytes(32),'admin',PW,workspace=self.w)
        self.b=AccessBroker(self.w,r)
        self.addCleanup(self.b.close)
        self.j=AuditJournal.create(p/'audit.db',secrets.token_bytes(32))
        self.d=AuditedDispatcher(self.b,self.j)
    def call(self,op,**args):
        return decode_frame(self.d.exchange(encode_frame({'operation':op,'args':args})))
    def login(self,name='admin'):
        result=self.call('login',username=name,password=PW)
        self.assertTrue(result['ok'])
        return result['result']
    def user(self,role):
        admin=self.login()
        self.assertTrue(self.call('add_user',token=admin,username='operator',password=PW,role=role,tenant='alpha')['ok'])
        return self.login('operator')
    def test_scoped_reader(self):
        token=self.user('viewer')
        self.assertEqual(self.call('clients',token=token)['result'],[{'tenant':'alpha','revision':1}])
        self.assertEqual(self.call('read',token=token,tenant='beta',revision=1)['error'],'permission-refused')
        self.assertEqual(self.call('save',token=token,tenant='alpha',raw_b64=base64.b64encode(raw_for('alpha')).decode(),fmt='json',horizon=[60,180],expected_revision=1)['error'],'permission-refused')
        events=self.j.events()
        self.assertNotIn(PW,str(events));self.assertNotIn(token,str(events))
        self.assertTrue(self.j.verify()['valid'])
    def test_analyst_write(self):
        token=self.user('analyst')
        args=dict(token=token,raw_b64=base64.b64encode(raw_for('alpha')).decode(),fmt='json',horizon=[60,180],expected_revision=1)
        self.assertEqual(self.call('save',tenant='alpha',**args)['result'],2)
        self.assertEqual(self.call('save',tenant='beta',**args)['error'],'permission-refused')
        self.assertEqual(len(self.w.history('beta')),1)
    def test_invalid_request_audited(self):
        self.assertEqual(decode_frame(self.d.exchange(b'bad'))['error'],'invalid-request')
        self.assertEqual([e['state'] for e in self.j.events()],['intent','invalid-request'])
    def test_audit_mandatory(self):
        with self.assertRaises(ValueError):AuditedDispatcher(self.b,None)
        self.j.append(secrets.token_hex(16),'save','intent')
        with self.assertRaises(ValueError):AuditedDispatcher(self.b,self.j)
    def test_intent_failure(self):
        with patch.object(self.j,'append',side_effect=ValueError('failure')),patch.object(self.b,'login') as login:
            self.assertEqual(self.call('login',username='admin',password=PW)['error'],'operation-refused')
            login.assert_not_called()
        self.assertTrue(self.d.failed)
        self.assertEqual(self.call('login',username='admin',password=PW)['error'],'operation-refused')
    def test_outcome_failure(self):
        append=self.j.append
        def fail(c,o,s):
            if s!='intent':raise OSError('failure')
            return append(c,o,s)
        with patch.object(self.j,'append',side_effect=fail):
            self.assertEqual(self.call('login',username='admin',password=PW)['error'],'operation-refused')
        self.assertEqual(self.j.verify()['unresolved_intents'],1)
        self.assertTrue(self.d.failed)

if __name__=='__main__':unittest.main()
