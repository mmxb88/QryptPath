"""Real SQLCipher audit and local RPC acceptance, synthetic data only."""
import secrets
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_access import AccessRegistry,AccessBroker
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace
from qryptpath.msp_local_service import LocalService,request
from qryptpath.msp_service_audit import AuditJournal

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/'examples/synthetic.json').read_bytes()
PW='synthetic-admin-password'

class AuditTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base=Path(t.name)
        self.key=secrets.token_bytes(32)
        self.j=AuditJournal.create(self.base/'audit.db',self.key)

    def event(self):
        c=secrets.token_hex(16)
        self.j.append(c,'read','intent')
        self.j.append(c,'read','success')

    def test_chain_and_reopen(self):
        self.event()
        self.event()
        self.assertEqual(AuditJournal(self.j.path,self.key).verify(),dict(valid=True,events=4,unresolved_intents=0,external_freshness_verified=False))
        self.assertNotIn(b'intent',self.j.path.read_bytes())
        with self.assertRaises(ValueError):AuditJournal(self.j.path,secrets.token_bytes(32))

    def test_tampering(self):
        self.event()
        with self.j.connection() as db:db.execute("UPDATE audit SET state='permission-refused' WHERE seq=2")
        self.assertFalse(self.j.verify()['valid'])
        with self.assertRaises(ValueError):AuditJournal(self.j.path,self.key)

    def test_truncation(self):
        self.event()
        with self.j.connection() as db:db.execute('DELETE FROM audit WHERE seq=2')
        self.assertFalse(self.j.verify()['valid'])

    def test_unresolved_intent(self):
        self.j.append(secrets.token_hex(16),'save','intent')
        self.assertTrue(self.j.verify()['valid'])
        self.assertEqual(self.j.verify()['unresolved_intents'],1)
        with self.assertRaises(ValueError):LocalService(self.base/'blocked.sock',None,audit=self.j)

    def service(self):
        w=EncryptedWorkspace.create(self.base/'workspace.db',secrets.token_bytes(32))
        w.save('demo-only',RAW,'json',[60,180],0)
        r=AccessRegistry.create(self.base/'registry.db',secrets.token_bytes(32),'admin',PW,workspace=w)
        broker=AccessBroker(w,r)
        path=self.base/'rpc.sock'
        s=LocalService(path,broker,audit=self.j)
        t=threading.Thread(target=s.serve_forever,daemon=True)
        t.start()
        def stop():
            s.shutdown();t.join(5);s.server_close();broker.close()
        self.addCleanup(stop)
        return path,s

    def test_service_audit_no_secrets(self):
        path,s=self.service()
        token=request(path,'login',username='admin',password=PW)['result']
        self.assertTrue(request(path,'read',token=token,tenant='demo-only',revision=1)['ok'])
        self.assertFalse(request(path,'read',token='x'*43,tenant='demo-only',revision=1)['ok'])
        self.assertFalse(request(path,'unknown',password=PW)['ok'])
        events=self.j.events()
        self.assertEqual([e['state'] for e in events],['intent','success','intent','success','intent','permission-refused','intent','invalid-request'])
        self.assertNotIn(PW,str(events))
        self.assertNotIn(token,str(events))
        self.assertTrue(self.j.verify()['valid'])

    def test_audit_failure_blocks_dispatch(self):
        path,s=self.service()
        with patch.object(self.j,'append',side_effect=ValueError('audit unavailable')),patch.object(s.broker,'login') as login:
            self.assertFalse(request(path,'login',username='admin',password=PW)['ok'])
            login.assert_not_called()
        self.assertTrue(s.audit_failed)
        self.assertFalse(request(path,'login',username='admin',password=PW)['ok'])

    def test_outcome_failure_leaves_unresolved_intent(self):
        path,s=self.service()
        append=self.j.append
        def fail(c,o,state):
            if state!='intent':raise ValueError('simulated outcome failure')
            return append(c,o,state)
        with patch.object(self.j,'append',side_effect=fail):
            self.assertFalse(request(path,'login',username='admin',password=PW)['ok'])
        self.assertTrue(s.audit_failed)
        self.assertEqual(self.j.verify()['unresolved_intents'],1)

if __name__=='__main__':unittest.main()
