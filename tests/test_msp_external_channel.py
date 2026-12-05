import io
import json
import secrets
import shutil
import sqlite3
from contextlib import closing
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_external_channel import ExternalChannel, frame, receive, serve, LIMIT
from qryptpath.msp_external_store import PersistentExternal


WORKER = '''import json,sys
from qryptpath.msp_external_channel import serve
from qryptpath.msp_external_store import PersistentExternal
identity,client,service,key,session=json.loads(sys.stdin.buffer.readline())
s=PersistentExternal(sys.argv[1],identity,bytes.fromhex(client),bytes.fromhex(service))
serve(sys.stdin.buffer,sys.stdout.buffer,s,bytes.fromhex(key),session)
'''


class ChannelTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'root.db'
        self.identity,self.old,self.new,self.session=[secrets.token_hex(32) for _ in range(4)]
        self.client,self.service,self.channel=[secrets.token_bytes(32) for _ in range(3)]
        self.store=PersistentExternal.initialize(self.path,self.identity,self.client,self.service,self.old)

    def start(self):
        session=secrets.token_hex(32)
        p=subprocess.Popen([sys.executable,'-c',WORKER,str(self.path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.addCleanup(self.close,p)
        p.stdin.write((json.dumps([self.identity,self.client.hex(),self.service.hex(),self.channel.hex(),session])+'\n').encode()); p.stdin.flush()
        return p,session,ExternalChannel(p.stdout,p.stdin,self.channel,session)

    @staticmethod
    def close(p):
        if p.poll() is None: p.kill()
        p.communicate(timeout=5)
        for stream in (p.stdin,p.stdout,p.stderr): stream.close()

    def test_process_roundtrip(self):
        p,session,c=self.start()
        self.assertEqual(c.read(),(0,self.old,False))
        ticket=c.claim(c.read()); c.finish(ticket,self.new)
        self.assertEqual(c.read(),(1,self.new,False))
        self.assertEqual(self.store.read(),(1,self.new,False))
        self.assertFalse(hasattr(c,'service'))

    def test_process_exit_after_claim(self):
        p,session,c=self.start(); ticket=c.claim(c.read())
        p.kill(); p.wait(timeout=5)
        _,_,fresh=self.start()
        self.assertEqual(fresh.read(),(0,self.old,True))
        with self.assertRaises(PermissionError): fresh.claim((0,self.old,False))
        self.assertTrue(fresh.failed)
        self.assertEqual(self.store.read(),(0,self.old,True))

    def test_wrong_channel_key(self):
        p,session,_=self.start()
        c=ExternalChannel(p.stdout,p.stdin,secrets.token_bytes(32),session)
        with self.assertRaises(EOFError): c.claim((0,self.old,False))
        self.assertTrue(c.failed); self.assertEqual(self.store.read(),(0,self.old,False))

    def test_replay_and_session(self):
        p,session,c=self.start(); c.read()
        p.stdin.write(frame(self.channel,session,'request',1,['claim',[0,self.old,False]])); p.stdin.flush()
        self.assertEqual(p.stdout.readline(),b''); self.assertEqual(self.store.read(),(0,self.old,False))
        p,session,c=self.start()
        p.stdin.write(frame(self.channel,self.session,'request',1,['claim',[0,self.old,False]])); p.stdin.flush()
        self.assertEqual(p.stdout.readline(),b''); self.assertEqual(self.store.read(),(0,self.old,False))

    def test_response_authentication(self):
        bad=frame(secrets.token_bytes(32),self.session,'response',1,[True,[0,self.old,False]])
        c=ExternalChannel(io.BytesIO(bad),io.BytesIO(),self.channel,self.session)
        with self.assertRaises(PermissionError): c.read()
        self.assertTrue(c.failed)
        with self.assertRaises(PermissionError): c.read()

    def test_oversized_frame(self):
        p,session,c=self.start()
        p.stdin.write(b'x'*(LIMIT+1)+b'\n'); p.stdin.flush()
        self.assertEqual(p.stdout.readline(),b''); self.assertEqual(self.store.read(),(0,self.old,False))

    def test_unknown_operation(self):
        p,session,c=self.start()
        with self.assertRaises(PermissionError): c._call(['reset'])
        self.assertTrue(c.failed); self.assertEqual(self.store.read(),(0,self.old,False))

    def test_integrated_guard(self):
        from qryptpath.msp_anchor_external import ExternallyGuardedIntent
        from qryptpath.msp_anchor_intent import issue_intent
        from qryptpath.msp_anchor_sealed import SealedIntentStore
        from qryptpath.msp_keyring_anchor import inspect, guarded_change
        from qryptpath.msp_keyring_sealed import SealedKeyring
        from qryptpath.msp_sealed import SealedPortfolio
        p=self.path.parent; reg=p/'keys.db'; anchor=p/'anchor.db'; preview=p/'preview.db'
        state,admin,auth,seal,intent,integrity,new=[secrets.token_bytes(32) for _ in range(7)]
        SealedPortfolio.initialize(p/'live.db',[('a','a','editor')],state,lambda:10**12)
        SealedKeyring.initialize(reg,p/'live.db',state,admin,auth,seal)
        old=inspect(reg,seal)
        SealedIntentStore.initialize(anchor,reg,seal,intent,integrity,old)
        shutil.copyfile(reg,preview)
        successor=guarded_change(preview,seal,old,admin,new)['next_reference']
        env=issue_intent(intent,old,successor)
        with closing(sqlite3.connect(anchor)) as db: mac=db.execute('SELECT mac FROM anchor_seal').fetchone()[0]
        self.path=p/'integrated.db'
        self.store=PersistentExternal.initialize(self.path,self.identity,self.client,self.service,mac)
        _,_,channel=self.start()
        store=ExternallyGuardedIntent(anchor,intent,integrity,channel)
        self.assertEqual(store.change(reg,seal,env,admin,new),2)
        self.assertEqual(store.status()['reference'],successor)
        self.assertEqual(channel.read()[0],3)
