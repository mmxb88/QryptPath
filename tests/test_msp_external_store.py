import json
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from qryptpath.msp_external_store import PersistentExternal


class PersistentExternalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/'root.db'
        self.identity, self.old, self.new = [secrets.token_hex(32) for _ in range(3)]
        self.client, self.service = [secrets.token_bytes(32) for _ in range(2)]
        self.store = PersistentExternal.initialize(self.path,self.identity,self.client,self.service,self.old)
        self.expected = (0,self.old,False)

    def reopen(self):
        return PersistentExternal(self.path,self.identity,self.client,self.service)

    def child(self, action, ticket=None):
        code = '''import json,os,sys
from qryptpath.msp_external_store import PersistentExternal
identity,client,service,old,new,ticket=json.load(sys.stdin)
s=PersistentExternal(sys.argv[1],identity,bytes.fromhex(client),bytes.fromhex(service))
if sys.argv[2]=='claim':
    s.claim((0,old,False)); os._exit(81)
if sys.argv[2]=='before':
    original=s._write
    def interrupted(db,row):
        original(db,row); os._exit(82)
    s._write=interrupted
s.finish(ticket,new); os._exit(83)
'''
        return subprocess.run([sys.executable,'-c',code,str(self.path),action],input=json.dumps([self.identity,self.client.hex(),self.service.hex(),self.old,self.new,ticket]),text=True,timeout=10).returncode

    def test_normal_and_stale(self):
        ticket=self.store.claim(self.expected)
        self.assertEqual(self.reopen().read(),(0,self.old,True))
        self.reopen().finish(ticket,self.new)
        self.assertEqual(self.reopen().read(),(1,self.new,False))
        with self.assertRaises(PermissionError): self.store.finish(ticket,self.old)
        with self.assertRaises(PermissionError): self.store.claim(self.expected)

    def test_identity_and_keys(self):
        for identity,client,service in [(self.new,self.client,self.service),(self.identity,self.service,self.client),(self.identity,self.client,secrets.token_bytes(32))]:
            with self.assertRaises(PermissionError): PersistentExternal(self.path,identity,client,service)
        with self.assertRaises(ValueError): PersistentExternal(self.path,self.identity,self.service,self.service)
        self.assertEqual(self.store.read(),self.expected)

    def test_tamper(self):
        self.store.claim(self.expected)
        with closing(sqlite3.connect(self.path)) as db:
            with db: db.execute('UPDATE root SET claim=NULL')
        with self.assertRaisesRegex(PermissionError,'integrity'): self.reopen()

    def test_claim_crash(self):
        self.assertEqual(self.child('claim'),81)
        self.assertEqual(self.reopen().read(),(0,self.old,True))
        with self.assertRaises(PermissionError): self.reopen().claim(self.expected)

    def test_finish_before_commit_crash(self):
        ticket=self.store.claim(self.expected)
        self.assertEqual(self.child('before',ticket),82)
        self.assertEqual(self.reopen().read(),(0,self.old,True))

    def test_finish_after_commit_crash(self):
        ticket=self.store.claim(self.expected)
        self.assertEqual(self.child('after',ticket),83)
        self.assertEqual(self.reopen().read(),(1,self.new,False))
        with self.assertRaises(PermissionError): self.reopen().finish(ticket,self.old)

    def test_concurrent_claim(self):
        def attempt(_):
            try: return self.reopen().claim(self.expected)
            except PermissionError: return None
        with ThreadPoolExecutor(max_workers=8) as pool: results=[r for r in pool.map(attempt,range(32)) if r is not None]
        self.assertEqual(len(results),1)
        with self.assertRaises(PermissionError): self.store.finish(secrets.token_hex(32),self.new)
        self.store.finish(results[0],self.new)
        self.assertEqual(self.reopen().read(),(1,self.new,False))

    def test_integrated_guard(self):
        from qryptpath.msp_anchor_external import ExternallyGuardedIntent
        from qryptpath.msp_anchor_intent import issue_intent
        from qryptpath.msp_anchor_sealed import SealedIntentStore
        from qryptpath.msp_keyring_anchor import inspect, guarded_change
        from qryptpath.msp_keyring_sealed import SealedKeyring
        from qryptpath.msp_sealed import SealedPortfolio
        import shutil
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
        external=PersistentExternal.initialize(p/'integrated.db',self.identity,self.client,self.service,mac)
        store=ExternallyGuardedIntent(anchor,intent,integrity,external)
        self.assertEqual(store.change(reg,seal,env,admin,new),2)
        external=PersistentExternal(p/'integrated.db',self.identity,self.client,self.service)
        self.assertEqual(external.read()[0],3)
        self.assertEqual(ExternallyGuardedIntent(anchor,intent,integrity,external).status()['reference'],successor)
