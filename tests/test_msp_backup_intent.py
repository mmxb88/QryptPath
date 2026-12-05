import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_backup_intent import stage, finish
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from qryptpath.msp_sqlite import encode
from test_msp_portfolio import document


@unittest.skipUnless(sys.platform == 'linux', 'Linux receipt lab')
class BackupIntentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        p = Path(tmp.name); self.data = p/'data'; self.receipts = p/'receipts'
        self.data.mkdir(mode=0o700); self.receipts.mkdir(mode=0o700)
        self.path = p/'live.db'; self.name = 'snapshot.qpbk'
        self.state, self.backup, self.key = [secrets.token_bytes(32) for _ in range(3)]
        self.context = b'synthetic/portfolio'
        self.p, keys, _ = SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,lambda:10**12)
        self.token = self.p.login(keys['a']); self.cp = inspect_snapshot(self.path,self.state)
        self.raw = self.path.read_bytes(); self.final = self.data/self.name
        self.receipt = self.receipts/(self.name+'.intent')

    def stage(self):
        return stage(self.data,self.receipts,self.name,self.raw,self.state,self.backup,self.key,self.context,self.cp)

    def finish(self, key=None, cp=None, context=None):
        return finish(self.data,self.receipts,self.name,self.state,self.backup,self.key if key is None else key,
                      self.context if context is None else context,self.cp if cp is None else cp)

    def test_stage_and_retry(self):
        env = self.stage(); self.assertFalse(self.final.exists())
        self.assertEqual(json.loads(self.receipt.read_bytes()),env)
        self.assertTrue(self.finish()['created']); self.assertFalse(self.finish()['created'])
        self.assertEqual(self.final.read_bytes(),(self.data/env['payload']['temporary']).read_bytes())
        self.assertEqual(self.path.read_bytes(),self.raw)

    def test_missing_receipt(self):
        with self.assertRaises(FileNotFoundError): self.finish()
        self.assertFalse(self.final.exists())

    def test_tampered_receipt(self):
        env = self.stage(); env['payload']['digest']='0'*64
        self.receipt.write_text(encode(env))
        with self.assertRaisesRegex(PermissionError,'authentication'): self.finish()
        self.assertFalse(self.final.exists())

    def test_wrong_key_context_and_stale(self):
        self.stage()
        with self.assertRaises(PermissionError): self.finish(key=secrets.token_bytes(32))
        with self.assertRaises(PermissionError): self.finish(context=b'other')
        self.p.put(self.token,'a',document('a'),0)
        with self.assertRaises(PermissionError): self.finish(cp=inspect_snapshot(self.path,self.state))
        self.assertFalse(self.final.exists())

    def test_receipt_no_overwrite(self):
        self.stage(); before = self.receipt.read_bytes()
        with self.assertRaises(FileExistsError): self.stage()
        self.assertEqual(self.receipt.read_bytes(),before)
        self.assertTrue(self.finish()['created'])

    def test_corrupt_stage(self):
        env=self.stage(); path=self.data/env['payload']['temporary']; path.write_bytes(b'changed')
        with self.assertRaises(PermissionError): self.finish()
        self.assertFalse(self.final.exists())

    def test_scope_and_permissions(self):
        with self.assertRaises(ValueError): stage(self.data,self.data,self.name,self.raw,self.state,self.backup,self.key,self.context,self.cp)
        self.stage(); self.receipt.chmod(0o644)
        with self.assertRaises(PermissionError): self.finish()
        self.assertFalse(self.final.exists())

    def test_exit_after_receipt(self):
        code='''import json,os,sys
from pathlib import Path
from qryptpath.msp_backup_intent import stage
state,backup,key,context,cp=json.load(sys.stdin)
stage(sys.argv[1],sys.argv[2],sys.argv[3],Path(sys.argv[4]).read_bytes(),bytes.fromhex(state),bytes.fromhex(backup),bytes.fromhex(key),bytes.fromhex(context),cp)
os._exit(86)
'''
        child=subprocess.run([sys.executable,'-c',code,str(self.data),str(self.receipts),self.name,str(self.path)],input=json.dumps([self.state.hex(),self.backup.hex(),self.key.hex(),self.context.hex(),self.cp]),text=True,timeout=10)
        self.assertEqual(child.returncode,86); self.assertFalse(self.final.exists())
        self.assertTrue(self.finish()['created'])
