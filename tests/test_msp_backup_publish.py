import hashlib
import json
import os
import secrets
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_backup_publish import publish
from qryptpath.msp_backup_workflow import prepare
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio


@unittest.skipUnless(sys.platform == 'linux', 'Linux publication lab')
class BackupPublishTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        p = Path(tmp.name); self.dest = p/'private'; self.dest.mkdir(mode=0o700)
        self.path = p/'live.db'; self.name = 'snapshot.qpbk'
        self.state,self.backup = [secrets.token_bytes(32) for _ in range(2)]
        self.context = b'synthetic/portfolio'
        SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,lambda:10**12)
        self.expected = inspect_snapshot(self.path,self.state); self.raw = self.path.read_bytes()

    def write(self, name=None, directory=None, expected=None):
        return publish(directory or self.dest,self.name if name is None else name,self.raw,
                       self.state,self.backup,self.context,self.expected if expected is None else expected)

    def verify(self):
        blob = (self.dest/self.name).read_bytes()
        self.assertEqual(prepare(blob,self.state,self.backup,self.context,self.expected)['snapshot'],self.raw)
        return blob

    def test_roundtrip(self):
        receipt = self.write(); blob = self.verify()
        self.assertEqual(receipt['sha256'],hashlib.sha256(blob).hexdigest())
        self.assertEqual(receipt['size'],len(blob)); self.assertFalse(receipt['runtime_authorized'])
        self.assertEqual(stat.S_IMODE((self.dest/self.name).stat().st_mode),0o600)
        self.assertEqual(list(self.dest.iterdir()),[self.dest/self.name])
        self.assertEqual(self.path.read_bytes(),self.raw)

    def test_no_overwrite(self):
        self.write(); before = self.verify()
        with self.assertRaises(FileExistsError): self.write()
        self.assertEqual(self.verify(),before)
        self.assertEqual(len(list(self.dest.iterdir())),1)

    def test_symlink_destination(self):
        target = self.dest/self.name; target.symlink_to(self.path)
        with self.assertRaises(FileExistsError): self.write()
        self.assertTrue(target.is_symlink()); self.assertEqual(self.path.read_bytes(),self.raw)

    def test_private_directory_and_names(self):
        for name in ('../bad.qpbk','/bad.qpbk','.hidden.qpbk','plain.db','a/b.qpbk'):
            with self.assertRaises(ValueError): self.write(name=name)
        self.dest.chmod(0o755)
        with self.assertRaises(PermissionError): self.write()
        self.dest.chmod(0o700)
        alias = self.dest.parent/'alias'; alias.symlink_to(self.dest,target_is_directory=True)
        with self.assertRaises(OSError): self.write(directory=alias)
        self.assertEqual(list(self.dest.iterdir()),[])

    def test_invalid_reference(self):
        with self.assertRaises(PermissionError): self.write(expected=dict(self.expected,state_mac='0'*64))
        self.assertEqual(list(self.dest.iterdir()),[])

    def test_concurrent_publish(self):
        def attempt(_):
            try: self.write(); return True
            except FileExistsError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1); self.verify()
        self.assertEqual(len(list(self.dest.iterdir())),1)

    def child(self,boundary):
        code = '''import json,os,sys
from pathlib import Path
import qryptpath.msp_backup_publish as m
state,backup,context,expected=json.load(sys.stdin)
original=m.os.link
def interrupted(*args,**kwargs):
    if sys.argv[4]=='before': os._exit(84)
    original(*args,**kwargs); os._exit(85)
m.os.link=interrupted
m.publish(sys.argv[1],sys.argv[2],Path(sys.argv[3]).read_bytes(),bytes.fromhex(state),bytes.fromhex(backup),bytes.fromhex(context),expected)
'''
        return subprocess.run([sys.executable,'-c',code,str(self.dest),self.name,str(self.path),boundary],
                              input=json.dumps([self.state.hex(),self.backup.hex(),self.context.hex(),self.expected]),text=True,timeout=10).returncode

    def test_crash_before_publication(self):
        self.assertEqual(self.child('before'),84)
        self.assertFalse((self.dest/self.name).exists())
        leftovers=list(self.dest.iterdir()); self.assertEqual(len(leftovers),1)
        self.assertEqual(prepare(leftovers[0].read_bytes(),self.state,self.backup,self.context,self.expected)['snapshot'],self.raw)
        self.assertEqual(stat.S_IMODE(leftovers[0].stat().st_mode),0o600)

    def test_crash_after_publication(self):
        self.assertEqual(self.child('after'),85); before=self.verify()
        with self.assertRaises(FileExistsError): self.write()
        self.assertEqual(self.verify(),before)
