import hashlib
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from qryptpath.msp_backup_recover import recover
from qryptpath.msp_backup_workflow import create, prepare
from qryptpath.msp_restore import inspect_snapshot
from qryptpath.msp_sealed import SealedPortfolio
from test_msp_portfolio import document


@unittest.skipUnless(os.sys.platform == 'linux', 'Linux recovery lab')
class BackupRecoverTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        p = Path(tmp.name); self.dest = p/'private'; self.dest.mkdir(mode=0o700)
        self.path = p/'live.db'
        self.state, self.backup = [secrets.token_bytes(32) for _ in range(2)]
        self.context = b'synthetic/portfolio'
        self.p, keys, _ = SealedPortfolio.initialize(self.path,[('a','a','editor')],self.state,lambda:10**12)
        self.token = self.p.login(keys['a'])
        self.expected = inspect_snapshot(self.path,self.state)
        self.raw = self.path.read_bytes()
        self.blob = create(self.raw,self.state,self.backup,self.context,self.expected)
        self.digest = hashlib.sha256(self.blob).hexdigest()
        self.temp = self.dest/('.qpbk-'+'a'*32+'.tmp'); self.temp.write_bytes(self.blob); self.temp.chmod(0o600)
        self.final = self.dest/'snapshot.qpbk'

    def run_recover(self, digest=None, expected=None):
        return recover(self.dest,self.temp.name,self.final.name,self.digest if digest is None else digest,
                       self.state,self.backup,self.context,self.expected if expected is None else expected)

    def test_exact_recovery_and_retry(self):
        self.assertTrue(self.run_recover()['created'])
        self.assertEqual(self.final.read_bytes(),self.blob)
        self.assertEqual(self.temp.read_bytes(),self.blob)
        self.assertEqual(prepare(self.final.read_bytes(),self.state,self.backup,self.context,self.expected)['snapshot'],self.raw)
        self.temp.unlink()
        result=self.run_recover(); self.assertFalse(result['created']); self.assertFalse(result['runtime_authorized'])
        self.assertEqual(self.path.read_bytes(),self.raw)

    def test_existing_conflict(self):
        self.final.write_bytes(b'other'); self.final.chmod(0o600)
        with self.assertRaises(PermissionError): self.run_recover()
        self.assertEqual(self.final.read_bytes(),b'other')

    def test_digest_mismatch(self):
        with self.assertRaisesRegex(PermissionError,'digest mismatch'): self.run_recover('0'*64)
        self.assertFalse(self.final.exists())

    def test_corrupted_ciphertext_matching_digest(self):
        bad=self.blob[:-1]+bytes([self.blob[-1]^1]); self.temp.write_bytes(bad)
        with self.assertRaises(PermissionError): self.run_recover(hashlib.sha256(bad).hexdigest())
        self.assertFalse(self.final.exists())

    def test_stale_snapshot(self):
        self.p.put(self.token,'a',document('a'),0)
        current=inspect_snapshot(self.path,self.state)
        with self.assertRaisesRegex(PermissionError,'checkpoint mismatch'): self.run_recover(expected=current)
        self.assertFalse(self.final.exists())

    def test_symlinks(self):
        self.temp.unlink(); self.temp.symlink_to(self.path)
        with self.assertRaises(OSError): self.run_recover()
        self.final.symlink_to(self.path)
        with self.assertRaises(OSError): self.run_recover()
        self.assertEqual(self.path.read_bytes(),self.raw)

    def test_permissions_and_fifo(self):
        self.temp.chmod(0o644)
        with self.assertRaises(PermissionError): self.run_recover()
        self.temp.unlink(); os.mkfifo(self.temp,0o600)
        with self.assertRaises(PermissionError): self.run_recover()
        self.assertFalse(self.final.exists())

    def test_concurrent_recovery(self):
        def attempt(_):
            try: return self.run_recover()['created']
            except FileExistsError: return False
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(True),1)
        self.assertEqual(self.final.read_bytes(),self.blob)
        self.assertEqual(self.temp.read_bytes(),self.blob)
