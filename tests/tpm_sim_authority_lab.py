"""Actual swtpm commands, never a hardware TPM. No real credentials."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from tpm_sim_anchor import SimAnchor,SimNV
from qryptpath.msp_witness_authority_ipc import WitnessStore
from qryptpath.msp_authority_state_anchor import AnchoredWitnessStore,fresh_commitment

I='1'*64
S='2'*64
A='3'*64
B='4'*64
C='5'*64

class Lab(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='qptpm-')
        self.addCleanup(temp.cleanup)
        self.base=Path(temp.name)
        self.state=self.base/'tpm'; self.state.mkdir(mode=0o700)
        self.sock=self.base/'tpm.sock'
        self.proc=None
        self.addCleanup(self.stop)
        self.start()
        self.nv=SimNV(self.sock)
        self.anchor=SimAnchor(self.base/'history.json',I,self.nv)

    def start(self):
        self.sock.unlink(missing_ok=True)
        Path(str(self.sock)+'.ctrl').unlink(missing_ok=True)
        self.proc=subprocess.Popen(['swtpm','socket','--tpm2','--tpmstate','dir='+str(self.state),
            '--server','type=unixio,path='+str(self.sock),
            '--ctrl','type=unixio,path='+str(self.sock)+'.ctrl',
            '--flags','not-need-init,startup-clear'],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(200):
            if self.proc.poll() is not None:
                self.fail(self.proc.stderr.read().decode(errors='replace'))
            if self.sock.is_socket() and Path(str(self.sock)+'.ctrl').is_socket(): return
            time.sleep(.01)
        self.fail('simulator socket timeout')

    def stop(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try: self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill(); self.proc.wait()
            self.proc.stderr.close()
            self.proc=None

    def test_exact_cas(self):
        self.anchor.initialize(A)
        self.assertEqual(self.anchor.read(I),(0,A))
        self.assertEqual(self.anchor.advance(I,(0,A),B),(1,B))
        self.assertEqual(self.anchor.advance(I,(1,B),C),(2,C))
        head=self.nv.read()
        for identity,expected,digest in ((I,(0,A),C),(I,(2,C),C),(S,(2,C),B)):
            with self.assertRaises(PermissionError): self.anchor.advance(identity,expected,digest)
        self.assertEqual(self.nv.read(),head)
        self.assertEqual(self.anchor.read(I),(2,C))

    def test_restart_simulator_and_anchor(self):
        self.anchor.initialize(A)
        self.anchor.advance(I,(0,A),B)
        head=self.nv.read()
        self.stop()
        self.start()
        reopened=SimAnchor(self.anchor.path,I,SimNV(self.sock))
        self.assertEqual(reopened.nv.read(),head)
        self.assertEqual(reopened.read(I),(1,B))

    def test_old_history_refused(self):
        self.anchor.initialize(A)
        old=self.anchor.path.read_bytes()
        self.anchor.advance(I,(0,A),B)
        self.anchor.path.write_bytes(old)
        with self.assertRaises(PermissionError): self.anchor.read(I)

    def test_complete_local_registry_and_history_replay(self):
        private=self.base/'registry'; private.mkdir(mode=0o700)
        key=b'R'*32
        store=WitnessStore.provision(private/'witness.db',key,{S:A})
        initial=fresh_commitment(store,I)
        self.anchor.initialize(initial[1])
        wrapped=AnchoredWitnessStore(store,I,anchor=self.anchor)
        saved=[(p,p.read_bytes()) for p in (store.path,self.anchor.path)]
        self.assertEqual(wrapped.advance(S,(0,A),B),(1,B))
        self.assertEqual(wrapped.read(S),(1,B))
        for p,raw in saved: p.write_bytes(raw)
        reopened=WitnessStore(store.path,key,{S})
        with self.assertRaises(PermissionError):
            AnchoredWitnessStore(reopened,I,anchor=self.anchor)

    def test_local_commit_failure_blocks_reopen(self):
        self.anchor.initialize(A)
        old=self.anchor.path.read_bytes()
        head=self.nv.read()
        with patch.object(self.anchor,'write',side_effect=OSError('simulated local journal failure')):
            with self.assertRaises(OSError): self.anchor.advance(I,(0,A),B)
        self.assertNotEqual(self.nv.read(),head)
        self.assertEqual(self.anchor.path.read_bytes(),old)
        with self.assertRaises(PermissionError): self.anchor.read(I)

    def test_missing_simulator_denied(self):
        self.anchor.initialize(A)
        before=self.anchor.path.read_bytes()
        self.stop()
        with self.assertRaises(OSError): self.anchor.advance(I,(0,A),B)
        self.assertEqual(self.anchor.path.read_bytes(),before)

    def test_no_reprovision_existing_nv(self):
        self.anchor.initialize(A)
        before=self.nv.read()
        self.anchor.path.unlink()
        with self.assertRaises(OSError): self.anchor.initialize(B)
        self.assertEqual(self.nv.read(),before)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==7
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=7 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
