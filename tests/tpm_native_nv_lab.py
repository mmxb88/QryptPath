"""Compare CLI and native ESAPI on separate disposable simulators."""
import hashlib
import json
import statistics
import subprocess
import tempfile
from pathlib import Path
import time
import unittest
from unittest.mock import patch
import tpm_protected_nv_lab as fixture
from tpm_protected_nv import INDEX,ProtectedNV,ProtectedAnchor
from tpm_native_nv import NativeNV,NativeAnchor

I,A,B=fixture.I,fixture.A,fixture.B

class NativeLab(fixture.Lab):
    def setUp(self):
        super().setUp()
        self.nv=NativeNV(self.sock,self.index)
        self.anchor=NativeAnchor(self.base/'native.json',I,self.nv)

    def test_native_wrong_secret(self):
        self.init(); head=self.nv.read()
        wrong=NativeNV(self.sock,b'0'*32)
        with self.assertRaises(PermissionError): wrong.read()
        with self.assertRaises(PermissionError): wrong.extend(b'\x42'*32)
        self.assertEqual(self.nv.read(),head)

    def test_native_wrong_metadata(self):
        self.command('nvdefine','-C','o','-P','file:'+str(self.owner_file),
            '-s','32','-g','sha256','-a','nt=extend|ownerread|ownerwrite',INDEX)
        with self.assertRaises(PermissionError): self.nv.extend(b'\x42'*32,genesis=True)
        with self.assertRaises(PermissionError): self.nv.read()

    def test_native_reopen(self):
        self.init(); self.anchor.advance(I,(0,A),B)
        self.stop(); self.start()
        new=NativeAnchor(self.anchor.path,I,NativeNV(self.sock,self.index))
        self.assertEqual(new.read(I),(1,B))

    def test_native_uncertain_reopen(self):
        self.init(); old=self.anchor.path.read_bytes()
        extend=self.nv.extend
        def uncertain(data):
            extend(data)
            raise OSError('synthetic lost receipt')
        with patch.object(self.nv,'extend',side_effect=uncertain):
            with self.assertRaises(OSError): self.anchor.advance(I,(0,A),B)
        self.stop(); self.start()
        new=NativeAnchor(self.anchor.path,I,NativeNV(self.sock,self.index))
        with self.assertRaises(PermissionError): new.read(I)
        with self.assertRaises(PermissionError): new.advance(I,(0,A),B)
        self.assertEqual(old,self.anchor.path.read_bytes())

    def test_native_no_helper_fallback(self):
        self.init(); old=self.anchor.path.read_bytes()
        with patch('tpm_native_nv.HELPER','/nonexistent/qp-native-nv'):
            with self.assertRaises(OSError): self.anchor.advance(I,(0,A),B)
        self.assertEqual(old,self.anchor.path.read_bytes())
        self.assertEqual(self.anchor.read(I),(0,A))

class BenchmarkLogging:
    # The short-case fixture uses an unread stderr pipe. Long runs must
    # not block the simulator when that pipe fills. Retain diagnostics
    # in a private temporary file instead; do not change the TPM timeout.
    def start(self):
        self.sock.unlink(missing_ok=True)
        Path(str(self.sock)+'.ctrl').unlink(missing_ok=True)
        self.log=tempfile.TemporaryFile(dir=self.base)
        self.addCleanup(self.log.close)
        self.proc=subprocess.Popen(['swtpm','socket','--tpm2','--tpmstate','dir='+str(self.state),
            '--server','type=unixio,path='+str(self.sock),
            '--ctrl','type=unixio,path='+str(self.sock)+'.ctrl',
            '--flags','not-need-init,startup-clear'],stdout=subprocess.DEVNULL,stderr=self.log)
        for _ in range(200):
            if self.proc.poll() is not None:
                self.log.seek(0)
                self.fail(self.log.read(4096).decode(errors='replace'))
            if self.sock.is_socket() and Path(str(self.sock)+'.ctrl').is_socket():
                return
            time.sleep(.01)
        self.fail('simulator socket timeout')

    def stop(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try: self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill(); self.proc.wait()
            self.proc=None

class BenchCLI(BenchmarkLogging,fixture.Lab):
    pass

class BenchNative(BenchmarkLogging,NativeLab):
    pass

class PairedBenchmark(unittest.TestCase):
    def test_paired(self):
        old=BenchCLI()
        new=BenchNative()
        for obj in (old,new):
            self.addCleanup(obj.doCleanups)
            obj.setUp(); obj.init()
        samples={k:[] for k in ('cli_read','native_read','cli_cas','native_cas')}
        previous=A
        for i in range(1,33):
            digest=hashlib.sha256(('R8.6 paired '+str(i)).encode()).hexdigest()
            for label,obj in ((('cli',old),('native',new)) if i%2 else (('native',new),('cli',old))):
                start=time.perf_counter_ns()
                actual=obj.anchor.read(I)
                samples[label+'_read'].append((time.perf_counter_ns()-start)/1e6)
                self.assertEqual(actual,(i-1,previous))
                start=time.perf_counter_ns()
                actual=obj.anchor.advance(I,(i-1,previous),digest)
                samples[label+'_cas'].append((time.perf_counter_ns()-start)/1e6)
                self.assertEqual(actual,(i,digest))
            self.assertEqual(old.anchor.path.read_bytes(),new.anchor.path.read_bytes())
            self.assertEqual(old.nv.read(),new.nv.read())
            previous=digest
        summary={k:dict(n=len(v),median_ms=statistics.median(v),
                         p95_ms=sorted(v)[30]) for k,v in samples.items()}
        print('R86_PAIRED',json.dumps(summary,sort_keys=True),flush=True)

if __name__=='__main__':
    suite=unittest.TestSuite([
        unittest.defaultTestLoader.loadTestsFromTestCase(NativeLab),
        unittest.defaultTestLoader.loadTestsFromTestCase(PairedBenchmark)])
    assert suite.countTestCases()==17
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=17 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
