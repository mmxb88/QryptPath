"""Native physical archive catalog qualification; synthetic independent segments only."""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_audit_archive import Archive,create_archive
from qryptpath.msp_archive_admission import admit_archive,verify_physical,verified_archive,fingerprint,_handle_identity
from qryptpath.msp_archive_chain import ZERO
from qryptpath.msp_service_audit import AuditJournal
from windows_audit_scan_benchmark_lab import fixture

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.key=os.urandom(32)
        self.stream=os.urandom(32).hex()
        self.chain=[]
        self.archives=[]
        self.anchors=[]

    def make(self,n,count):
        src=self.root/f'source-{n}.db'
        dst=self.root/f'archive-{n}.db'
        sk,ak=os.urandom(32),os.urandom(32)
        j=AuditJournal.create(src,sk)
        fixture(j,count)
        with j.connection() as db:
            c,h=db.execute('SELECT seq,mac FROM head').fetchone()
        before=hashlib.sha256(src.read_bytes()).digest()
        create_archive(src,dst,sk,ak,authorized=True)
        self.assertEqual(hashlib.sha256(src.read_bytes()).digest(),before)
        return (dst,sk,ak),dict(expected_count=c,expected_head=h.hex())

    def add(self,n,count):
        desc,anchor=self.make(n,count)
        self.chain=admit_archive(self.chain,self.archives,desc,self.key,self.stream,
            expected_segments=len(self.chain),expected_tip=self.chain[-1]['tag'] if self.chain else ZERO,
            authorized=True,**anchor)
        self.archives.append(desc)
        self.anchors.append(anchor)

    def check(self,archives=None):
        return verify_physical(self.chain,self.archives if archives is None else archives,self.key,self.stream,
            expected_segments=len(self.chain),expected_tip=self.chain[-1]['tag'] if self.chain else ZERO)

    def test_physical_full_chain(self):
        for n,count in enumerate((100000,100,20)):self.add(n,count)
        result=self.check()
        self.assertEqual(result['events'],100120)
        self.assertEqual(result['physical_archives_verified'],3)
        self.assertFalse(result['live_continuity_verified'])
        self.assertFalse(result['external_freshness_verified'])
        print('PHYSICAL_ARCHIVE_CHAIN_OK archives=3 events=100120 full_segment=100000',flush=True)

    def test_missing_and_reordered(self):
        self.add(0,20);self.add(1,30)
        for bad in (self.archives[:1],list(reversed(self.archives))):
            with self.assertRaises(ValueError):self.check(bad)

    def test_substituted_valid_archive(self):
        self.add(0,20)
        other,_=self.make(1,20)
        with self.assertRaisesRegex(ValueError,'byte digest mismatch'):self.check([other])

    def test_wrong_anchor(self):
        desc,anchor=self.make(0,20)
        with self.assertRaises(ValueError):
            admit_archive([],[],desc,self.key,self.stream,expected_segments=0,expected_tip=ZERO,
                expected_count=22,expected_head=anchor['expected_head'],authorized=True)

    def test_authenticated_db_edit(self):
        self.add(0,20)
        p,sk,ak=self.archives[0]
        with Archive(p,sk,ak).connection() as db:
            db.execute('UPDATE archive_manifest SET mac=?',(b'\0'*32,))
        with self.assertRaises(ValueError):self.check()

    def test_key_independence(self):
        desc,anchor=self.make(0,20)
        with self.assertRaisesRegex(ValueError,'independent catalog key'):
            admit_archive([],[],desc,desc[1],self.stream,expected_segments=0,expected_tip=ZERO,authorized=True,**anchor)

    def test_sidecar_refused(self):
        self.add(0,20)
        Path(str(self.archives[0][0])+'-wal').touch()
        with self.assertRaisesRegex(ValueError,'sidecar refused'):self.check()

    def test_same_archive_duplicate(self):
        self.add(0,20)
        with self.assertRaises(ValueError):
            admit_archive(self.chain,self.archives,self.archives[0],self.key,self.stream,
                expected_segments=1,expected_tip=self.chain[-1]['tag'],authorized=True,**self.anchors[0])

    def test_changes_during_verification_refused(self):
        desc,anchor=self.make(0,20)
        real=Archive.verify
        def changed(obj,**kw):
            proof=real(obj,**kw)
            with desc[0].open('ab') as f:f.write(b'x')
            return proof
        with patch.object(Archive,'verify',changed):
            with self.assertRaisesRegex(ValueError,'changed during verification'):
                verified_archive(*desc,**anchor)

    def test_native_handle_identity_and_stable_fingerprint(self):
        desc,_=self.make(0,20)
        p=desc[0]
        other=self.root/'copy.db'
        shutil.copyfile(p,other)
        with p.open('rb') as a,p.open('rb') as b,other.open('rb') as c:
            self.assertEqual(_handle_identity(a),_handle_identity(b))
            self.assertNotEqual(_handle_identity(a)[0],_handle_identity(c)[0])
        expected=hashlib.sha256(p.read_bytes()).hexdigest()
        self.assertEqual(fingerprint(p),expected)
        self.assertEqual(fingerprint(p),expected)
        print('NATIVE_ARCHIVE_IDENTITY_OK same_handle_identity=true distinct_file_identity=true stable_digest=true',flush=True)

    def test_same_size_mutation_refused(self):
        desc,anchor=self.make(0,20)
        real=Archive.verify
        def changed(obj,**kw):
            proof=real(obj,**kw)
            with desc[0].open('r+b') as f:
                f.seek(-1,os.SEEK_END)
                old=f.read(1)
                f.seek(-1,os.SEEK_END)
                f.write(bytes([old[0]^1]))
            return proof
        with patch.object(Archive,'verify',changed):
            with self.assertRaisesRegex(ValueError,'changed during verification'):
                verified_archive(*desc,**anchor)

    def test_unauthorized_admission(self):
        desc,anchor=self.make(0,20)
        with self.assertRaises(PermissionError):
            admit_archive([],[],desc,self.key,self.stream,expected_segments=0,expected_tip=ZERO,**anchor)

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    unittest.main(verbosity=2)
