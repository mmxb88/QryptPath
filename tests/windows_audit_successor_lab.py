"""Native sealed successor preparation. No active rotation or customer data."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_archive_chain import ZERO
from qryptpath.msp_archive_admission import admit_archive
from qryptpath.msp_audit_archive import create_archive
from qryptpath.msp_audit_successor import Prepared,prepare_successor,verify_prepared
from qryptpath.msp_service_audit import AuditJournal
from windows_audit_scan_benchmark_lab import fixture

class Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.src=self.root/'original.db'
        self.dst=self.root/'successor.db'
        self.arc=self.root/'archive.db'
        self.sk,self.ak,self.ck,self.nk=(os.urandom(32) for _ in range(4))
        self.stream=os.urandom(32).hex()
        self.sid=os.urandom(32).hex()
        self.j=AuditJournal.create(self.src,self.sk)
        fixture(self.j,100)
        result=create_archive(self.src,self.arc,self.sk,self.ak,authorized=True)
        self.archives=[(self.arc,self.sk,self.ak)]
        self.entries=admit_archive([],[],self.archives[0],self.ck,self.stream,
            expected_segments=0,expected_tip=ZERO,expected_count=result['events'],
            expected_head=result['head'],authorized=True)
        self.anchor=dict(expected_segments=1,expected_tip=self.entries[-1]['tag'],successor_id=self.sid)

    def prepare(self,**changes):
        args=dict(self.anchor,authorized=True)
        args.update(changes)
        return prepare_successor(self.src,self.dst,self.sk,self.nk,self.entries,self.archives,self.ck,self.stream,**args)

    def verify(self,**changes):
        args=dict(self.anchor)
        args.update(changes)
        return verify_prepared(self.dst,self.nk,self.entries,self.archives,self.ck,self.stream,**args)

    def test_prepared_preserves_originals(self):
        before=[hashlib.sha256(p.read_bytes()).digest() for p in (self.src,self.arc)]
        result=self.prepare()
        self.assertEqual(result,self.verify())
        self.assertTrue(result['prepared'])
        self.assertFalse(result['activated'])
        self.assertEqual(result['prior_events'],100)
        self.assertEqual(result['ordinal'],2)
        self.assertNotEqual(result['genesis'],ZERO)
        self.assertEqual(before,[hashlib.sha256(p.read_bytes()).digest() for p in (self.src,self.arc)])
        with self.assertRaisesRegex(ValueError,'audit schema mismatch'):
            AuditJournal(self.dst,self.nk)
        print('SEALED_SUCCESSOR_OK predecessor_events=100 originals_unchanged=true legacy_admission_refused=true',flush=True)

    def test_advanced_predecessor_refused(self):
        self.j.append('f'*32,'clients','intent')
        self.j.append('f'*32,'clients','success')
        with self.assertRaisesRegex(ValueError,'predecessor changed'):
            self.prepare()
        self.assertFalse(self.dst.exists())

    def test_unresolved_predecessor_refused(self):
        self.j.append('f'*32,'clients','intent')
        with self.assertRaisesRegex(ValueError,'predecessor changed or unresolved'):
            self.prepare()
        self.assertFalse(self.dst.exists())

    def test_existing_destination_refused(self):
        self.dst.write_bytes(b'existing')
        with self.assertRaisesRegex(ValueError,'new successor destination'):
            self.prepare()
        self.assertEqual(self.dst.read_bytes(),b'existing')

    def test_wrong_checkpoint_refused(self):
        with self.assertRaises(ValueError):self.prepare(expected_tip='f'*64)
        self.assertFalse(self.dst.exists())

    def test_wrong_successor_id_refused(self):
        self.prepare()
        with self.assertRaises(ValueError):self.verify(successor_id=os.urandom(32).hex())

    def test_tampered_predecessor_seal(self):
        self.prepare()
        with Prepared(self.dst,self.nk).connection() as db:
            db.execute('UPDATE predecessor SET mac=?',(b'\0'*32,))
        with self.assertRaisesRegex(ValueError,'predecessor seal refused'):self.verify()

    def test_tampered_genesis(self):
        self.prepare()
        with Prepared(self.dst,self.nk).connection() as db:
            db.execute('UPDATE head SET mac=?',(b'\0'*32,))
        with self.assertRaisesRegex(ValueError,'empty and sealed'):self.verify()

    def test_key_independence(self):
        self.nk=self.sk
        with self.assertRaisesRegex(ValueError,'independent successor key'):
            self.prepare()
        self.assertFalse(self.dst.exists())

    def test_explicit_authorization(self):
        with self.assertRaises(PermissionError):self.prepare(authorized=False)
        self.assertFalse(self.dst.exists())

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    unittest.main(verbosity=2)
