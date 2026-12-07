"""Native active-segment archive qualification on synthetic encrypted journals."""
import hashlib
import os
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_audit_activation_lab as base
from windows_active_audit_benchmark_lab import active_fixture
from qryptpath.msp_active_audit_archive import ActiveArchive,create_active_archive
from qryptpath.msp_audit_archive import Archive,ROWS
from qryptpath.msp_audit_successor import context
from qryptpath.msp_service_audit import MAX_EVENTS,AuditJournal

class Tests(base.Tests):
    def setUp(self):
        super().setUp()
        self.ready()
        self.active=self.activate()
        self.fields=context(self.entries,self.ck,self.stream,self.archives,
            self.anchor['expected_segments'],self.anchor['expected_tip'],self.anchor['successor_id'])
        self.key=os.urandom(32)
        self.out=self.root/'active-archive.db'

    def pair(self,corr='f'*32):
        self.active.append(corr,'clients','intent')
        self.active.append(corr,'clients','success')

    def anchors(self):
        v=self.active.verify()
        return dict(expected_fields=self.fields,expected_count=v['events'],expected_head=v['head'])

    def archive(self,anchors=None,authorized=True):
        return create_active_archive(self.active,self.out,self.key,authorized=authorized,**(anchors or self.anchors()))

    def reader(self):
        return ActiveArchive(self.out,self.nk,self.key)

    def test_full_exact_rows(self):
        active_fixture(self.active,MAX_EVENTS)
        anchors=self.anchors()
        originals=[self.src,self.arc,self.dst]
        hashes=[hashlib.sha256(p.read_bytes()).digest() for p in originals]
        proof=self.archive(anchors)
        self.assertEqual(proof,self.reader().verify(**anchors))
        self.assertEqual(proof['events'],100000)
        self.assertEqual(proof['cumulative_events'],100100)
        self.assertNotEqual(proof['genesis'],'0'*64)
        with self.active.connection() as old,self.reader().connection() as new:
            self.assertEqual(old.execute(ROWS).fetchall(),new.execute(ROWS).fetchall())
        self.assertEqual(hashes,[hashlib.sha256(p.read_bytes()).digest() for p in originals])
        print('ACTIVE_ARCHIVE_FULL_OK events=100000 cumulative=100100 exact_rows=true originals_unchanged=true',flush=True)

    def test_source_remains_active(self):
        self.pair()
        anchors=self.anchors();proof=self.archive(anchors)
        self.pair('e'*32)
        self.assertEqual(self.active.verify()['events'],4)
        self.assertEqual(self.reader().verify(**anchors),proof)
        with self.assertRaises(ValueError):self.reader().verify(**self.anchors())

    def test_pending_and_empty_refused(self):
        with self.assertRaises(ValueError):self.archive()
        self.assertFalse(self.out.exists())
        self.active.append('f'*32,'clients','intent')
        with self.assertRaises(ValueError):self.archive()
        self.assertFalse(self.out.exists())

    def test_stale_anchor_refused(self):
        self.pair();anchors=self.anchors()
        self.pair('e'*32)
        with self.assertRaisesRegex(ValueError,'exact source anchor'):self.archive(anchors)
        self.assertFalse(self.out.exists())

    def test_tampered_history_refused(self):
        self.pair();anchors=self.anchors();self.archive(anchors)
        with self.reader().connection() as db:
            db.execute("UPDATE audit SET stamp='2026-12-07T00:00:00Z' WHERE seq=1")
        with self.assertRaises(ValueError):self.reader().verify(**anchors)

    def test_tampered_generation_refused(self):
        self.pair();anchors=self.anchors();self.archive(anchors)
        with self.reader().connection() as db:
            db.execute("UPDATE predecessor SET prior_events=101")
        with self.assertRaisesRegex(ValueError,'predecessor refused'):self.reader().verify(**anchors)

    def test_keys_schema_and_expected_generation(self):
        self.pair();anchors=self.anchors();self.archive(anchors)
        with self.assertRaises(ValueError):
            ActiveArchive(self.out,os.urandom(32),self.key).verify(**anchors)
        with self.assertRaises(ValueError):
            ActiveArchive(self.out,self.nk,os.urandom(32)).verify(**anchors)
        with self.assertRaises(ValueError):
            Archive(self.out,self.nk,self.key).verify(expected_count=2,expected_head=anchors['expected_head'])
        with self.assertRaises(ValueError):AuditJournal(self.out,self.key)
        other=dict(anchors,expected_fields=(*self.fields[:-1],os.urandom(32).hex()))
        with self.assertRaises(ValueError):self.reader().verify(**other)

    def test_explicit_authorization_and_no_overwrite(self):
        self.pair();anchors=self.anchors()
        with self.assertRaises(PermissionError):self.archive(anchors,False)
        with self.assertRaises(ValueError):
            create_active_archive(self.active,self.out,self.nk,authorized=True,**anchors)
        self.assertFalse(self.out.exists())
        self.archive(anchors)
        before=hashlib.sha256(self.out.read_bytes()).digest()
        with self.assertRaises(ValueError):self.archive(anchors)
        self.assertEqual(before,hashlib.sha256(self.out.read_bytes()).digest())

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
