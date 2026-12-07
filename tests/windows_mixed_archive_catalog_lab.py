"""Native mixed archive catalog proof; no new writer is activated."""
import hashlib
import os
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_active_audit_archive_lab as base
from windows_active_audit_benchmark_lab import active_fixture
from qryptpath.msp_mixed_archive_catalog import verify_mixed,admit_active_archive
from qryptpath.msp_archive_admission import verify_physical
from qryptpath.msp_archive_chain import extend_chain
from qryptpath.msp_service_audit import MAX_EVENTS

class Tests(base.Tests):
    def admit(self,anchors=None,authorized=True,**overrides):
        a=anchors or self.anchors()
        kw=dict(expected_segments=1,expected_tip=self.entries[-1]['tag'],
                generation_ids=[],successor_id=self.anchor['successor_id'],
                expected_count=a['expected_count'],expected_head=a['expected_head'],
                authorized=authorized)
        kw.update(overrides)
        return admit_active_archive(self.entries,self.archives,(self.out,self.nk,self.key),
                                    self.ck,self.stream,**kw)

    def verify_catalog(self,entries,archives=None,**overrides):
        kw=dict(expected_segments=len(entries),expected_tip=entries[-1]['tag'],
                generation_ids=[self.anchor['successor_id']])
        kw.update(overrides)
        return verify_mixed(entries,archives if archives is not None else
                   [*self.archives,(self.out,self.nk,self.key)],self.ck,self.stream,**kw)

    def ready_catalog(self):
        self.pair()
        self.archive()
        return self.admit()

    def test_full_mixed_catalog(self):
        active_fixture(self.active,MAX_EVENTS)
        anchors=self.anchors()
        self.archive(anchors)
        paths=[self.src,self.arc,self.dst,self.out]
        hashes=[hashlib.sha256(p.read_bytes()).digest() for p in paths]
        entries=self.admit(anchors)
        proof=self.verify_catalog(entries)
        self.assertEqual(proof['events'],100100)
        self.assertEqual(proof['physical_archives_verified'],2)
        self.assertEqual(proof['active_links_verified'],1)
        self.assertTrue(proof['archived_prefix_continuity_verified'])
        self.assertFalse(proof['live_continuity_verified'])
        self.assertEqual((entries[1]['first'],entries[1]['last']),(101,100100))
        self.assertEqual(hashes,[hashlib.sha256(p.read_bytes()).digest() for p in paths])
        print('MIXED_ARCHIVE_CATALOG_OK segments=2 events=100100 active_links=1 originals_unchanged=true',flush=True)

    def test_legacy_prefix_compatible(self):
        proof=verify_mixed(self.entries,self.archives,self.ck,self.stream,expected_segments=1,
            expected_tip=self.entries[-1]['tag'],generation_ids=[])
        self.assertEqual(proof['events'],100)
        self.assertEqual(proof['active_links_verified'],0)
        self.assertEqual(verify_physical(self.entries,self.archives,self.ck,self.stream,
            expected_segments=1,expected_tip=self.entries[-1]['tag'])['events'],100)

    def test_wrong_generation_id(self):
        entries=self.ready_catalog()
        with self.assertRaises(ValueError):self.verify_catalog(entries,generation_ids=[os.urandom(32).hex()])
        with self.assertRaises(ValueError):self.admit(successor_id=os.urandom(32).hex())

    def test_reordered_archives(self):
        entries=self.ready_catalog()
        with self.assertRaises(ValueError):
            self.verify_catalog(entries,[(self.out,self.nk,self.key),*self.archives])

    def test_stale_external_anchor(self):
        entries=self.ready_catalog()
        with self.assertRaises(ValueError):self.verify_catalog(entries,expected_tip=self.entries[-1]['tag'])
        with self.assertRaises(ValueError):self.verify_catalog(entries,expected_segments=1)
        with self.assertRaises(ValueError):self.admit(expected_tip='0'*64)

    def test_archive_bytes_modified(self):
        entries=self.ready_catalog()
        with self.reader().connection() as db:
            db.execute("UPDATE audit SET stamp='2026-12-07T00:00:00Z' WHERE seq=1")
        with self.assertRaises(ValueError):self.verify_catalog(entries)

    def test_valid_but_wrong_prefix(self):
        entries=self.ready_catalog()
        # Construct another authenticated catalog with a different predecessor
        # digest. Even valid catalog MACs cannot substitute archive bytes.
        first=self.entries[0]
        alternate=extend_chain([],self.ck,self.stream,expected_segments=0,expected_tip='0'*64,
            events=first['events'],head=first['head'],archive_sha256=os.urandom(32).hex(),authorized=True)
        other=extend_chain(alternate,self.ck,self.stream,expected_segments=1,expected_tip=alternate[-1]['tag'],
            events=entries[1]['events'],head=entries[1]['head'],archive_sha256=entries[1]['archive_sha256'],authorized=True)
        with self.assertRaises(ValueError):self.verify_catalog(other)

    def test_wrong_keys_and_authorization(self):
        entries=self.ready_catalog()
        with self.assertRaises(PermissionError):self.admit(authorized=False)
        with self.assertRaises(ValueError):
            self.verify_catalog(entries,[*self.archives,(self.out,self.sk,self.key)])
        with self.assertRaises(ValueError):
            self.verify_catalog(entries,[*self.archives,(self.out,self.nk,self.ak)])
        with self.assertRaises(ValueError):self.verify_catalog(entries,generation_ids=[])

    def test_wrong_count_and_head(self):
        self.pair();self.archive()
        with self.assertRaises(ValueError):self.admit(expected_count=3)
        with self.assertRaises(ValueError):self.admit(expected_head='f'*64)

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
