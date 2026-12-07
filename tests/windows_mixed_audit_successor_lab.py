"""Native third-generation sealed preparation, no new active writer."""
import hashlib
import os
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_mixed_archive_catalog_lab as base
from windows_active_audit_benchmark_lab import active_fixture
from qryptpath.msp_mixed_audit_successor import prepare_mixed_successor,verify_mixed_prepared
from qryptpath.msp_audit_activation import activate_successor
from qryptpath.msp_service_audit import AuditJournal,MAX_EVENTS

class Tests(base.Tests):
    def setUp(self):
        super().setUp()
        self.third=self.root/'third.db'
        self.third_key=os.urandom(32)
        self.third_id=os.urandom(32).hex()

    def options(self,entries,**overrides):
        kw=dict(expected_segments=2,expected_tip=entries[-1]['tag'],
                generation_ids=[self.anchor['successor_id']],successor_id=self.third_id)
        kw.update(overrides)
        return kw

    def physical(self):
        return [*self.archives,(self.out,self.nk,self.key)]

    def prepare_third(self,entries,authorized=True,**overrides):
        return prepare_mixed_successor(self.active,self.third,self.third_key,entries,self.physical(),
            self.ck,self.stream,authorized=authorized,**self.options(entries,**overrides))

    def verify_third(self,entries,**overrides):
        return verify_mixed_prepared(self.third,self.third_key,entries,self.physical(),
            self.ck,self.stream,**self.options(entries,**overrides))

    def test_full_third_generation_sealed(self):
        active_fixture(self.active,MAX_EVENTS)
        anchors=self.anchors()
        self.archive(anchors)
        entries=self.admit(anchors)
        paths=[self.src,self.arc,self.dst,self.out]
        hashes=[hashlib.sha256(p.read_bytes()).digest() for p in paths]
        proof=self.prepare_third(entries)
        self.assertEqual(proof,self.verify_third(entries))
        self.assertEqual(proof['ordinal'],3)
        self.assertEqual(proof['prior_events'],100100)
        self.assertFalse(proof['activated'])
        self.assertNotEqual(proof['genesis'],anchors['expected_head'])
        self.assertEqual(hashes,[hashlib.sha256(p.read_bytes()).digest() for p in paths])
        with self.assertRaises(ValueError):AuditJournal(self.third,self.third_key)
        print('MIXED_SUCCESSOR_SEALED_OK ordinal=3 prior_events=100100 originals_unchanged=true activated=false',flush=True)

    def test_source_remains_active(self):
        entries=self.ready_catalog()
        self.prepare_third(entries)
        self.pair('e'*32)
        self.assertEqual(self.active.verify()['events'],4)
        self.assertFalse(self.verify_third(entries)['activated'])

    def test_stale_source_refused(self):
        entries=self.ready_catalog()
        self.pair('e'*32)
        with self.assertRaisesRegex(ValueError,'changed or unresolved'):self.prepare_third(entries)
        self.assertFalse(self.third.exists())

    def test_pending_refused(self):
        entries=self.ready_catalog()
        self.active.append('e'*32,'clients','intent')
        with self.assertRaises(ValueError):self.prepare_third(entries)
        self.assertFalse(self.third.exists())

    def test_wrong_catalog_and_ids(self):
        entries=self.ready_catalog()
        with self.assertRaises(ValueError):self.prepare_third(entries,expected_tip=self.entries[-1]['tag'])
        with self.assertRaises(ValueError):self.prepare_third(entries,generation_ids=[os.urandom(32).hex()])
        with self.assertRaises(ValueError):self.prepare_third(entries,successor_id=self.anchor['successor_id'])
        self.assertFalse(self.third.exists())

    def test_key_reuse_and_authorization(self):
        entries=self.ready_catalog()
        with self.assertRaises(PermissionError):self.prepare_third(entries,authorized=False)
        for k in (self.sk,self.ak,self.nk,self.key,self.ck):
            self.third_key=k
            with self.assertRaises(ValueError):self.prepare_third(entries)
        self.assertFalse(self.third.exists())

    def test_no_overwrite_and_wrong_successor_id(self):
        entries=self.ready_catalog()
        self.prepare_third(entries)
        before=hashlib.sha256(self.third.read_bytes()).digest()
        with self.assertRaises(ValueError):self.prepare_third(entries)
        with self.assertRaises(ValueError):self.verify_third(entries,successor_id=os.urandom(32).hex())
        self.assertEqual(before,hashlib.sha256(self.third.read_bytes()).digest())

    def test_legacy_activation_refused(self):
        entries=self.ready_catalog()
        self.prepare_third(entries)
        before=hashlib.sha256(self.third.read_bytes()).digest()
        with self.assertRaises(ValueError):
            activate_successor(self.dst,self.third,self.nk,self.third_key,entries,self.physical(),
                self.ck,self.stream,expected_segments=2,expected_tip=entries[-1]['tag'],
                successor_id=self.third_id,authorized=True)
        self.assertEqual(before,hashlib.sha256(self.third.read_bytes()).digest())
        self.assertFalse(self.verify_third(entries)['activated'])

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
