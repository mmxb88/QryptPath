"""Independent checkpoint tests on an actual activated encrypted successor.

The witness is held separately in test memory, not in the rollback fixture.
Synthetic data only. This does not emulate a remote witness service.
"""
import os
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_audit_activation_lab as base
from qryptpath.msp_audit_checkpoint import issue_checkpoint,verify_checkpoint,authenticate

class Tests(base.Tests):
    def setUp(self):
        super().setUp()
        self.ready()
        self.active=self.activate()
        self.witness=os.urandom(32)

    def pair(self,corr):
        self.active.append(corr,'clients','intent')
        self.active.append(corr,'clients','success')

    def initial(self):
        return issue_checkpoint(self.active,self.witness,initialize=True,authorized=True)

    def advance(self,prior):
        return issue_checkpoint(self.active,self.witness,prior=prior,
            expected_tag=prior['tag'],authorized=True)

    def verify_witness(self,record,**kw):
        return verify_checkpoint(self.active,self.witness,record,expected_tag=record['tag'],**kw)

    def rewind(self,count):
        # A valid older prefix with the same file ID and local authority.
        # Simulates same-file history rollback without touching external witness.
        with self.active.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            head=self.active._seed if not count else db.execute('SELECT mac FROM audit WHERE seq=?',(count,)).fetchone()[0]
            db.execute('DELETE FROM audit WHERE seq>?',(count,))
            db.execute('UPDATE head SET seq=?,mac=? WHERE singleton=1',(count,head))
        assert self.active.verify()['events']==count

    def test_prefix_and_exact(self):
        first=self.initial()
        self.assertEqual(self.verify_witness(first,require_exact=True)['events'],0)
        self.pair('a'*32)
        self.assertEqual(self.verify_witness(first)['uncheckpointed_events'],2)
        with self.assertRaisesRegex(ValueError,'exact head'):self.verify_witness(first,require_exact=True)
        latest=self.advance(first)
        self.assertEqual(self.verify_witness(latest,require_exact=True)['cumulative_events'],102)
        self.assertNotEqual(latest['tag'],first['tag'])

    def test_valid_older_prefix_refused(self):
        self.pair('a'*32)
        checkpoint=self.initial()
        self.pair('b'*32)
        latest=self.advance(checkpoint)
        self.rewind(2)
        with self.assertRaisesRegex(ValueError,'rollback refused'):self.verify_witness(latest)
        with self.assertRaisesRegex(ValueError,'rollback refused'):self.advance(latest)
        print('ACTIVE_CHECKPOINT_ROLLBACK_REFUSED locally_valid=true checkpoint_events=4 actual_events=2',flush=True)

    def test_same_length_divergence_refused(self):
        self.pair('a'*32)
        latest=self.initial()
        self.rewind(0)
        self.pair('b'*32)
        with self.assertRaisesRegex(ValueError,'divergence refused'):self.verify_witness(latest)
        print('ACTIVE_CHECKPOINT_DIVERGENCE_REFUSED locally_valid=true checkpoint_events=2 actual_events=2',flush=True)

    def test_replayed_witness_refused(self):
        first=self.initial()
        self.pair('a'*32)
        latest=self.advance(first)
        with self.assertRaisesRegex(ValueError,'authentication refused'):
            verify_checkpoint(self.active,self.witness,first,expected_tag=latest['tag'])

    def test_tampered_witness_and_key_refused(self):
        first=self.initial()
        changed=dict(first,events=1)
        with self.assertRaises(ValueError):authenticate(changed,self.witness,expected_tag=first['tag'])
        with self.assertRaises(ValueError):authenticate(first,os.urandom(32),expected_tag=first['tag'])
        with self.assertRaises(ValueError):issue_checkpoint(self.active,self.nk,initialize=True,authorized=True)

    def test_pending_issuance_refused(self):
        first=self.initial()
        self.active.append('a'*32,'save-receipt-v1','intent')
        self.assertEqual(self.verify_witness(first)['unresolved_intents'],1)
        with self.assertRaisesRegex(ValueError,'unresolved audit intents'):self.advance(first)

    def test_explicit_enrollment_and_authorization(self):
        first=self.initial()
        with self.assertRaises(PermissionError):issue_checkpoint(self.active,self.witness,initialize=True)
        with self.assertRaises(ValueError):issue_checkpoint(self.active,self.witness,authorized=True)
        with self.assertRaises(ValueError):
            issue_checkpoint(self.active,self.witness,initialize=True,prior=first,expected_tag=first['tag'],authorized=True)

    def test_reopen_and_new_tail(self):
        self.pair('a'*32)
        latest=self.initial()
        self.active=self.activate()
        self.pair('b'*32)
        proof=self.verify_witness(latest)
        self.assertEqual((proof['checkpoint_events'],proof['events'],proof['uncheckpointed_events']),(2,4,2))
        self.assertFalse(proof['external_freshness_verified'])

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
