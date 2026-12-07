"""Native lost witness receipt recovery, including abrupt exit before delivery."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_witness_store_lab as base
from qryptpath.msp_witness_store import WitnessStore
from qryptpath.msp_witness_recovery import recover_publication
from qryptpath.msp_audit_checkpoint import issue_checkpoint
from qryptpath.msp_audit_activation import activate_successor
from qryptpath.msp_archive_chain import ZERO

def child(root):
    data=json.loads((root/'lost-input.json').read_text())
    k={n:bytes.fromhex(v) for n,v in data['keys'].items()}
    j=activate_successor(root/'original.db',root/'successor.db',k['sk'],k['nk'],
        data['entries'],[(root/'archive.db',k['sk'],k['ak'])],k['ck'],data['stream'],authorized=True,**data['anchor'])
    s=WitnessStore(root/'custodian'/'witness.db',k['storage'],k['witness'],data['stream'])
    proof=s.publish(j,expected_receipt=data['prior'],authorized=True)
    assert proof['record']['tag']==data['intended'] and proof['advanced']
    # No response, no observer file, no retained new receipt.
    os._exit(71)

class Tests(base.Tests):
    def intent(self,prior):
        return issue_checkpoint(self.active,self.witness,prior=prior['record'],
             expected_tag=prior['record']['tag'],authorized=True)['tag']

    def recover(self,prior,intended,authorized=True):
        return recover_publication(self.store,self.active,prior_receipt=prior,
                                  intended_tag=intended,authorized=authorized)

    def test_real_lost_response(self):
        first=self.enroll();self.pair('a'*32)
        tag=self.intent(first)
        data=dict(keys={k:getattr(self,k).hex() for k in ('sk','nk','ak','ck','storage','witness')},
            entries=self.entries,stream=self.stream,anchor=self.anchor,prior=first['receipt'],intended=tag)
        (self.root/'lost-input.json').write_text(json.dumps(data))
        p=subprocess.run([sys.executable,__file__,'child',str(self.root)],timeout=40,capture_output=True)
        self.assertEqual(p.returncode,71)
        self.assertEqual(p.stdout,b'')
        self.store=WitnessStore(self.path,self.storage,self.witness,self.stream)
        self.active=self.activate()
        before=hashlib.sha256(self.path.read_bytes()).digest()
        recovered=self.recover(first['receipt'],tag)
        self.assertEqual(recovered['sequence'],2)
        self.assertEqual(recovered['record']['tag'],tag)
        self.assertEqual(recovered,self.recover(first['receipt'],tag))
        self.assertEqual(self.store.latest(expected_receipt=recovered['receipt'])['sequence'],2)
        self.assertEqual(hashlib.sha256(self.path.read_bytes()).digest(),before)
        print('WITNESS_LOST_RESPONSE_OK exit=71 response_absent=true recovered_sequence=2 unchanged=true',flush=True)

    def test_uncommitted_refused(self):
        first=self.enroll();self.pair('a'*32)
        with self.assertRaises(ValueError):self.recover(first['receipt'],self.intent(first))

    def test_wrong_intention_refused(self):
        first=self.enroll();self.pair('a'*32)
        self.publish(first)
        with self.assertRaisesRegex(ValueError,'intended publication mismatch'):
            self.recover(first['receipt'],'e'*64)

    def test_more_than_one_advance_refused(self):
        first=self.enroll();self.pair('a'*32)
        tag=self.intent(first)
        second=self.publish(first)
        self.pair('b'*32);self.publish(second)
        with self.assertRaisesRegex(ValueError,'immediate publication predecessor'):
            self.recover(first['receipt'],tag)

    def test_source_rollback_refused(self):
        first=self.enroll();self.pair('a'*32)
        tag=self.intent(first);self.publish(first);self.rewind(0)
        with self.assertRaisesRegex(ValueError,'rollback refused'):self.recover(first['receipt'],tag)

    def test_divergent_source_refused(self):
        first=self.enroll();self.pair('a'*32)
        tag=self.intent(first);self.publish(first);self.rewind(0);self.pair('b'*32)
        with self.assertRaisesRegex(ValueError,'divergence refused'):self.recover(first['receipt'],tag)

    def test_pending_refused(self):
        first=self.enroll();self.pair('a'*32)
        tag=self.intent(first);self.publish(first)
        self.active.append('b'*32,'save-receipt-v1','intent')
        with self.assertRaisesRegex(ValueError,'unresolved audit intents'):self.recover(first['receipt'],tag)

    def test_tail_and_authorization(self):
        first=self.enroll();self.pair('a'*32)
        tag=self.intent(first);latest=self.publish(first);self.pair('b'*32)
        with self.assertRaises(PermissionError):self.recover(first['receipt'],tag,authorized=False)
        recovered=self.recover(first['receipt'],tag)
        self.assertEqual(recovered['receipt'],latest['receipt'])
        self.assertEqual(recovered['uncheckpointed_events'],2)
        self.assertFalse(recovered['external_freshness_verified'])

    def test_initial_receipt_loss(self):
        tag=issue_checkpoint(self.active,self.witness,initialize=True,authorized=True)['tag']
        self.enroll()
        self.assertEqual(self.recover(ZERO,tag)['sequence'],1)

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    if len(sys.argv)==3 and sys.argv[1]=='child':
        child(Path(sys.argv[2]))
    else:
        suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
