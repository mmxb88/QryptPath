"""Native independent witness storage, synthetic data only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_active_audit_checkpoint_lab as base
from qryptpath.msp_witness_store import WitnessStore
from qryptpath.msp_audit_checkpoint import verify_checkpoint
from qryptpath.msp_archive_chain import ZERO
from qryptpath.msp_audit_activation import activate_successor

def child(root,mode):
    data=json.loads((root/'custody-lab.json').read_text())
    keys={k:bytes.fromhex(v) for k,v in data['keys'].items()}
    j=activate_successor(root/'original.db',root/'successor.db',keys['sk'],keys['nk'],
        data['entries'],[(root/'archive.db',keys['sk'],keys['ak'])],keys['ck'],data['stream'],
        authorized=True,**data['anchor'])
    store=WitnessStore(root/'custodian'/'witness.db',keys['storage'],keys['witness'],data['stream'])
    if mode=='before':
        original=store.connection
        @contextmanager
        def interrupted():
            with original() as db:
                yield db
                if db.in_transaction and db.execute('SELECT seq FROM custody').fetchone()==(2,):
                    os._exit(71)
        with patch.object(store,'connection',interrupted):
            store.publish(j,expected_receipt=data['receipt'],authorized=True)
    elif mode=='after':
        proof=store.publish(j,expected_receipt=data['receipt'],authorized=True)
        # Separate test observer retains the committed receipt before exit.
        (root/'observer.json').write_text(json.dumps(proof))
        os._exit(71)
    raise AssertionError('expected process exit')

class Tests(base.Tests):
    def setUp(self):
        super().setUp()
        self.storage=os.urandom(32)
        self.custody=self.root/'custodian'
        self.custody.mkdir()
        self.path=self.custody/'witness.db'
        self.store=WitnessStore.create(self.path,self.storage,self.witness,self.stream,authorized=True)

    def enroll(self):
        return self.store.publish(self.active,expected_receipt=ZERO,initialize=True,authorized=True)

    def publish(self,prior):
        return self.store.publish(self.active,expected_receipt=prior['receipt'],authorized=True)

    def test_durable_enrollment_and_advance(self):
        first=self.enroll()
        self.assertEqual(first['sequence'],1)
        self.assertFalse(self.publish(first)['advanced'])
        self.pair('a'*32)
        latest=self.publish(first)
        self.assertEqual(latest['sequence'],2)
        reopened=WitnessStore(self.path,self.storage,self.witness,self.stream)
        proof=reopened.latest(expected_receipt=latest['receipt'])
        self.assertEqual(proof['record'],latest['record'])
        self.assertEqual(verify_checkpoint(self.active,self.witness,proof['record'],
            expected_tag=proof['record']['tag'],require_exact=True)['events'],2)
        with self.assertRaisesRegex(ValueError,'receipt mismatch'):
            reopened.latest(expected_receipt=first['receipt'])
        print('WITNESS_CUSTODY_OK publications=2 reopen=true exact_head=true',flush=True)

    def test_concurrent_cas(self):
        first=self.enroll()
        self.pair('a'*32)
        def attempt(_):
            s=WitnessStore(self.path,self.storage,self.witness,self.stream)
            try:return s.publish(self.active,expected_receipt=first['receipt'],authorized=True)
            except ValueError:return None
        with ThreadPoolExecutor(max_workers=2) as ex:results=list(ex.map(attempt,range(2)))
        self.assertEqual(sum(x is not None for x in results),1)
        winner=next(x for x in results if x is not None)
        self.assertEqual(self.store.latest(expected_receipt=winner['receipt'])['sequence'],2)
        print('WITNESS_CAS_OK competing_publishers=2 winners=1',flush=True)

    def test_source_rollback(self):
        first=self.enroll();self.pair('a'*32)
        latest=self.publish(first)
        self.rewind(0)
        with self.assertRaisesRegex(ValueError,'rollback refused'):self.publish(latest)
        self.assertEqual(self.store.latest(expected_receipt=latest['receipt'])['sequence'],2)

    def test_custody_rollback(self):
        first=self.enroll();self.pair('a'*32)
        latest=self.publish(first)
        with self.store.connection() as db:
            db.execute('DELETE FROM publications WHERE seq=2')
            db.execute('UPDATE custody SET seq=1,receipt=? WHERE singleton=1',(first['receipt'],))
        self.assertEqual(self.store.latest(expected_receipt=first['receipt'])['sequence'],1)
        with self.assertRaisesRegex(ValueError,'receipt mismatch'):
            self.store.latest(expected_receipt=latest['receipt'])

    def test_modified_record(self):
        first=self.enroll()
        with self.store.connection() as db:
            db.execute("UPDATE publications SET record='{}'")
        with self.assertRaises((ValueError,KeyError)):
            self.store.latest(expected_receipt=first['receipt'])

    def test_explicit_enrollment_and_distinct_keys(self):
        with self.assertRaises(PermissionError):
            self.store.publish(self.active,expected_receipt=ZERO,initialize=True)
        with self.assertRaises(ValueError):
            self.store.publish(self.active,expected_receipt=ZERO,authorized=True)
        with self.assertRaises(ValueError):
            WitnessStore.create(self.custody/'invalid.db',self.witness,self.witness,self.stream,authorized=True)
        self.assertFalse((self.custody/'invalid.db').exists())
        self.enroll()
        with self.assertRaises(ValueError):self.enroll()

    def crash(self,mode):
        first=self.enroll();self.pair('a'*32)
        data=dict(keys={k:getattr(self,k).hex() for k in ('sk','nk','ak','ck','storage','witness')},
                  entries=self.entries,stream=self.stream,anchor=self.anchor,receipt=first['receipt'])
        (self.root/'custody-lab.json').write_text(json.dumps(data))
        p=subprocess.run([sys.executable,__file__,'child',str(self.root),mode],timeout=40)
        self.assertEqual(p.returncode,71)
        s=WitnessStore(self.path,self.storage,self.witness,self.stream)
        if mode=='before':
            self.assertEqual(s.latest(expected_receipt=first['receipt'])['sequence'],1)
            latest=s.publish(self.active,expected_receipt=first['receipt'],authorized=True)
        else:
            latest=json.loads((self.root/'observer.json').read_text())
            with self.assertRaisesRegex(ValueError,'compare-and-swap refused'):
                s.publish(self.active,expected_receipt=first['receipt'],authorized=True)
        self.assertEqual(s.latest(expected_receipt=latest['receipt'])['sequence'],2)
        print('WITNESS_CUSTODY_CRASH_OK stage='+mode+' sequence=2',flush=True)

    def test_before_commit(self):self.crash('before')
    def test_after_commit(self):self.crash('after')

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    if len(sys.argv)==4 and sys.argv[1]=='child':
        child(Path(sys.argv[2]),sys.argv[3])
    else:
        suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
