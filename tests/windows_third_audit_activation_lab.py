"""Native generation-three activation, single physical claim and cold restart."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from contextlib import contextmanager
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_cold_audit_retirement_lab as base
from windows_active_audit_benchmark_lab import active_fixture
from qryptpath.msp_third_audit_activation import activate_third_generation
from qryptpath.msp_audit_activation import ActiveJournal,ACTIVE,_identity
from qryptpath.msp_archive_admission import fingerprint
from qryptpath.msp_service_audit import MAX_EVENTS

def reopen(root,overrides=None):
    d=json.loads((root/'third-activation-input.json').read_text())
    k={name:bytes.fromhex(v) for name,v in d['keys'].items()}
    archives=[(root/'archive.db',k['sk'],k['ak']),(root/'active-archive.db',k['nk'],k['key'])]
    opts=dict(d['options'],**d['cold'],authorized=True)
    opts.update(overrides or {})
    return activate_third_generation(root/'original.db',root/'successor.db',root/'third.db',
        k['third_key'],d['entries'],archives,k['ck'],d['stream'],**opts)

def child(root,mode):
    original=ActiveJournal.connection
    if mode in ('claim','transaction'):
        @contextmanager
        def interrupted(j):
            if j.path==root/'third.db' and mode=='claim':
                os._exit(71)
            with original(j) as db:
                yield db
                if j.path==root/'third.db' and mode=='transaction' and db.in_transaction and db.execute('PRAGMA user_version').fetchone()==(ACTIVE,):
                    os._exit(71)
        with patch.object(ActiveJournal,'connection',interrupted):
            reopen(root)
    elif mode=='committed':
        reopen(root)
        os._exit(71)
    elif mode=='append':
        j=reopen(root)
        j.append('a'*32,'clients','intent')
        j.append('a'*32,'clients','success')
        print(json.dumps(j.verify(),sort_keys=True))
        return
    elif mode=='verify':
        print(json.dumps(reopen(root).verify(),sort_keys=True))
        return
    raise AssertionError('expected abrupt process exit')

class Tests(base.Tests):
    def save_inputs(self,entries):
        data=dict(keys={k:getattr(self,k).hex() for k in ('sk','ak','ck','nk','key','third_key')},
            entries=entries,stream=self.stream,options=self.options(entries),
            cold=dict(expected_legacy_identity=_identity(self.src),
            expected_active_identity=_identity(self.dst),expected_successor_identity=_identity(self.third),
            expected_successor_sha256=fingerprint(self.third)))
        (self.root/'third-activation-input.json').write_text(json.dumps(data))

    def ready_third(self,retire=True):
        entries=self.prepared()
        self.save_inputs(entries)
        if retire:self.retire_next(entries)
        return entries

    def child_result(self,mode):
        p=subprocess.run([sys.executable,__file__,'child',str(self.root),mode],
                         capture_output=True,text=True,timeout=60)
        self.assertEqual(p.returncode,0,p.stderr)
        return json.loads(p.stdout)

    def test_full_third_activation(self):
        active_fixture(self.active,MAX_EVENTS)
        anchors=self.anchors();self.archive(anchors)
        entries=self.admit(anchors);self.prepare_third(entries);self.save_inputs(entries)
        self.retire_next(entries)
        paths=[self.src,self.arc,self.out]
        hashes=[hashlib.sha256(p.read_bytes()).digest() for p in paths]
        initial=reopen(self.root).verify()
        self.assertEqual(initial['cumulative_events'],100100)
        self.assertEqual(initial['events'],0)
        proof=self.child_result('append')
        self.assertEqual(proof['events'],2)
        self.assertEqual(proof['cumulative_events'],100102)
        self.assertEqual(proof,self.child_result('verify'))
        self.assertEqual(hashes,[hashlib.sha256(p.read_bytes()).digest() for p in paths])
        with self.assertRaises(ValueError):self.active.append('b'*32,'clients','intent')
        print('THIRD_GENERATION_ACTIVE_OK prior_events=100100 cumulative=100102 new_events=2 cold_reopen=true',flush=True)

    def test_before_retirement_refused(self):
        self.ready_third(False)
        before=fingerprint(self.third)
        with self.assertRaises(ValueError):reopen(self.root)
        self.assertEqual(before,fingerprint(self.third))
        self.assertTrue(self.active.verify()['activated'])

    def test_physical_clone_refused(self):
        self.ready_third()
        clone=self.root/'clone.db'
        shutil.copyfile(self.third,clone)
        reopen(self.root)
        self.third.rename(self.root/'active-third-original.db')
        clone.rename(self.third)
        with self.assertRaisesRegex(ValueError,'identity refused'):reopen(self.root)
        # Even changing the caller identity does not override the committed claim.
        with self.assertRaisesRegex(ValueError,'physical claim refused'):
            reopen(self.root,{'expected_successor_identity':_identity(self.third)})

    def test_claim_tamper_refused(self):
        self.ready_third()
        j=reopen(self.root)
        with self.active.connection() as db:
            db.execute('UPDATE activation_claim SET mac=?',(b'\0'*32,))
        with self.assertRaisesRegex(ValueError,'physical claim refused'):reopen(self.root)
        with self.assertRaisesRegex(ValueError,'physical claim refused'):j.append('b'*32,'clients','intent')

    def test_wrong_anchors_and_authorization(self):
        self.ready_third()
        before=fingerprint(self.third)
        with self.assertRaises(PermissionError):reopen(self.root,{'authorized':False})
        with self.assertRaises(ValueError):reopen(self.root,{'expected_successor_sha256':'f'*64})
        with self.assertRaises(ValueError):reopen(self.root,{'expected_tip':'0'*64})
        self.assertEqual(before,fingerprint(self.third))

    def test_missing_retirement_fence(self):
        self.ready_third()
        with self.active.connection() as db:
            db.execute('DROP TRIGGER qp_active_retire_audit_delete')
        with self.assertRaisesRegex(ValueError,'fences refused'):reopen(self.root)

    def crash(self,mode):
        self.ready_third()
        p=subprocess.run([sys.executable,__file__,'child',str(self.root),mode],timeout=60)
        self.assertEqual(p.returncode,71)
        if mode=='transaction':
            self.assertTrue(Path(str(self.third)+'-journal').exists())
        proof=self.child_result('append')
        self.assertEqual(proof['events'],2)
        self.assertEqual(proof['cumulative_events'],104)
        self.assertEqual(proof,self.child_result('verify'))
        self.assertFalse(Path(str(self.third)+'-journal').exists())
        print('THIRD_ACTIVATION_CRASH_OK stage='+mode+' cold_recovery=true events=2',flush=True)

    def test_after_claim(self):self.crash('claim')
    def test_during_activation(self):self.crash('transaction')
    def test_after_activation(self):self.crash('committed')

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    if len(sys.argv)==4 and sys.argv[1]=='child':
        child(Path(sys.argv[2]),sys.argv[3])
    else:
        suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
