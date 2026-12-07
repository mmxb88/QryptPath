"""Independent process recovery of second-generation retirement."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_active_audit_retirement_lab as base
from qryptpath.msp_cold_audit_retirement import recover_second_retirement
from qryptpath.msp_audit_activation import _identity
from qryptpath.msp_archive_admission import fingerprint

def recover(root,overrides=None):
    d=json.loads((root/'retire-active-input.json').read_text())
    k={name:bytes.fromhex(v) for name,v in d['keys'].items()}
    archives=[(root/'archive.db',k['sk'],k['ak']),(root/'active-archive.db',k['nk'],k['key'])]
    opts=dict(d['options'],**d['cold'],authorized=True)
    opts.update(overrides or {})
    return recover_second_retirement(root/'original.db',root/'successor.db',root/'third.db',
        k['third_key'],d['entries'],archives,k['ck'],d['stream'],**opts)

class Tests(base.Tests):
    def inputs_cold(self):
        entries=self.prepared()
        data=dict(keys={k:getattr(self,k).hex() for k in ('sk','ak','ck','nk','key','third_key')},
            old_entries=self.entries,entries=entries,stream=self.stream,anchor=self.anchor,
            options=self.options(entries),cold=dict(expected_legacy_identity=_identity(self.src),
            expected_active_identity=_identity(self.dst),expected_successor_sha256=fingerprint(self.third)))
        (self.root/'retire-active-input.json').write_text(json.dumps(data))
        return entries

    def run_cold(self):
        p=subprocess.run([sys.executable,__file__,'recover',str(self.root)],capture_output=True,text=True,timeout=60)
        self.assertEqual(p.returncode,0,p.stderr)
        result=json.loads(p.stdout)
        self.assertTrue(result['cold_recovery'])
        self.assertFalse(result['live_writer_returned'])
        return result

    def crash_cold(self,mode):
        entries=self.inputs_cold()
        preserved=[self.src,self.arc,self.out,self.third]
        hashes=[hashlib.sha256(p.read_bytes()).digest() for p in preserved]
        p=subprocess.run([sys.executable,base.__file__,'child',str(self.root),mode],timeout=60)
        self.assertEqual(p.returncode,71)
        if mode=='before':self.assertTrue(Path(str(self.dst)+'-journal').exists())
        else:before=fingerprint(self.dst)
        proof=self.run_cold()
        self.assertTrue(proof['retired'])
        self.assertFalse(proof['activated'])
        self.assertFalse(Path(str(self.dst)+'-journal').exists())
        if mode=='after':self.assertEqual(before,fingerprint(self.dst))
        self.assertEqual(proof,self.run_cold())
        self.assertEqual(hashes,[hashlib.sha256(p.read_bytes()).digest() for p in preserved])
        self.assertFalse(self.verify_third(entries)['activated'])
        print('COLD_RETIREMENT_OK stage='+mode+' new_process=true repeated=true preserved=4',flush=True)

    def test_cold_before_commit(self):self.crash_cold('before')
    def test_cold_after_commit(self):self.crash_cold('after')

    def test_retained_identities(self):
        entries=self.inputs_cold()
        self.retire_next(entries)
        for key in ('expected_legacy_identity','expected_active_identity'):
            with self.assertRaisesRegex(ValueError,'identity mismatch'):
                recover(self.root,{key:'wrong'})
        with self.assertRaises(ValueError):recover(self.root,{'expected_successor_sha256':'0'*64})

    def test_tampered_legacy_claim(self):
        entries=self.inputs_cold()
        self.retire_next(entries)
        with self.j.connection() as db:
            db.execute('UPDATE activation_claim SET mac=?',(b'\0'*32,))
        with self.assertRaisesRegex(ValueError,'physical claim refused'):recover(self.root)

    def test_cold_clone_refused(self):
        entries=self.inputs_cold()
        self.retire_next(entries)
        other=self.root/'copy.db'
        shutil.copyfile(self.dst,other)
        self.dst.rename(self.root/'retired-original.db')
        other.rename(self.dst)
        with self.assertRaisesRegex(ValueError,'identity mismatch'):recover(self.root)

    def test_wrong_anchor_and_unauthorized(self):
        self.inputs_cold()
        with self.assertRaises(PermissionError):recover(self.root,{'authorized':False})
        with self.assertRaises(ValueError):recover(self.root,{'expected_tip':'0'*64})
        self.assertTrue(self.active.verify()['activated'])

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    if len(sys.argv)==3 and sys.argv[1]=='recover':
        print(json.dumps(recover(Path(sys.argv[2])),sort_keys=True))
    else:
        suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
