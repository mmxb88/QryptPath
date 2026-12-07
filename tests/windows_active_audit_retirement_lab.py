"""Native active generation retirement and interruption qualification."""
import hashlib
import json
import os
from pathlib import Path
import sys
import subprocess
import unittest
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_mixed_audit_successor_lab as base
from qryptpath.msp_active_audit_retirement import retire_active_generation,RETIRED_ACTIVE,TRIGGERS
from qryptpath.msp_mixed_audit_successor import prepare_mixed_successor
from qryptpath.msp_audit_activation import activate_successor,ActiveJournal
from qryptpath.msp_audit_archive import ROWS
from windows_active_audit_benchmark_lab import active_fixture
from qryptpath.msp_service_audit import MAX_EVENTS

def child(root,mode):
    d=json.loads((root/'retire-active-input.json').read_text())
    keys={k:bytes.fromhex(v) for k,v in d['keys'].items()}
    archives=[(root/'archive.db',keys['sk'],keys['ak'])]
    j=activate_successor(root/'original.db',root/'successor.db',keys['sk'],keys['nk'],
        d['old_entries'],archives,keys['ck'],d['stream'],authorized=True,**d['anchor'])
    archives.append((root/'active-archive.db',keys['nk'],keys['key']))
    args=(j,root/'third.db',keys['third_key'],d['entries'],archives,keys['ck'],d['stream'])
    if mode=='before':
        original=j.connection
        @contextmanager
        def interrupted():
            with original() as db:
                yield db
                if db.in_transaction and db.execute('PRAGMA user_version').fetchone()==(RETIRED_ACTIVE,):
                    os._exit(71)
        with patch.object(j,'connection',interrupted):
            retire_active_generation(*args,authorized=True,**d['options'])
    else:
        retire_active_generation(*args,authorized=True,**d['options'])
        os._exit(71)
    raise AssertionError('expected abrupt exit')

class Tests(base.Tests):
    def prepared(self):
        entries=self.ready_catalog()
        self.prepare_third(entries)
        return entries

    def retire_next(self,entries,authorized=True,**overrides):
        return retire_active_generation(self.active,self.third,self.third_key,entries,self.physical(),
            self.ck,self.stream,authorized=authorized,**self.options(entries,**overrides))

    def test_full_retirement(self):
        active_fixture(self.active,MAX_EVENTS)
        anchors=self.anchors()
        self.archive(anchors);entries=self.admit(anchors);self.prepare_third(entries)
        preserved=[self.src,self.arc,self.out,self.third]
        hashes=[hashlib.sha256(p.read_bytes()).digest() for p in preserved]
        with self.active.connection() as db:rows=db.execute(ROWS).fetchall()
        proof=self.retire_next(entries)
        self.assertEqual(proof,self.retire_next(entries))
        self.assertEqual(proof['cumulative_events'],100100)
        self.assertFalse(proof['activated'])
        with self.active.connection() as db:
            self.assertEqual(db.execute(ROWS).fetchall(),rows)
            self.assertEqual(db.execute('PRAGMA user_version').fetchone(),(RETIRED_ACTIVE,))
            self.assertEqual(dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'")),TRIGGERS)
        self.assertEqual(hashes,[hashlib.sha256(p.read_bytes()).digest() for p in preserved])
        with self.assertRaises(ValueError):self.active.append('a'*32,'clients','intent')
        with self.assertRaises(ValueError):self.activate()
        self.assertFalse(self.verify_third(entries)['activated'])
        print('ACTIVE_RETIREMENT_FULL_OK events=100000 cumulative=100100 fences=15 originals_unchanged=true',flush=True)

    def test_raw_write_fences(self):
        entries=self.prepared()
        self.retire_next(entries)
        for table in ('audit','head','predecessor','activation','retirement'):
            with self.assertRaises(Exception):
                with self.active.connection() as db:db.execute('DELETE FROM '+table)
        with self.assertRaises(ValueError):self.active.verify()

    def test_competing_candidate(self):
        entries=self.prepared()
        other=self.root/'other-third.db';key=os.urandom(32);sid=os.urandom(32).hex()
        options=self.options(entries,successor_id=sid)
        prepare_mixed_successor(self.active,other,key,entries,self.physical(),self.ck,self.stream,
                                authorized=True,**options)
        self.retire_next(entries)
        with self.assertRaisesRegex(ValueError,'winner refused'):
            retire_active_generation(self.active,other,key,entries,self.physical(),self.ck,self.stream,
                                     authorized=True,**options)

    def test_changed_source_refused(self):
        entries=self.prepared();self.pair('e'*32)
        with self.assertRaisesRegex(ValueError,'changed or unresolved'):self.retire_next(entries)
        self.assertEqual(self.active.verify()['events'],4)

    def test_unauthorized_and_altered_candidate(self):
        entries=self.prepared()
        with self.assertRaises(PermissionError):self.retire_next(entries,False)
        from qryptpath.msp_audit_successor import Prepared
        with Prepared(self.third,self.third_key).connection() as db:
            db.execute("UPDATE predecessor SET prior_events=999")
        with self.assertRaises(ValueError):self.retire_next(entries)
        self.assertTrue(self.active.verify()['activated'])

    def test_missing_fence_refused(self):
        entries=self.prepared();self.retire_next(entries)
        with self.active.connection() as db:db.execute('DROP TRIGGER qp_active_retire_audit_delete')
        with self.assertRaisesRegex(ValueError,'fences refused'):self.retire_next(entries)

    def crash(self,mode):
        entries=self.prepared()
        data=dict(keys={k:getattr(self,k).hex() for k in ('sk','ak','ck','nk','key','third_key')},
            old_entries=self.entries,entries=entries,stream=self.stream,anchor=self.anchor,options=self.options(entries))
        (self.root/'retire-active-input.json').write_text(json.dumps(data))
        p=subprocess.run([sys.executable,__file__,'child',str(self.root),mode],timeout=60)
        self.assertEqual(p.returncode,71)
        if mode=='before':
            self.assertTrue(Path(str(self.dst)+'-journal').exists())
        else:
            with self.assertRaises(ValueError):self.active.verify()
        proof=self.retire_next(entries)
        self.assertTrue(proof['retired'])
        self.assertFalse(Path(str(self.dst)+'-journal').exists())
        self.assertEqual(proof,self.retire_next(entries))
        print('ACTIVE_RETIREMENT_CRASH_OK stage='+mode+' recovered=true',flush=True)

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
