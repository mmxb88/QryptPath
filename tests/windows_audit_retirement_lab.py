"""Native predecessor retirement: synthetic data, no successor activation."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_audit_successor_lab as base
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_audit_successor import prepare_successor,Prepared
from qryptpath.msp_audit_retirement import retire_predecessor,RETIRED_SCHEMA
from qryptpath.msp_audit_archive import ROWS

def child(root,mode):
    data=json.loads((root/'lab-input.json').read_text())
    args=(root/'original.db',root/'successor.db',bytes.fromhex(data['sk']),bytes.fromhex(data['nk']),
          data['entries'],[(root/'archive.db',bytes.fromhex(data['sk']),bytes.fromhex(data['ak']))],
          bytes.fromhex(data['ck']),data['stream'])
    if mode=='before':
        original=AuditJournal.connection
        @contextmanager
        def interrupted(j):
            with original(j) as db:
                yield db
                if j.path==root/'original.db' and db.in_transaction and db.execute('PRAGMA user_version').fetchone()==(RETIRED_SCHEMA,):
                    os._exit(71)
        with patch.object(AuditJournal,'connection',interrupted):
            retire_predecessor(*args,authorized=True,**data['anchor'])
    elif mode=='after':
        retire_predecessor(*args,authorized=True,**data['anchor'])
        os._exit(71)
    raise AssertionError('expected abrupt process exit')

class Tests(base.Tests):
    # Override inherited test discovery below: only this class's own methods.
    def retire(self,dst=None,nk=None,anchor=None,authorized=True):
        return retire_predecessor(self.src,dst or self.dst,self.sk,nk or self.nk,
              self.entries,self.archives,self.ck,self.stream,authorized=authorized,**(anchor or self.anchor))

    def inputs(self):
        self.prepare()
        (self.root/'lab-input.json').write_text(json.dumps(dict(sk=self.sk.hex(),nk=self.nk.hex(),ak=self.ak.hex(),ck=self.ck.hex(),
            entries=self.entries,stream=self.stream,anchor=self.anchor)))

    def test_retirement_and_legacy_writer(self):
        self.prepare()
        with self.j.connection() as db:before=db.execute(ROWS).fetchall()
        preserved=[hashlib.sha256(p.read_bytes()).digest() for p in (self.arc,self.dst)]
        proof=self.retire()
        self.assertEqual(proof,self.retire())
        self.assertFalse(proof['activated'])
        with self.assertRaises(ValueError):self.j.append('f'*32,'clients','intent')
        with self.assertRaisesRegex(ValueError,'audit schema mismatch'):AuditJournal(self.src,self.sk)
        with self.j.connection() as db:self.assertEqual(before,db.execute(ROWS).fetchall())
        self.assertEqual(preserved,[hashlib.sha256(p.read_bytes()).digest() for p in (self.arc,self.dst)])
        self.assertTrue(self.verify()['prepared'])
        print('AUDIT_RETIREMENT_OK old_writer_refused=true winner_stable=true original_rows_preserved=true successor_inactive=true',flush=True)

    def test_competing_successors(self):
        self.prepare()
        other=self.root/'other.db';key=os.urandom(32)
        anchor=dict(self.anchor,successor_id=os.urandom(32).hex())
        prepare_successor(self.src,other,self.sk,key,self.entries,self.archives,self.ck,self.stream,authorized=True,**anchor)
        def attempt(args):
            try:return self.retire(*args)
            except ValueError:return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(attempt,[(self.dst,self.nk,self.anchor),(other,key,anchor)]))
        self.assertEqual(sum(x is not None for x in results),1)
        winner=results[0] or results[1]
        self.assertEqual(winner,self.retire(*( (self.dst,self.nk,self.anchor) if results[0] else (other,key,anchor))))
        with self.assertRaises(ValueError):self.retire(*( (other,key,anchor) if results[0] else (self.dst,self.nk,self.anchor)))

    def test_crash_before_commit(self):
        self.inputs()
        p=subprocess.run([sys.executable,__file__,'child',str(self.root),'before'],timeout=40)
        self.assertEqual(p.returncode,71)
        self.assertEqual(AuditJournal(self.src,self.sk).verify()['events'],100)
        self.assertTrue(self.retire()['retired'])
        print('AUDIT_RETIREMENT_CRASH_OK before_commit=rolled_back recovery=retired',flush=True)

    def test_crash_after_commit(self):
        self.inputs()
        p=subprocess.run([sys.executable,__file__,'child',str(self.root),'after'],timeout=40)
        self.assertEqual(p.returncode,71)
        with self.assertRaises(ValueError):self.j.append('f'*32,'clients','intent')
        self.assertTrue(self.retire()['retired'])
        print('AUDIT_RETIREMENT_CRASH_OK after_commit=preserved recovery=idempotent',flush=True)

    def test_retirement_tampered_fence(self):
        self.prepare();self.retire()
        with self.j.connection() as db:db.execute('DROP TRIGGER qp_retire_audit_insert')
        with self.assertRaisesRegex(ValueError,'write fences refused'):self.retire()

    def test_retirement_advanced_source(self):
        self.prepare()
        self.j.append('f'*32,'clients','intent')
        self.j.append('f'*32,'clients','success')
        with self.assertRaisesRegex(ValueError,'predecessor changed'):self.retire()

    def test_retirement_unauthorized(self):
        self.prepare()
        with self.assertRaises(PermissionError):self.retire(authorized=False)

    def test_retirement_candidate_tampered(self):
        self.prepare()
        with Prepared(self.dst,self.nk).connection() as db:db.execute('UPDATE head SET mac=?',(b'\0'*32,))
        with self.assertRaises(ValueError):self.retire()
        self.assertTrue(AuditJournal(self.src,self.sk).verify()['valid'])

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    if len(sys.argv)==4 and sys.argv[1]=='child':
        child(Path(sys.argv[2]),sys.argv[3])
    else:
        suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
