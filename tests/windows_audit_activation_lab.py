"""Native activation laboratory. No service deployment or customer data."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import windows_audit_retirement_lab as base
from qryptpath.msp_audit_activation import activate_successor,ActiveJournal,ACTIVE
from qryptpath.msp_audit_successor import Prepared,prepare_successor
from qryptpath.msp_service_audit import AuditJournal

def child(root,mode):
    data=json.loads((root/'lab-input.json').read_text())
    args=(root/'original.db',root/'successor.db',bytes.fromhex(data['sk']),bytes.fromhex(data['nk']),
          data['entries'],[(root/'archive.db',bytes.fromhex(data['sk']),bytes.fromhex(data['ak']))],
          bytes.fromhex(data['ck']),data['stream'])
    original=ActiveJournal.connection
    if mode=='claim':
        @contextmanager
        def interrupted(j):
            os._exit(71)
            yield
        with patch.object(ActiveJournal,'connection',interrupted):
            activate_successor(*args,authorized=True,**data['anchor'])
    elif mode=='transaction':
        @contextmanager
        def interrupted(j):
            with original(j) as db:
                yield db
                if db.in_transaction and db.execute('PRAGMA user_version').fetchone()==(ACTIVE,):
                    os._exit(71)
        with patch.object(ActiveJournal,'connection',interrupted):
            activate_successor(*args,authorized=True,**data['anchor'])
    elif mode=='committed':
        activate_successor(*args,authorized=True,**data['anchor'])
        os._exit(71)
    raise AssertionError('expected abrupt process exit')

class Tests(base.Tests):
    def activate(self,dst=None,nk=None,anchor=None,authorized=True):
        return activate_successor(self.src,dst or self.dst,self.sk,nk or self.nk,
              self.entries,self.archives,self.ck,self.stream,authorized=authorized,**(anchor or self.anchor))

    def ready(self):
        self.prepare()
        self.retire()

    def test_activation_and_genesis(self):
        self.ready()
        before=hashlib.sha256(self.arc.read_bytes()).digest()
        active=self.activate()
        initial=active.verify()
        self.assertEqual(initial['cumulative_events'],100)
        seed=initial['head']
        self.assertEqual(active.append('f'*32,'clients','intent'),1)
        self.assertEqual(active.append('f'*32,'clients','success'),2)
        proof=self.activate().verify()
        self.assertEqual(proof['cumulative_events'],102)
        self.assertEqual(proof['unresolved_intents'],0)
        with active.connection() as db:
            self.assertEqual(db.execute('SELECT previous FROM audit WHERE seq=1').fetchone()[0].hex(),seed)
        self.assertEqual(hashlib.sha256(self.arc.read_bytes()).digest(),before)
        with self.assertRaises(ValueError):self.j.append('e'*32,'clients','intent')
        with self.assertRaisesRegex(ValueError,'audit schema mismatch'):AuditJournal(self.dst,self.nk)
        print('AUDIT_ACTIVATION_OK events=2 cumulative=102 genesis_bound=true legacy_refused=true archive_unchanged=true',flush=True)

    def test_refuse_before_retirement(self):
        self.prepare()
        with self.assertRaisesRegex(ValueError,'retired predecessor required'):self.activate()
        self.assertTrue(self.verify()['prepared'])

    def test_competing_candidate_refused(self):
        self.prepare()
        other=self.root/'other.db';key=os.urandom(32)
        anchor=dict(self.anchor,successor_id=os.urandom(32).hex())
        prepare_successor(self.src,other,self.sk,key,self.entries,self.archives,self.ck,self.stream,authorized=True,**anchor)
        self.retire()
        with self.assertRaises(ValueError):self.activate(other,key,anchor)
        self.assertTrue(self.activate().verify()['activated'])

    def test_clone_refused_after_claim(self):
        self.ready()
        clone=self.root/'clone.db'
        shutil.copyfile(self.dst,clone)
        self.activate()
        with self.assertRaisesRegex(ValueError,'physical activation claim refused'):self.activate(clone)
        self.assertTrue(self.activate().verify()['activated'])

    def test_event_validation(self):
        self.ready();active=self.activate()
        corr='f'*32
        with self.assertRaises(ValueError):active.append(corr,'clients','success')
        active.append(corr,'clients','intent')
        with self.assertRaises(ValueError):active.append(corr,'clients','intent')
        with self.assertRaises(ValueError):active.append(corr,'save','success')
        self.assertEqual(active.verify()['unresolved_intents'],1)
        active.append(corr,'clients','success')
        self.assertEqual(active.verify()['unresolved_intents'],0)

    def test_tampered_history(self):
        self.ready();active=self.activate()
        active.append('f'*32,'clients','intent')
        with active.connection() as db:db.execute('UPDATE audit SET mac=? WHERE seq=1',(b'\0'*32,))
        with self.assertRaises(ValueError):self.activate()
        with self.assertRaises(ValueError):active.append('e'*32,'clients','intent')

    def test_tampered_claim(self):
        self.ready();self.activate()
        with self.j.connection() as db:db.execute('UPDATE activation_claim SET mac=?',(b'\0'*32,))
        with self.assertRaisesRegex(ValueError,'physical activation claim refused'):self.activate()

    def test_unauthorized(self):
        self.ready()
        with self.assertRaises(PermissionError):self.activate(authorized=False)
        self.assertTrue(self.verify()['prepared'])

    def test_unclaimed_rollback_refused(self):
        self.ready()
        journal=Path(str(self.dst)+'-journal')
        journal.write_bytes(b'not a trusted rollback journal')
        with self.assertRaisesRegex(ValueError,'archive sidecar refused'):self.activate()
        self.assertEqual(journal.read_bytes(),b'not a trusted rollback journal')
        with self.j.connection() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM sqlite_master WHERE name='activation_claim'").fetchone(),(0,))

    def test_claimed_wal_refused(self):
        self.ready();self.activate()
        wal=Path(str(self.dst)+'-wal')
        wal.write_bytes(b'unexpected wal')
        with self.assertRaisesRegex(ValueError,'archive sidecar refused'):self.activate()
        self.assertEqual(wal.read_bytes(),b'unexpected wal')

    def test_claimed_linked_rollback_refused(self):
        self.ready();self.activate()
        target=self.root/'unrelated.bin'
        target.write_bytes(b'preserve')
        journal=Path(str(self.dst)+'-journal')
        os.link(target,journal)
        with self.assertRaisesRegex(ValueError,'single-link'):self.activate()
        self.assertEqual(target.read_bytes(),b'preserve')
        self.assertEqual(journal.read_bytes(),b'preserve')

    def crash(self,mode):
        self.inputs();self.retire()
        p=subprocess.run([sys.executable,__file__,'child',str(self.root),mode],timeout=40)
        self.assertEqual(p.returncode,71)
        journal=Path(str(self.dst)+'-journal')
        if mode=='transaction':
            self.assertTrue(journal.is_file(),'real rollback journal required')
            print('AUDIT_ACTIVATION_ROLLBACK_PRESENT true',flush=True)
        active=self.activate()
        self.assertFalse(journal.exists())
        self.assertEqual(active.verify()['events'],0)
        active.append('f'*32,'clients','intent')
        active.append('f'*32,'clients','success')
        self.assertEqual(self.activate().verify()['cumulative_events'],102)
        print('AUDIT_ACTIVATION_CRASH_OK stage='+mode+' recovery=active events=2',flush=True)

    def test_crash_after_claim(self):self.crash('claim')
    def test_crash_during_activation(self):self.crash('transaction')
    def test_crash_after_activation(self):self.crash('committed')

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    if len(sys.argv)==4 and sys.argv[1]=='child':
        child(Path(sys.argv[2]),sys.argv[3])
    else:
        suite=unittest.TestSuite(Tests(n) for n in Tests.__dict__ if n.startswith('test_'))
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
