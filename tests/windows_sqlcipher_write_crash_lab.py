"""Native SQLCipher process-crash tests, using disposable synthetic data only."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace, generate_key, load_key
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_windows_rpc import AuditedDispatcher

CORRELATION='a'*32
FIXTURE=Path(__file__).resolve().parents[1]/'examples'/'synthetic.json'

def raw(revision=2):
    obj=json.loads(FIXTURE.read_bytes())
    obj['tenant']='alpha'
    obj['assets'][0]['duration_months']=8 if revision==1 else 9
    return json.dumps(obj).encode()

def workspace(root):
    return EncryptedWorkspace(root/'workspace.db',load_key(root/'workspace.key'))

def audit(root):
    return AuditJournal(root/'audit.db',load_key(root/'audit.key'))

def child(root,mode):
    w=workspace(root)
    j=audit(root)
    if mode in ('pending','committed'):
        j.append(CORRELATION,'save','intent')
    if mode in ('uncommitted','pending'):
        # Exit within the real workspace save context, after INSERT and before commit.
        original=w.connection
        @contextmanager
        def interrupted():
            with original() as db:
                yield db
                assert db.in_transaction
                assert db.execute("SELECT MAX(revision) FROM snapshots WHERE tenant='alpha'").fetchone()==(2,)
                assert (root/'workspace.db-journal').is_file()
                os._exit(71)
        w.connection=interrupted
        w.save('alpha',raw(),'json',[60,180],1)
    elif mode=='committed':
        assert w.save('alpha',raw(),'json',[60,180],1)==2
        # Actual save committed, deliberately no terminal audit record.
        os._exit(71)
    raise AssertionError('expected abrupt exit')

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        for n in ('workspace','audit'):
            generate_key(self.root/(n+'.key'))
        w=EncryptedWorkspace.create(self.root/'workspace.db',load_key(self.root/'workspace.key'))
        self.assertEqual(w.save('alpha',raw(1),'json',[60,180],0),1)
        AuditJournal.create(self.root/'audit.db',load_key(self.root/'audit.key'))
        self.keys={n:hashlib.sha256((self.root/(n+'.key')).read_bytes()).digest() for n in ('workspace','audit')}
    def crash(self,mode):
        result=subprocess.run([sys.executable,__file__,'child',str(self.root),mode],timeout=30)
        self.assertEqual(result.returncode,71)
        print('SQLCIPHER_WRITE_CRASH mode='+mode+' exit=71',flush=True)
    def verify(self,revision,unresolved):
        w=workspace(self.root); j=audit(self.root)
        self.assertTrue(w.integrity())
        with j.connection() as db:
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(),[('ok',)])
            self.assertEqual(db.execute('PRAGMA cipher_integrity_check').fetchall(),[])
        self.assertEqual([r['revision'] for r in w.history('alpha')],list(range(revision,0,-1)))
        self.assertEqual(w.read('alpha',revision)['revision'],revision)
        self.assertEqual(w.history('alpha')[0]['source_sha256'],hashlib.sha256(raw(revision)).hexdigest())
        self.assertEqual(w.history('alpha')[-1]['source_sha256'],hashlib.sha256(raw(1)).hexdigest())
        v=j.verify()
        self.assertTrue(v['valid'])
        self.assertEqual(v['unresolved_intents'],unresolved)
        self.assertEqual(v['events'],unresolved)
        self.assertEqual(self.keys,{n:hashlib.sha256((self.root/(n+'.key')).read_bytes()).digest() for n in ('workspace','audit')})
        if unresolved:
            before=j.events()
            with self.assertRaisesRegex(ValueError,'audit admission refused'):
                AuditedDispatcher(None,j)
            self.assertEqual(j.events(),before)
        else:
            AuditedDispatcher(None,j)
        print(f'SQLCIPHER_WRITE_RECOVERY revision={revision} unresolved={unresolved} keys_unchanged=2 dispatcher_blocked={bool(unresolved)}',flush=True)
    def test_uncommitted_write_rolled_back(self):
        self.crash('uncommitted')
        self.assertTrue((self.root/'workspace.db-journal').is_file())
        self.verify(1,0)
        self.verify(1,0)
    def test_pending_audit_uncommitted_write(self):
        self.crash('pending')
        self.verify(1,1)
        self.verify(1,1)
    def test_pending_audit_committed_write(self):
        self.crash('committed')
        self.verify(2,1)
        self.verify(2,1)

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('disposable hosted Windows only')
    if len(sys.argv)==4 and sys.argv[1]=='child':
        child(Path(sys.argv[2]),sys.argv[3])
    else:
        unittest.main(verbosity=2)
