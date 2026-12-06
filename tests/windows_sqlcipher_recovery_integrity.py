"""Independent stopped-store qualification. Synthetic hosted runner only."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace, load_key
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_service_audit import AuditJournal

def check(root, expected):
    if sys.platform != 'win32' or os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        raise ValueError('hosted Windows only')
    p=Path(root)
    if not re.fullmatch(r'[A-Z]:\\qp[0-9a-f]{10}\\private',str(p)):
        raise ValueError('disposable private directory required')
    if (p/'SYNTHETIC-ONLY').read_bytes()!=b'QryptPath disposable lab v2' or (p/'bootstrap.json').exists():
        raise ValueError('initialized synthetic store required')
    keys={n:load_key(p/(n+'.key')) for n in ('workspace','registry','audit')}
    w=EncryptedWorkspace(p/'workspace.db',keys['workspace'])
    r=AccessRegistry(p/'registry.db',keys['registry'])
    j=AuditJournal(p/'audit.db',keys['audit'])
    for obj in (w,r,j):
        with obj.connection() as db:
            if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
                raise ValueError('store integrity failed')
    v=j.verify()
    if not v['valid'] or v['unresolved_intents'] or v['events']!=expected:
        raise ValueError('audit mismatch')
    if len(w.history('alpha'))!=2 or len(w.history('beta'))!=1 or len(w.history('gamma'))!=0:
        raise ValueError('revision mismatch')
    print('SQLCIPHER_RECOVERY_INTEGRITY_OK stores=3 revisions=2,1,0 events='+str(expected)+' unresolved=0',flush=True)

if __name__=='__main__':
    if len(sys.argv)!=3: raise SystemExit(2)
    check(sys.argv[1],int(sys.argv[2]))
