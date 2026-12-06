"""Read back receipt and encrypted database integrity only while the lab service is stopped."""
import os,re,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_encrypted_workspace import load_key
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_access import AccessRegistry

def check(root,phase):
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise ValueError('hosted Windows only')
    p=Path(root)
    if not re.fullmatch(r'[A-Z]:\\qp[0-9a-f]{10}\\private',str(p)) or (p/'RECEIPT-LAB').read_bytes()!=b'QryptPath receipt lab v1':
        raise ValueError('disposable receipt lab required')
    w=ReceiptWorkspace(p/'workspace.db',load_key(p/'workspace.key'))
    j=AuditJournal(p/'audit.db',load_key(p/'audit.key'))
    r=AccessRegistry(p/'registry.db',load_key(p/'registry.key'))
    for obj in (w,j,r):
        with obj.connection() as db:
            assert db.execute('PRAGMA integrity_check').fetchall()==[('ok',)]
            assert db.execute('PRAGMA cipher_integrity_check').fetchall()==[]
    v=j.verify()
    assert v['valid']
    events=j.events()
    intents=[e for e in events if e['operation']=='save-receipt-v1' and e['state']=='intent']
    assert len(intents)==1
    corr=intents[0]['correlation']
    with j.connection() as db:
        binding=db.execute('SELECT mac FROM audit WHERE seq=?',(intents[0]['seq'],)).fetchone()[0].hex()
    proof=w.receipt(corr,binding)
    assert proof and proof['tenant']=='alpha' and proof['revision']==2
    assert len(w.history('alpha'))==2 and len(w.history('beta'))==1 and not w.history('gamma')
    recovered=[e for e in events if e['state']=='recovered-commit']
    assert not any(e['correlation']==corr and e['state']=='success' for e in events)
    if phase=='pending':
        assert v['events']==5 and v['unresolved_intents']==1 and not recovered
    elif phase in ('recovered','repeated'):
        assert v['events']==(18 if phase=='recovered' else 30)
        assert v['unresolved_intents']==0 and len(recovered)==1 and recovered[0]['correlation']==corr
    else:raise ValueError('phase refused')
    print(f'SCM_RECEIPT_INSPECT_OK phase={phase} events={v["events"]} unresolved={v["unresolved_intents"]} recovered={len(recovered)} integrity=3 receipt=verified',flush=True)

if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit(2)
    check(*sys.argv[1:])
