"""Hosted-runner-only offline provisioning for the Alpha 5.1 SCM laboratory."""
import json,os,re,secrets,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_alpha5_lab_profile import KEYS,DBS,profile,read_small
from qryptpath.msp_encrypted_workspace import generate_key,load_key
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_audit_archive import create_archive
from qryptpath.msp_archive_admission import admit_archive,fingerprint
from qryptpath.msp_archive_chain import ZERO
from qryptpath.msp_audit_successor import prepare_successor
from qryptpath.msp_audit_retirement import retire_predecessor
from qryptpath.msp_audit_activation import activate_successor,_identity
from qryptpath.msp_active_audit_archive import create_active_archive
from qryptpath.msp_mixed_archive_catalog import admit_active_archive
from qryptpath.msp_mixed_audit_successor import prepare_mixed_successor
from qryptpath.msp_active_audit_retirement import retire_active_generation
from qryptpath.msp_third_audit_activation import activate_third_generation
from qryptpath.msp_alpha5_startup import admit_pilot
from qryptpath.msp_windows_lab_credentials import bootstrap

def guard(p):
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise ValueError('hosted Windows only')
    if not re.fullmatch(r'[A-Z]:\\qp[0-9a-f]{10}\\private',str(p)):
        raise ValueError('disposable root required')
    if read_small(p/'SYNTHETIC-ONLY',64)!=b'QryptPath disposable lab v2' or read_small(p/'ALPHA5-LAB',64)!=b'QryptPath alpha5 synthetic v1':
        raise ValueError('synthetic marker required')

def pair(j):
    corr=secrets.token_hex(16)
    j.append(corr,'clients','intent');j.append(corr,'clients','success')

def provision(p):
    guard(p)
    anchorfile=p.parent/'anchors'/'rotation.json'
    if any(os.path.lexists(p/(n+'.key')) for n in KEYS) or any(os.path.lexists(p/(n+'.db')) for n in DBS) or os.path.lexists(anchorfile):
        raise ValueError('existing or partial profile refused')
    ap,lp=bootstrap(p/'bootstrap.json')
    for n in KEYS:generate_key(p/(n+'.key'))
    k={n:load_key(p/(n+'.key')) for n in KEYS}
    w=ReceiptWorkspace.create(p/'workspace.db',k['workspace'])
    fixture=json.loads((Path(__file__).resolve().parents[1]/'examples/synthetic.json').read_bytes())
    for t in ('alpha','beta'):
        fixture['tenant']=t;w.save(t,json.dumps(fixture).encode(),'json',[60,180],0)
    w.initialize_receipts(authorized=True)
    r=AccessRegistry.create(p/'registry.db',k['registry'],'admin',ap,workspace=w)
    r.add('analyst',lp,'analyst','alpha')
    del ap,lp
    old=AuditJournal.create(p/'audit.db',k['audit']);pair(old)
    a=create_archive(p/'audit.db',p/'archive.db',k['audit'],k['archive'],authorized=True)
    stream=secrets.token_hex(32)
    archives=[(p/'archive.db',k['audit'],k['archive'])]
    entries=admit_archive([],[],archives[0],k['catalog'],stream,expected_segments=0,expected_tip=ZERO,
                          expected_count=a['events'],expected_head=a['head'],authorized=True)
    sid2=secrets.token_hex(32)
    opts=dict(expected_segments=1,expected_tip=entries[-1]['tag'],successor_id=sid2,authorized=True)
    args=(p/'audit.db',p/'successor.db',k['audit'],k['next'],entries,archives,k['catalog'],stream)
    prepare_successor(*args,**opts);retire_predecessor(*args,**opts)
    j=activate_successor(*args,**opts);pair(j)
    v=j.verify()
    create_active_archive(j,p/'active-archive.db',k['active-archive'],expected_fields=j._fields,
                          expected_count=v['events'],expected_head=v['head'],authorized=True)
    descriptor=(p/'active-archive.db',k['next'],k['active-archive'])
    entries=admit_active_archive(entries,archives,descriptor,k['catalog'],stream,
              expected_segments=1,expected_tip=entries[-1]['tag'],generation_ids=[],successor_id=sid2,
              expected_count=v['events'],expected_head=v['head'],authorized=True)
    archives.append(descriptor)
    opts=dict(expected_segments=2,expected_tip=entries[-1]['tag'],generation_ids=[sid2],
              successor_id=secrets.token_hex(32))
    args=(j,p/'third.db',k['third'],entries,archives,k['catalog'],stream)
    prepared=prepare_mixed_successor(*args,authorized=True,**opts)
    anchors=dict(opts,expected_legacy_identity=_identity(p/'audit.db'),
                 expected_active_identity=_identity(p/'successor.db'),
                 expected_successor_identity=_identity(p/'third.db'),
                 expected_successor_sha256=prepared['sealed_sha256'])
    retire_active_generation(*args,authorized=True,**opts)
    # Publish the retained anchors before making the selected successor active.
    with anchorfile.open('x',encoding='utf-8') as f:
        json.dump(dict(entries=entries,stream=stream,anchors=anchors),f)
        f.flush();os.fsync(f.fileno())
    j3=activate_third_generation(p/'audit.db',p/'successor.db',p/'third.db',k['third'],
          entries,archives,k['catalog'],stream,authorized=True,**anchors)
    assert j3.verify()['cumulative_events']==4
    b,j=admit_pilot(**profile(p))
    b.close()
    (p/'bootstrap.json').unlink()
    print('ALPHA5_OFFLINE_PROVISION_OK historical_events=4 generation=3 stores=7',flush=True)

def inspect(p,expected):
    guard(p)
    b,j=admit_pilot(**profile(p))
    try:
        w=b._workspace
        v=j.verify()
        assert v['events']==expected and v['cumulative_events']==expected+4 and not v['unresolved_intents']
        assert len(w.history('alpha'))==2 and len(w.history('beta'))==1 and not w.history('gamma')
        events=j.events()
        intents=[e for e in events if e['operation']=='save-receipt-v1' and e['state']=='intent']
        assert len(intents)==1
        corr=intents[0]['correlation']
        with j.connection() as db:
            binding=db.execute('SELECT mac FROM audit WHERE seq=?',(intents[0]['seq'],)).fetchone()[0].hex()
        proof=w.receipt(corr,binding)
        assert proof and proof['tenant']=='alpha' and proof['revision']==2
        assert len([e for e in events if e['correlation']==corr and e['state']=='success'])==1
        print(f'ALPHA5_OFFLINE_INSPECT_OK events={expected} cumulative={expected+4} receipt=verified',flush=True)
    finally:b.close()

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='provision':provision(Path(sys.argv[2]))
    elif len(sys.argv)==4 and sys.argv[1]=='inspect':inspect(Path(sys.argv[2]),int(sys.argv[3]))
    else:raise SystemExit(2)
