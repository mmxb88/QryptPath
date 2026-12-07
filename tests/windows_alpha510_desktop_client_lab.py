"""Synthetic Alpha5 native client: durable save, tenant isolation and restart."""
import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from qryptpath.msp_windows_pipe import Native
from qryptpath.msp_windows_overlapped import request
from qryptpath.msp_windows_lab_credentials import analyst
from windows_pipe_cross_sid import deny_file
from qryptpath.msp_windows_client_desktop import Client,Refused
from qryptpath.msp_client_import import prepare
from qryptpath.msp_dashboard import dashboard

def run(role,name,pipe,owner,client,outsider,private):
    p=Path(private)
    assert len({owner,client,outsider})==3 and Native().current_sid()==client
    for n in ('workspace','registry','audit'):
        deny_file(p/(n+'.db'));deny_file(p/(n+'.key'))
    for n in ('archive','successor'):
        deny_file(p/(n+'.db'))
    for n in ('archive','catalog','next'):
        deny_file(p/(n+'.key'))
    for n in ('active-archive','third'):
        deny_file(p/(n+'.db'));deny_file(p/(n+'.key'))
    deny_file(p.parent/'anchors'/'rotation.json')
    # Real production client class with its default native named-pipe transport.
    desktop=Client(pipe,owner)
    password=analyst(p.parent/'client-private'/'analyst.json')
    assert desktop.login('analyst',password)==['alpha']
    revision=1 if role=='first' else 2
    assert desktop.tenants=={'alpha':revision}
    fixture=json.loads(Path(__file__).with_name('synthetic.json').read_bytes())
    fixture['tenant']='alpha'
    fixture['assets'][0]['duration_months']=9
    raw=json.dumps(fixture).encode()
    expected=hashlib.sha256(raw).hexdigest()
    if role=='first':
        draft=prepare(raw,'json','alpha',revision,[60,180])
        assert draft.sha256==expected and draft.assets==len(fixture['assets'])
        assert desktop.commit_import(draft)==2
        assert desktop.tenants=={'alpha':2}
        try:desktop.commit_import(draft)
        except Refused:pass
        else:raise AssertionError('stale draft accepted')
    elif role!='restart':raise ValueError('role refused')
    report=desktop.read('alpha')
    assert report['source_sha256']==expected
    model=dashboard(report,'alpha')
    assert model['size']==len(fixture['assets']) and model['horizon']==[60,180]
    assert model['critical_path']>=9
    if role=='restart':
        assert set(desktop.history('alpha'))=={1,2}
    try:desktop.read('beta')
    except Refused:pass
    else:raise AssertionError('local tenant restriction failed')
    # Deliberately bypass the client's local tenant check to prove server enforcement.
    denied=request(pipe,owner,'read',token=desktop.token,tenant='beta',revision=1)
    assert denied['error']=='permission-refused' and denied['ok'] is False
    desktop.logout()
    assert desktop.token is None and desktop.tenants=={}
    print('SCM_RPC_'+role.upper()+'_OK desktop_client=true revision=2 tenant_isolated=true report_digest_verified=true',flush=True)

if __name__=='__main__':
    if len(sys.argv)!=8:raise SystemExit(2)
    run(*sys.argv[1:])
