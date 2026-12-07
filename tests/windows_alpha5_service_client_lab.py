"""Synthetic Alpha5 native client: durable save, tenant isolation and restart."""
import base64,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from qryptpath.msp_windows_pipe import Native
from qryptpath.msp_windows_overlapped import request
from qryptpath.msp_windows_lab_credentials import analyst
from windows_pipe_cross_sid import deny_file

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
    def call(op,**args):
        return request(pipe,owner,op,**args)
    login=call('login',username='analyst',password=analyst(p.parent/'client-private'/'analyst.json'))
    assert login['ok'];token=login['result']
    revision=1 if role=='first' else 2
    assert call('clients',token=token)['result']==[{'tenant':'alpha','revision':revision}]
    if role=='first':
        fixture=json.loads(Path(__file__).with_name('synthetic.json').read_bytes())
        fixture['tenant']='alpha'
        fixture['assets'][0]['duration_months']=9
        saved=call('save',token=token,tenant='alpha',raw_b64=base64.b64encode(json.dumps(fixture).encode()).decode(),fmt='json',horizon=[60,180],expected_revision=1)
        assert saved['ok'] and saved['result']==2
        assert call('read',token=token,tenant='alpha',revision=2)['ok']
        assert call('read',token=token,tenant='beta',revision=1)['error']=='permission-refused'
        assert call('logout',token=token)['ok']
        print('SCM_RPC_FIRST_OK revision=2 tenant_isolated=true',flush=True)
    elif role=='restart':
        assert call('read',token=token,tenant='alpha',revision=2)['ok']
        assert len(call('history',token=token,tenant='alpha')['result'])==2
        assert call('read',token=token,tenant='beta',revision=1)['error']=='permission-refused'
        assert call('logout',token=token)['ok']
        print('SCM_RPC_RESTART_OK revision=2 duplicate=false tenant_isolated=true',flush=True)
    else:raise ValueError('role refused')

if __name__=='__main__':
    if len(sys.argv)!=8:raise SystemExit(2)
    run(*sys.argv[1:])
