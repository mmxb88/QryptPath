"""Disposable SCM + SQLCipher proof. Synthetic keys/data only."""
import base64,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from qryptpath.msp_windows_pipe import Native,CLIENT_ACCESS
from qryptpath.msp_windows_overlapped import request
from windows_pipe_cross_sid import deny_open,deny_file

from qryptpath.msp_windows_lab_credentials import analyst
FILES=('workspace.db','registry.db','audit.db','workspace.key','registry.key','audit.key')

def raw_for(tenant):
    r=json.loads(Path(__file__).with_name('synthetic.json').read_bytes());r['tenant']=tenant
    return json.dumps(r).encode()

def run(role,name,pipe,service,client,outsider,private):
    p=Path(private)
    api=Native()
    assert len({service,client,outsider})==3
    assert api.current_sid()=={'service':service,'client':client,'outsider':outsider,'restart':client,'desktop':client}[role]
    for f in FILES:deny_file(p/f)
    credential=p.parent/'client-private'/'analyst.json'
    if role=='outsider':
        deny_file(credential)
        deny_open(api,pipe,CLIENT_ACCESS)
        print('SCM_RPC_OUTSIDER_OK files_refused=6 pipe_refused=true',flush=True)
        return 0
    def call(op,**args):return request(pipe,service,op,**args)
    if role=='client':
        assert call('login',username='analyst',password='fictional-only-qp-password')['error']=='permission-refused'
        print('SCM_RPC_OLD_DEFAULT_REFUSED',flush=True)
    result=call('login',username='analyst',password=analyst(credential))
    assert result['ok'];token=result['result']
    rev=1 if role=='client' else 2
    assert call('clients',token=token)['result']==[{'tenant':'alpha','revision':rev}]
    assert call('read',token=token,tenant='alpha',revision=rev)['result']['report']['inventory_size']==5
    assert call('read',token=token,tenant='beta',revision=1)['error']=='permission-refused'
    if role=='client':
        args=dict(token=token,fmt='json',horizon=[60,180],expected_revision=1)
        assert call('save',tenant='alpha',raw_b64=base64.b64encode(raw_for('alpha')).decode(),**args)['result']==2
        assert call('save',tenant='beta',raw_b64=base64.b64encode(raw_for('beta')).decode(),**args)['error']=='permission-refused'
    assert call('logout',token=token)['ok']
    assert call('clients',token=token)['error']=='permission-refused'
    print('SCM_RPC_'+role.upper()+'_OK files_refused=6 revision='+str(rev),flush=True)
    return 0

if __name__=='__main__':
    if len(sys.argv)!=8:raise SystemExit(2)
    raise SystemExit(run(*sys.argv[1:]))
