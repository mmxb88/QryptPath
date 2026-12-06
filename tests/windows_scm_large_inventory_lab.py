"""Disposable SCM + SQLCipher proof. Synthetic keys/data only."""
import base64,json,sys,time,hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from qryptpath.msp_windows_pipe import Native,CLIENT_ACCESS
from qryptpath.msp_windows_overlapped import request,LIMIT
from qryptpath.msp_windows_rpc import encode_frame
from qryptpath.msp_pilot import assess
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
    assert api.current_sid()=={'service':service,'client':client,'outsider':outsider,'restart':client,'desktop':client,'large':client,'large-restart':client}[role]
    for f in FILES:deny_file(p/f)
    credential=p.parent/'client-private'/'analyst.json'
    if role=='outsider':
        deny_file(credential)
        deny_open(api,pipe,CLIENT_ACCESS)
        print('SCM_RPC_OUTSIDER_OK files_refused=6 pipe_refused=true',flush=True)
        return 0
    def call(op,**args):return request(pipe,service,op,**args)
    if role in ('large','large-restart'):
        result=call('login',username='analyst',password=analyst(credential))
        assert result['ok'];token=result['result']
        def fixture(n):
            return json.dumps(dict(tenant='alpha',assets=[
                dict(id=f'asset-{i:05d}',role='key-establishment',algorithm='ECDH' if i%2==0 else 'ML-KEM-768',
                     duration_months=1,confidentiality_months=120,criticality=3,depends_on=[],evidence='synthetic-capacity')
                for i in range(n)]),separators=(',',':')).encode()
        for n,rev in ((100,3),(500,4),(1000,5)):
            raw=fixture(n)
            expected=assess(raw,'json',[60,180])
            args=dict(token=token,tenant='alpha',fmt='json',horizon=[60,180],expected_revision=rev-1,raw_b64=base64.b64encode(raw).decode())
            sent=len(encode_frame(dict(operation='save',args=args)))-4
            start=time.perf_counter()
            if role=='large':
                assert call('save',**args)['result']==rev
            answer=call('read',token=token,tenant='alpha',revision=rev)
            assert answer['ok'] and answer['result']['revision']==rev and answer['result']['tenant']=='alpha'
            assert answer['result']['report']==expected
            received=len(encode_frame(answer))-4
            assert 16384<sent<=LIMIT and 16384<received<=LIMIT
            print(f'SCM_INVENTORY_CAPACITY role={role} assets={n} request_bytes={sent} response_bytes={received} elapsed_ms={(time.perf_counter()-start)*1000:.3f}',flush=True)
        assert call('clients',token=token)['result']==[{'tenant':'alpha','revision':5}]
        assert call('read',token=token,tenant='beta',revision=1)['error']=='permission-refused'
        assert call('logout',token=token)['ok']
        assert call('clients',token=token)['error']=='permission-refused'
        print('SCM_RPC_'+role.upper()+'_OK files_refused=6 revision=5',flush=True)
        return 0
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
