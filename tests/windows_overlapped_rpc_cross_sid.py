"""Three-account synthetic SQLCipher RPC lab, no production secrets."""
import base64,json,secrets,sys,time,threading
from pathlib import Path
from qryptpath.msp_windows_pipe import Native,CLIENT_ACCESS
from qryptpath.msp_windows_overlapped import request
from qryptpath.msp_windows_service import Runtime
from qryptpath.msp_access import AccessRegistry,AccessBroker
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace
from qryptpath.msp_service_audit import AuditJournal
from windows_pipe_cross_sid import deny_open,deny_file

PW='fictional-only-qp-password'
COUNT=8
def raw_for(tenant):
    r=json.loads(Path('synthetic.json').read_bytes());r['tenant']=tenant
    return json.dumps(r).encode()

def run(role,name,service,client,outsider,private,gate):
    api=Native()
    assert len({service,client,outsider})==3
    assert api.current_sid()=={'service':service,'client':client,'outsider':outsider}[role]
    p=Path(private).parent
    files=('workspace.db','registry.db','audit.db','fixture.key')
    if role=='service':
        key=secrets.token_bytes(32)
        (p/'fixture.key').write_bytes(key)
        w=EncryptedWorkspace.create(p/'workspace.db',key)
        for tenant in ('alpha','beta'):w.save(tenant,raw_for(tenant),'json',[60,180],0)
        r=AccessRegistry.create(p/'registry.db',secrets.token_bytes(32),'admin',PW,workspace=w)
        r.add('analyst',PW,'analyst','alpha')
        j=AuditJournal.create(p/'audit.db',secrets.token_bytes(32))
        b=AccessBroker(w,r)
        runtime=Runtime(name,service,client,b,j)
        stop=threading.Event()
        watcher=None
        try:
            print('OVERLAPPED_RPC_CROSS_READY',flush=True)
            deadline=time.monotonic()+60
            while not Path(gate).is_file():
                if time.monotonic()>=deadline:raise TimeoutError('gate')
                time.sleep(.05)
            def watch():
                deadline=time.monotonic()+60
                while not Path(gate+'.stop').is_file() and time.monotonic()<deadline:
                    if stop.wait(.05):return
                stop.set()
            watcher=threading.Thread(target=watch,daemon=True);watcher.start()
            runtime.run(stop)
            assert Path(gate+'.stop').is_file(),'unexpected stop'
            assert len(w.history('alpha'))==2 and len(w.history('beta'))==1
            v=j.verify()
            assert v['valid'] and v['events']==2*COUNT and v['unresolved_intents']==0
            events=j.events()
            assert sum(e['state']=='permission-refused' for e in events)==3
            assert PW not in str(events)
            print('OVERLAPPED_RPC_CROSS_SERVICE_OK operations=8 audit_events=16 denied=3 unresolved=0 alpha_revisions=2 beta_revisions=1',flush=True)
        finally:
            stop.set()
            if watcher is not None:watcher.join(2)
            runtime.close()
    else:
        for file in files:deny_file(p/file)
        if role=='outsider':
            deny_open(api,name,CLIENT_ACCESS)
            print('OVERLAPPED_RPC_CROSS_OUTSIDER_OK files_refused=4 pipe_refused=true',flush=True)
            return
        def call(op,**args):return request(name,service,op,**args)
        response=call('login',username='analyst',password=PW)
        assert response['ok'];token=response['result']
        assert call('clients',token=token)['result']==[{'tenant':'alpha','revision':1}]
        assert call('read',token=token,tenant='alpha',revision=1)['result']['report']['inventory_size']==5
        assert call('read',token=token,tenant='beta',revision=1)['error']=='permission-refused'
        args=dict(token=token,fmt='json',horizon=[60,180],expected_revision=1)
        assert call('save',tenant='alpha',raw_b64=base64.b64encode(raw_for('alpha')).decode(),**args)['result']==2
        assert call('save',tenant='beta',raw_b64=base64.b64encode(raw_for('beta')).decode(),**args)['error']=='permission-refused'
        assert call('logout',token=token)['ok']
        assert call('clients',token=token)['error']=='permission-refused'
        print('OVERLAPPED_RPC_CROSS_CLIENT_OK files_refused=4 scoped_read=true scoped_write=true logout_refused=true',flush=True)

if __name__=='__main__':
    if len(sys.argv)!=8:raise SystemExit(2)
    run(*sys.argv[1:])
