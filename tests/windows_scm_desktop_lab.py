"""Disposable SCM + SQLCipher proof. Synthetic keys/data only."""
import base64,json,secrets,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from qryptpath.msp_windows_pipe import Native,CLIENT_ACCESS
from qryptpath.msp_windows_overlapped import request
from qryptpath.msp_windows_service import Runtime
from qryptpath.msp_windows_scm import run_scm
from qryptpath.msp_access import AccessRegistry,AccessBroker
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace
from qryptpath.msp_service_audit import AuditJournal
from windows_pipe_cross_sid import deny_open,deny_file

PW='fictional-only-qp-password'
FILES=('workspace.db','registry.db','audit.db','workspace.key','registry.key','audit.key')

def raw_for(tenant):
    r=json.loads(Path(__file__).with_name('synthetic.json').read_bytes());r['tenant']=tenant
    return json.dumps(r).encode()

def run(role,name,pipe,service,client,outsider,private):
    p=Path(private)
    api=Native()
    assert len({service,client,outsider})==3
    assert api.current_sid()=={'service':service,'client':client,'outsider':outsider,'restart':client,'desktop':client}[role]
    if role=='service':
        def prepare():
            present=[(p/f).exists() for f in FILES]
            if any(present) and not all(present):raise ValueError('partial store')
            if not any(present):
                for f in ('workspace.key','registry.key','audit.key'):
                    with (p/f).open('xb') as out:out.write(secrets.token_bytes(32))
                w=EncryptedWorkspace.create(p/'workspace.db',(p/'workspace.key').read_bytes())
                for t in ('alpha','beta'):w.save(t,raw_for(t),'json',[60,180],0)
                r=AccessRegistry.create(p/'registry.db',(p/'registry.key').read_bytes(),'admin',PW,workspace=w)
                r.add('analyst',PW,'analyst','alpha')
                j=AuditJournal.create(p/'audit.db',(p/'audit.key').read_bytes())
            else:
                w=EncryptedWorkspace(p/'workspace.db',(p/'workspace.key').read_bytes())
                r=AccessRegistry(p/'registry.db',(p/'registry.key').read_bytes())
                j=AuditJournal(p/'audit.db',(p/'audit.key').read_bytes())
            b=AccessBroker(w,r)
            try:runtime=Runtime(pipe,service,client,b,j)
            except BaseException:b.close();raise
            return runtime,w,j
        def work(resource,stop):
            runtime,w,j=resource
            runtime.run(stop)
            v=j.verify()
            assert v['valid'] and v['unresolved_intents']==0
            events=j.events()
            assert PW not in str(events)
            report=dict(events=v['events'],unresolved=v['unresolved_intents'],
                        denied=sum(e['state']=='permission-refused' for e in events),
                        alpha=len(w.history('alpha')),beta=len(w.history('beta')))
            # Admin-only lab result; no keys, tokens, contents or identities.
            out=p/'result.json'
            temp=p/'result.tmp'
            with temp.open('x',encoding='utf-8') as f:json.dump(report,f)
            temp.replace(out)
        def cleanup(resource):
            if resource is not None:resource[0].close()
        return run_scm(name,prepare,work,cleanup)
    for f in FILES:deny_file(p/f)
    if role=='outsider':
        deny_open(api,pipe,CLIENT_ACCESS)
        print('SCM_RPC_OUTSIDER_OK files_refused=6 pipe_refused=true',flush=True)
        return 0
    if role=='desktop':
        import tkinter as tk
        from qryptpath.msp_windows_client_desktop import Client,Desktop
        root=tk.Tk()
        root.withdraw()
        model=Client(pipe,service)
        d=Desktop(root,model)
        def wait():
            deadline=time.monotonic()+35
            while d.pending and time.monotonic()<deadline:
                root.update();time.sleep(.01)
            assert not d.pending,'GUI operation timed out'
        try:
            d.user.insert(0,'analyst');d.password.insert(0,PW)
            d.connect.invoke();wait()
            assert d.password.get()==''
            assert model.token is not None
            assert tuple(d.tenant['values'])==('alpha',)
            assert model.tenants=={'alpha':2}
            d.read_button.invoke();wait()
            report=json.loads(d.report.get('1.0','end'))
            assert report['inventory_size']==5 and report['analysis']['tenant']=='alpha'
            token=model.token
            d.disconnect.invoke();wait()
            assert model.token is None and not model.tenants
            assert not d.report.get('1.0','end').strip()
            assert request(pipe,service,'clients',token=token)['error']=='permission-refused'
            d.close()
            assert d.closed
            print('SCM_RPC_DESKTOP_OK native_tk=true live_rpc=true scoped_inventory=true logout_revoked=true',flush=True)
            return 0
        finally:
            if not d.closed:root.destroy()
    def call(op,**args):return request(pipe,service,op,**args)
    result=call('login',username='analyst',password=PW)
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
