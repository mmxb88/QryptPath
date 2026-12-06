"""Disposable Linux cross-UID admission; synthetic data only, never production."""
import base64
import errno
import json
import os
import pwd
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from qryptpath.msp_access import AccessRegistry,AccessBroker
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace,generate_key,load_key
from qryptpath.msp_local_service import LocalService,request
from qryptpath.msp_service_audit import AuditJournal

ADMIN='synthetic-admin-password'
PW='synthetic-reader-password'
ANALYST='synthetic-analyst-password'
SVC='qryptsvc'
CLIENT='qryptclient'
OUTSIDER='qryptother'
RAW=(ROOT/'examples/synthetic.json').read_bytes()


def require(condition,message):
    if not condition:raise AssertionError(message)


def paths(base):
    data=base/'private'
    return data,data/'workspace.db',data/'workspace.key',data/'registry.db',data/'registry.key',base/'rpc'/'api.sock'


def provision(base):
    data,w,wk,r,rk,sock=paths(base)
    require(os.geteuid()==pwd.getpwnam(SVC).pw_uid!=0,'service UID required')
    generate_key(wk);generate_key(rk)
    generate_key(data/'audit.key')
    AuditJournal.create(data/'audit.db',load_key(data/'audit.key'))
    workspace=EncryptedWorkspace.create(w,load_key(wk))
    workspace.save('demo-only',RAW,'json',[60,180],0)
    other=json.loads(RAW);other['tenant']='other-client'
    workspace.save('other-client',json.dumps(other).encode(),'json',[60,180],0)
    registry=AccessRegistry.create(r,load_key(rk),'admin',ADMIN,workspace=workspace)
    broker=AccessBroker(workspace,registry)
    admin=broker.login('admin',ADMIN)
    broker.add_user(admin,'reader',PW,'viewer','demo-only')
    broker.add_user(admin,'analyst',ANALYST,'analyst','demo-only')
    broker.close()


def daemon(base):
    data,w,wk,r,rk,sock=paths(base)
    require(os.geteuid()==pwd.getpwnam(SVC).pw_uid!=0,'service UID required')
    broker=AccessBroker(EncryptedWorkspace(w,load_key(wk)),AccessRegistry(r,load_key(rk)))
    journal=AuditJournal(data/'audit.db',load_key(data/'audit.key'))
    with LocalService(sock,broker,audit=journal) as service:
        (data/'daemon.pid').write_text(str(os.getpid()),encoding='ascii')
        try:service.serve_forever()
        finally:broker.close()


def refused_file(path):
    try:
        with path.open('rb') as f:f.read(1)
    except PermissionError:return True
    return False


def client(base):
    data,w,wk,r,rk,sock=paths(base)
    require(os.geteuid()==pwd.getpwnam(CLIENT).pw_uid!=0,'client UID required')
    require(all(refused_file(p) for p in (w,wk,r,rk,data/'audit.db',data/'audit.key')),'private data accessible')
    try:list(data.iterdir())
    except PermissionError:pass
    else:raise AssertionError('private directory listable')
    try:sock.unlink()
    except PermissionError:pass
    else:raise AssertionError('client removed service socket')
    try:
        with (sock.parent/'client-created').open('xb'):pass
    except PermissionError:pass
    else:raise AssertionError('client can create files in socket directory')
    def rpc(op,**kw):return request(sock,op,**kw)
    answer=rpc('login',username='reader',password=PW)
    require(answer['ok'],'reader authentication failed')
    t=answer['result']
    require(rpc('clients',token=t)['result']==[{'tenant':'demo-only','revision':1}],'tenant list leaked')
    require(rpc('read',token=t,tenant='demo-only',revision=1)['result']['report']['inventory_size']==5,'authorized read failed')
    require(rpc('read',token=t,tenant='other-client',revision=1)['error']=='permission-refused','cross-tenant read accepted')
    require(rpc('add_user',token=t,username='evil',password=PW,role='analyst',tenant='other-client')['error']=='permission-refused','privilege escalation accepted')
    encoded=base64.b64encode(RAW).decode()
    args=dict(raw_b64=encoded,fmt='json',horizon=[60,180],expected_revision=1)
    require(rpc('save',token=t,tenant='demo-only',**args)['error']=='permission-refused','viewer write accepted')
    a=rpc('login',username='analyst',password=ANALYST)['result']
    require(rpc('save',token=a,tenant='other-client',**args)['error']=='permission-refused','cross-tenant write accepted')
    require(rpc('save',token=a,tenant='demo-only',**args)['result']==2,'authorized write failed')
    require(rpc('logout',token=a)['ok'],'logout failed')
    require(rpc('clients',token=a)['error']=='permission-refused','logged out token accepted')
    print('CROSS_UID_CLIENT_OK private_files=6 socket_mutation_refused=true scoped_read=true scoped_write=true escalation_refused=true',flush=True)


def verify_audit(base):
    data,*_=paths(base)
    require(os.geteuid()==pwd.getpwnam(SVC).pw_uid!=0,'service UID required')
    j=AuditJournal(data/'audit.db',load_key(data/'audit.key'))
    v=j.verify()
    require(v['valid'] and v['unresolved_intents']==0 and v['events']==22,'audit coverage mismatch')
    events=j.events()
    require(sum(e['state']=='permission-refused' for e in events)==5,'denial audit mismatch')
    require(PW not in str(events) and ANALYST not in str(events) and ADMIN not in str(events),'credential disclosure')
    print('CROSS_UID_AUDIT_OK events='+str(v['events'])+' denied=5 unresolved=0',flush=True)


def outsider(base):
    *_,sock=paths(base)
    require(os.geteuid()==pwd.getpwnam(OUTSIDER).pw_uid!=0,'outsider UID required')
    try:
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as stream:
            stream.settimeout(3)
            stream.connect(str(sock))
    except PermissionError:
        print('CROSS_UID_OUTSIDER_OK socket_access_refused=true',flush=True)
        return
    raise AssertionError('outsider socket access accepted')


def orchestrate():
    require(sys.platform.startswith('linux') and os.geteuid()==0,'disposable Linux runner root harness required')
    svc,cli,other=(pwd.getpwnam(n) for n in (SVC,CLIENT,OUTSIDER))
    require(len({svc.pw_uid,cli.pw_uid,other.pw_uid,0})==4,'UIDs must be distinct')
    require(svc.pw_gid==cli.pw_gid!=other.pw_gid,'expected group separation')
    def command(user,mode,base):
        return ['runuser','-u',user,'--',sys.executable,str(Path(__file__).resolve()),mode,str(base)]
    with tempfile.TemporaryDirectory(prefix='qp-uid-',dir='/tmp') as tmp:
        base=Path(tmp);base.chmod(0o755)
        for directory,mode in [(base/'private',0o700),(base/'rpc',0o750)]:
            directory.mkdir();os.chown(directory,svc.pw_uid,svc.pw_gid);directory.chmod(mode)
        subprocess.run(command(SVC,'provision',base),check=True,timeout=30)
        p=subprocess.Popen(command(SVC,'daemon',base))
        pidfile=base/'private'/'daemon.pid'
        try:
            deadline=time.monotonic()+15
            while not pidfile.exists():
                if p.poll() is not None or time.monotonic()>=deadline:raise RuntimeError('daemon did not start')
                time.sleep(.05)
            pid=int(pidfile.read_text(encoding='ascii'))
            status=Path('/proc')/str(pid)/'status'
            uids=next(line for line in status.read_text().splitlines() if line.startswith('Uid:')).split()[1:]
            require(all(int(uid)==svc.pw_uid for uid in uids),'daemon UID mismatch')
            sock=base/'rpc'/'api.sock'
            require(sock.stat().st_gid==cli.pw_gid and sock.stat().st_mode&0o777==0o660,'socket permissions mismatch')
            subprocess.run(command(CLIENT,'client',base),check=True,timeout=40)
            subprocess.run(command(OUTSIDER,'outsider',base),check=True,timeout=10)
            subprocess.run(command(SVC,'verify_audit',base),check=True,timeout=10)
            print(f'CROSS_UID_ACCEPTED service_uid={svc.pw_uid} client_uid={cli.pw_uid} outsider_uid={other.pw_uid}',flush=True)
        finally:
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=10)
                except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)


if __name__=='__main__':
    if len(sys.argv)==1:orchestrate()
    elif len(sys.argv)==3:
        actions={'provision':provision,'daemon':daemon,'client':client,'outsider':outsider,'verify_audit':verify_audit}
        actions[sys.argv[1]](Path(sys.argv[2]))
    else:raise SystemExit(2)
