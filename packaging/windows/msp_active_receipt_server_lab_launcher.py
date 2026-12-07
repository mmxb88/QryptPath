"""Frozen experimental active-journal receipt SCM server for synthetic qualification only.

No customer-data mode, no installation or default production credentials.
The administrator must provision an isolated disposable service identity,
private storage ACLs, and a distinct permitted client before invocation.
"""
import argparse,json,secrets,sys,os
from pathlib import Path
from qryptpath.msp_windows_pipe import Native,sid,pipe_path
from qryptpath.msp_active_windows_service import ActiveReceiptRuntime
from qryptpath.msp_windows_scm import NAME,run_scm
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_receipt_rpc import ReceiptBroker,ReceiptDispatcher
from qryptpath.msp_windows_rpc import encode_frame,decode_frame
from qryptpath.msp_audit_archive import create_archive,ordinary,parent_check
from qryptpath.msp_archive_admission import admit_archive
from qryptpath.msp_archive_chain import ZERO
from qryptpath.msp_audit_successor import prepare_successor
from qryptpath.msp_audit_retirement import retire_predecessor
from qryptpath.msp_audit_activation import activate_successor
from qryptpath.msp_encrypted_workspace import load_key
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_service_audit import AuditJournal

KEYS=('workspace','registry','audit','archive','catalog','next')
FILES=tuple(n+'.key' for n in KEYS)+('workspace.db','registry.db','audit.db','archive.db','successor.db','rotation.json')
from qryptpath.msp_windows_lab_credentials import bootstrap
BOOTSTRAP='bootstrap.json'

def run(name,pipe,owner,client,private):
    if not getattr(sys,'frozen',False):raise ValueError('frozen executable required')
    if not NAME.fullmatch(name):raise ValueError('lab service name required')
    pipe_path(pipe)
    if Native().current_sid()!=sid(owner) or sid(client)==owner:raise PermissionError('dedicated identity required')
    p=Path(private)
    if not p.is_absolute() or not p.is_dir() or p.is_symlink():raise ValueError('private lab directory required')
    marker=p/'SYNTHETIC-ONLY'
    if marker.is_symlink() or marker.read_bytes()!=b'QryptPath disposable lab v2':raise ValueError('explicit synthetic marker required')
    mode=p/'RECEIPT-LAB'
    if mode.is_symlink() or mode.read_bytes()!=b'QryptPath active receipt lab v1':raise ValueError('explicit receipt lab authorization required')
    fixture=Path(sys._MEIPASS)/'synthetic.json'
    def raw_for(tenant):
        r=json.loads(fixture.read_bytes());r['tenant']=tenant
        return json.dumps(r).encode()
    def prepare():
        present=[(p/f).exists() for f in FILES]
        if any((p/f).is_symlink() for f in FILES):raise ValueError('symlink refused')
        if any(present) and not all(present):raise ValueError('partial store')
        provision=p/BOOTSTRAP
        if any(present) and provision.exists():raise ValueError('bootstrap must not remain after initialization')
        if not any(present):
            admin_password,analyst_password=bootstrap(provision)
            for n in KEYS:
                with (p/(n+'.key')).open('xb') as out:out.write(secrets.token_bytes(32))
            k={n:load_key(p/(n+'.key')) for n in KEYS}
            w=ReceiptWorkspace.create(p/'workspace.db',k['workspace'])
            for t in ('alpha','beta'):w.save(t,raw_for(t),'json',[60,180],0)
            w.initialize_receipts(authorized=True)
            r=AccessRegistry.create(p/'registry.db',k['registry'],'admin',admin_password,workspace=w)
            r.add('analyst',analyst_password,'analyst','alpha')
            old=AuditJournal.create(p/'audit.db',k['audit'])
            broker=ReceiptBroker(w,r)
            try:
                reply=decode_frame(ReceiptDispatcher(broker,old).exchange(encode_frame(dict(operation='login',args=dict(username='admin',password=admin_password)))))
                if reply.get('ok') is not True:raise ValueError('initial audit login refused')
            finally:broker.close()
            proof=create_archive(p/'audit.db',p/'archive.db',k['audit'],k['archive'],authorized=True)
            stream=secrets.token_hex(32)
            archives=[(p/'archive.db',k['audit'],k['archive'])]
            entries=admit_archive([],[],archives[0],k['catalog'],stream,expected_segments=0,expected_tip=ZERO,expected_count=proof['events'],expected_head=proof['head'],authorized=True)
            anchor=dict(expected_segments=1,expected_tip=entries[-1]['tag'],successor_id=secrets.token_hex(32))
            args=(p/'audit.db',p/'successor.db',k['audit'],k['next'],entries,archives,k['catalog'],stream)
            prepare_successor(*args,authorized=True,**anchor)
            retire_predecessor(*args,authorized=True,**anchor)
            with (p/'rotation.json').open('x',encoding='utf-8') as out:
                json.dump(dict(entries=entries,stream=stream,anchor=anchor),out)
                out.flush();os.fsync(out.fileno())
            provision.unlink()
            del admin_password,analyst_password
        for f in FILES:
            parent_check(ordinary(p/f))
        k={n:load_key(p/(n+'.key')) for n in KEYS}
        w=ReceiptWorkspace(p/'workspace.db',k['workspace'])
        r=AccessRegistry(p/'registry.db',k['registry'])
        data=json.loads((p/'rotation.json').read_text(encoding='utf-8'))
        j=activate_successor(p/'audit.db',p/'successor.db',k['audit'],k['next'],data['entries'],
                [(p/'archive.db',k['audit'],k['archive'])],k['catalog'],data['stream'],authorized=True,**data['anchor'])
        original=j.append
        def crash_once(correlation,operation,state,**kwargs):
            arm=p/'CRASH-ONCE'
            if operation=='save-receipt-v1' and state=='success' and arm.exists():
                if arm.is_symlink() or arm.read_bytes()!=b'QryptPath receipt crash once':raise ValueError('invalid crash fixture')
                arm.unlink()
                os._exit(71)
            return original(correlation,operation,state,**kwargs)
        j.append=crash_once
        b=ReceiptBroker(w,r)
        try:
            runtime=ActiveReceiptRuntime(pipe,owner,client,b,j,recover=True)
        except BaseException:b.close();raise
        return runtime,w,j
    def work(resource,stop):
        runtime,w,j=resource
        runtime.run(stop)
        v=j.verify();events=j.events()
        if not v['valid'] or v['unresolved_intents']:raise ValueError('audit proof refused')
        report=dict(frozen=True,active=True,cumulative=v['cumulative_events'],events=v['events'],unresolved=v['unresolved_intents'],
                    denied=sum(e['state']=='permission-refused' for e in events),
                    recovered=sum(e['state']=='recovered-commit' for e in events),
                    alpha=len(w.history('alpha')),beta=len(w.history('beta')),gamma=len(w.history('gamma')))
        with (p/'result.tmp').open('x',encoding='utf-8') as f:json.dump(report,f)
        (p/'result.tmp').replace(p/'result.json')
    def cleanup(resource):
        if resource is not None:resource[0].close()
    return run_scm(name,prepare,work,cleanup)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--synthetic-only',action='store_true',required=True)
    p.add_argument('--service',required=True);p.add_argument('--pipe',required=True)
    p.add_argument('--owner-sid',required=True);p.add_argument('--client-sid',required=True)
    p.add_argument('--private',required=True)
    a=p.parse_args()
    return run(a.service,a.pipe,a.owner_sid,a.client_sid,a.private)
if __name__=='__main__':raise SystemExit(main())
