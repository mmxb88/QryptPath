"""Frozen experimental receipt-enabled SCM server for synthetic qualification only.

No customer-data mode, no installation or default production credentials.
The administrator must provision an isolated disposable service identity,
private storage ACLs, and a distinct permitted client before invocation.
"""
import argparse,json,secrets,sys,os
from pathlib import Path
from qryptpath.msp_windows_pipe import Native,sid,pipe_path
from qryptpath.msp_windows_service import Runtime
from qryptpath.msp_windows_scm import NAME,run_scm
from qryptpath.msp_access import AccessRegistry
from qryptpath.msp_receipt_rpc import ReceiptBroker,reconcile_committed
from qryptpath.msp_save_receipts import ReceiptWorkspace
from qryptpath.msp_service_audit import AuditJournal

FILES=('workspace.db','registry.db','audit.db','workspace.key','registry.key','audit.key')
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
    if mode.is_symlink() or mode.read_bytes()!=b'QryptPath receipt lab v1':raise ValueError('explicit receipt lab authorization required')
    fixture=Path(sys._MEIPASS)/'synthetic.json'
    class LabAudit(AuditJournal):
        def append(self,correlation,operation,state,**kwargs):
            arm=p/'CRASH-ONCE'
            if operation=='save-receipt-v1' and state=='success' and arm.exists():
                if arm.is_symlink() or arm.read_bytes()!=b'QryptPath receipt crash once':raise ValueError('invalid crash fixture')
                arm.unlink()
                os._exit(71)  # only separate synthetic laboratory executable
            return super().append(correlation,operation,state,**kwargs)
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
            for f in ('workspace.key','registry.key','audit.key'):
                with (p/f).open('xb') as out:out.write(secrets.token_bytes(32))
            w=ReceiptWorkspace.create(p/'workspace.db',(p/'workspace.key').read_bytes())
            for t in ('alpha','beta'):w.save(t,raw_for(t),'json',[60,180],0)
            w.initialize_receipts(authorized=True)
            r=AccessRegistry.create(p/'registry.db',(p/'registry.key').read_bytes(),'admin',admin_password,workspace=w)
            r.add('analyst',analyst_password,'analyst','alpha')
            j=LabAudit.create(p/'audit.db',(p/'audit.key').read_bytes())
            if not j.verify()['valid']:raise ValueError('initial audit invalid')
            provision.unlink()
            del admin_password,analyst_password
        else:
            w=ReceiptWorkspace(p/'workspace.db',(p/'workspace.key').read_bytes())
            r=AccessRegistry(p/'registry.db',(p/'registry.key').read_bytes())
            j=LabAudit(p/'audit.db',(p/'audit.key').read_bytes())
        b=ReceiptBroker(w,r)
        try:
            v=j.verify()
            if not v['valid']:raise ValueError('audit verification failed')
            if v['unresolved_intents']:reconcile_committed(b,j,authorized=True)
            runtime=Runtime(pipe,owner,client,b,j,receipt_mode=True)
        except BaseException:b.close();raise
        return runtime,w,j
    def work(resource,stop):
        runtime,w,j=resource
        runtime.run(stop)
        v=j.verify();events=j.events()
        if not v['valid'] or v['unresolved_intents']:raise ValueError('audit proof refused')
        report=dict(frozen=True,events=v['events'],unresolved=v['unresolved_intents'],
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
