"""Frozen Alpha 5.1 synthetic-only SCM launcher; no provisioning at startup."""
import argparse,json,sys
from pathlib import Path
from qryptpath.msp_windows_scm import NAME,run_scm
from qryptpath.msp_windows_pipe import Native,sid,pipe_path
from qryptpath.msp_alpha5_startup import pilot_runtime
from qryptpath.msp_alpha5_lab_profile import profile

def run(name,pipe,owner,client,private):
    if not getattr(sys,'frozen',False) or not NAME.fullmatch(name):
        raise ValueError('frozen synthetic service required')
    pipe_path(pipe)
    if Native().current_sid()!=sid(owner) or sid(client)==owner:
        raise PermissionError('dedicated identity required')
    p=Path(private)
    def prepare():
        return pilot_runtime(pipe,owner,client,**profile(p))
    def work(runtime,stop):
        runtime.run(stop)
        j=runtime.dispatcher.audit
        v=j.verify()
        if v['unresolved_intents']:raise ValueError('unresolved audit')
        report=dict(frozen=True,active=True,cumulative=v['cumulative_events'],events=v['events'],
                    denied=sum(e['state']=='permission-refused' for e in j.events()),
                    unresolved=v['unresolved_intents'])
        with (p/'result.tmp').open('x',encoding='utf-8') as f:json.dump(report,f)
        (p/'result.tmp').replace(p/'result.json')
    def cleanup(runtime):
        if runtime is not None:runtime.close()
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
