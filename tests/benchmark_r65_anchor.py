"""R6.5 paired synthetic authority benchmark. No production or WAN claims."""
import argparse
import hashlib
import json
from pathlib import Path
import resource
import ssl
import statistics
import tempfile
import time

import test_remote_authority_anchor as tls_lab
from qryptpath.msp_authority_state_anchor import AuthorityAnchor, AnchoredWitnessStore, fresh_commitment
from qryptpath.msp_witness_authority_ipc import WitnessStore

I='9'*64
N=20


class LocalAnchor(AuthorityAnchor):
    def __init__(self,store):
        self.store=store
    def read(self,identity):
        return self.store.read(identity)
    def advance(self,identity,expected,digest):
        return self.store.advance(identity,expected,digest)


def require(condition):
    if not condition:
        raise RuntimeError('benchmark invariant failed')


def run(mode,count):
    with tempfile.TemporaryDirectory() as temp:
        base=Path(temp)
        local_dir=base/'local'; local_dir.mkdir(mode=0o700)
        remote_dir=base/'anchor'; remote_dir.mkdir(mode=0o700)
        scopes={format(i+1,'064x'):'a'*64 for i in range(count)}
        store=WitnessStore.provision(local_dir/'state.db',b'L'*32,scopes)
        remote=None
        f=None
        try:
            if mode=='plain':
                service=store
            else:
                initial=fresh_commitment(store,I)
                remote=WitnessStore.provision(remote_dir/'anchor.db',b'R'*32,{I:initial[1]})
                if mode=='local':
                    service=AnchoredWitnessStore(store,I,anchor=LocalAnchor(remote))
                else:
                    tls_lab.RemoteLab.setUpClass()
                    f=tls_lab.RemoteLab('test_tls_read_and_exact_cas')
                    f.setUp()
                    f.server=f.make_server(remote)
                    # 1 initial admission, then one read + three requests per
                    # advance, and one final read per scope for verification.
                    c=f.client()
                    service=None
            timings={'read':[],'advance':[]}
            def workload(service):
                expected={s:(0,d) for s,d in scopes.items()}
                cpu_start=time.process_time_ns()
                wall_start=time.perf_counter_ns()
                for i in range(N):
                    scope=list(scopes)[i%count]
                    t=time.perf_counter_ns()
                    result=service.read(scope)
                    timings['read'].append((time.perf_counter_ns()-t)/1e6)
                    require(result==expected[scope])
                    digest=hashlib.sha256(('fictional-state-'+str(i)).encode()).hexdigest()
                    t=time.perf_counter_ns()
                    result=service.advance(scope,expected[scope],digest)
                    timings['advance'].append((time.perf_counter_ns()-t)/1e6)
                    expected[scope]=(expected[scope][0]+1,digest)
                    require(result==expected[scope])
                cpu=(time.process_time_ns()-cpu_start)/1e6
                wall=(time.perf_counter_ns()-wall_start)/1e6
                for s,result in expected.items():
                    require(service.read(s)==result)
                require(sum(store.read(s)[0] for s in scopes)==N)
                if remote is not None:
                    require(remote.read(I)[0]==N)
                return cpu,wall
            if f is not None:
                with f.serve(1+4*N+count,[True]*(1+4*N+count)):
                    service=AnchoredWitnessStore(store,I,anchor=c)
                    cpu,wall=workload(service)
            else:
                cpu,wall=workload(service)
            def stats(v):
                ordered=sorted(v)
                return dict(median=statistics.median(v),p95=ordered[(95*len(v)+99)//100-1])
            return dict(mode=mode,scopes=count,operations=2*N,commits=N,
                        latency_ms={k:stats(v) for k,v in timings.items()},
                        cpu_ms=cpu,wall_ms=wall,
                        peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                        storage_bytes=store.path.stat().st_size+(remote.path.stat().st_size if remote else 0),
                        tls_requests_timed=4*N if mode=='tls' else 0,
                        python_tls=ssl.OPENSSL_VERSION)
        finally:
            if f is not None:
                f.doCleanups()
                tls_lab.RemoteLab.doClassCleanups()


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('mode',choices=('plain','local','tls'))
    parser.add_argument('scopes',type=int,choices=(2,64))
    args=parser.parse_args()
    print(json.dumps(run(args.mode,args.scopes),sort_keys=True))
