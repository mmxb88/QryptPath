"""Reproducible paired synthetic sealed-portfolio benchmark (Linux only)."""
import json
import math
import os
import platform
import resource
import secrets
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPEATS = 5
REVISIONS = 32

def percentile(values, q):
    ordered = sorted(values)
    return ordered[math.ceil(q * len(ordered)) - 1]

def child(mode):
    from qryptpath.msp_sealed import SealedPortfolio
    from qryptpath.msp_portfolio_encrypted import EncryptedPortfolio
    from test_msp_portfolio import document
    if mode not in ('plain','cipher'):
        raise ValueError('invalid mode')
    a,s = secrets.token_bytes(32),secrets.token_bytes(32)
    clock = lambda: 10**12
    lat = {k:[] for k in ('provision','login','put','read','assess','reopen')}
    def measured(kind, fn):
        start = time.perf_counter_ns()
        result = fn()
        lat[kind].append((time.perf_counter_ns()-start)/1e6)
        return result
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'portfolio.db'
        cpu=time.process_time_ns()
        wall=time.perf_counter_ns()
        cls = EncryptedPortfolio if mode=='cipher' else SealedPortfolio
        args = (a,s,clock) if mode=='cipher' else (a,clock)
        p,keys,admin=measured('provision',lambda: cls.initialize(path,[('a','a','editor'),('b','b','viewer')],*args))
        token=measured('login',lambda:p.login(keys['a']))
        for i in range(REVISIONS):
            doc=document('a','RSA' if i%2==0 else 'ML-DSA-65')
            assert measured('put',lambda:p.put(token,'a',doc,i))==i+1
            assert measured('read',lambda:p.read(token,'a'))['document']==doc
        for i in range(4):
            assert measured('assess',lambda:p.assess(token,'a',[60,120]))['revision']==REVISIONS
        p=measured('reopen',lambda:cls(path,*args))
        assert p.read(token,'a')['revision']==REVISIONS
        try:
            p.read(token,'b')
        except PermissionError:
            pass
        else:
            raise AssertionError('tenant isolation lost')
        cp=p.checkpoint(admin)
        assert cp[1]==71
        wall_ms=(time.perf_counter_ns()-wall)/1e6
        cpu_ms=(time.process_time_ns()-cpu)/1e6
        raw=path.read_bytes()
        assert (raw[:16]!=b'SQLite format 3\x00')==(mode=='cipher')
        assert (b'"algorithm":"RSA"' in raw)==(mode=='plain')
        return dict(mode=mode,wall_ms=wall_ms,cpu_ms=cpu_ms,
                    peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    file_bytes=len(raw),audit_events=cp[1],
                    latencies_ms=lat)

def run():
    assert sys.platform=='linux'
    import sqlite3
    from sqlcipher3 import dbapi2
    db=dbapi2.connect(':memory:')
    try: version=db.execute('PRAGMA cipher_version').fetchone()[0]
    finally: db.close()
    records={'plain':[],'cipher':[]}
    def launch(mode):
        p=subprocess.run([sys.executable,__file__,'--child',mode],
            check=True,capture_output=True,text=True,timeout=30)
        return json.loads(p.stdout)
    # One unmeasured warmup per backend; alternate run order.
    for mode in records: launch(mode)
    for i in range(REPEATS):
        for mode in (('plain','cipher') if i%2==0 else ('cipher','plain')):
            records[mode].append(launch(mode))
    summary={}
    for mode, rows in records.items():
        summary[mode]={k:statistics.median(r[k] for r in rows)
                       for k in ('wall_ms','cpu_ms','peak_rss_kib','file_bytes')}
        summary[mode]['operations']={}
        for kind in rows[0]['latencies_ms']:
            values=[v for r in rows for v in r['latencies_ms'][kind]]
            summary[mode]['operations'][kind]=dict(n=len(values),p50_ms=statistics.median(values),p95_ms=percentile(values,.95))
    print('BENCHMARK_JSON '+json.dumps(dict(python=platform.python_version(),
        sqlite=sqlite3.sqlite_version,sqlcipher=version,platform=platform.platform(),
        cpu_count=os.cpu_count(),repeats=REPEATS,revisions=REVISIONS,
        summary=summary,records=records),sort_keys=True),flush=True)

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--child':
        print(json.dumps(child(sys.argv[2])))
    elif len(sys.argv)==1:
        run()
    else:
        raise SystemExit('usage: sqlcipher_benchmark.py')
