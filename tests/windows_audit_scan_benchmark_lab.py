"""Synthetic native audit scan benchmark. No production data, no relaxed durability settings."""
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_service_audit import AuditJournal,MAX_EVENTS,ZERO

SIZES=(100,1000,10000,50000,99998)
REPEATS=5

def fixture(j,count):
    # Bulk construction isolates scan cost from per-operation fsync.
    # Every row uses the actual production audit MAC algorithm.
    stamp='2026-12-06T00:00:00+00:00'
    previous=ZERO
    rows=[]
    for seq in range(1,count+1):
        correlation=f'{(seq+1)//2:032x}'
        state='intent' if seq%2 else 'success'
        mac=j.digest(seq,stamp,correlation,'clients',state,previous)
        rows.append((seq,stamp,correlation,'clients',state,previous,mac))
        previous=mac
    with j.connection() as db:
        db.execute('BEGIN IMMEDIATE')
        db.executemany('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',rows)
        db.execute('UPDATE head SET seq=?,mac=? WHERE singleton=1',(count,previous))
    return count

def sample(fn,check):
    timings=[]
    for _ in range(REPEATS):
        start=time.perf_counter_ns()
        result=fn()
        timings.append((time.perf_counter_ns()-start)/1_000_000)
        check(result)
    return {'median_ms':round(statistics.median(timings),3),
            'max_ms':round(max(timings),3),'samples_ms':[round(t,3) for t in timings]}

def bench(root,count):
    p=root/f'audit-{count}.db'
    j=AuditJournal.create(p,os.urandom(32))
    assert fixture(j,count)==count
    def clean(v):
        assert v['valid'] and v['events']==count and v['unresolved_intents']==0
    baseline=sample(j.verify,clean)
    corr='f'*32
    seq=j.append(corr,'save-receipt-v1','intent')
    def pending(proof):
        c,b,head=proof
        assert c==corr and head[0]==seq and b==head[1].hex()
    timings=sample(j.pending_receipt,pending)
    _,_,head=j.pending_receipt()
    j.append(corr,'save-receipt-v1','success',expected_head=head)
    v=j.verify()
    assert v['valid'] and v['events']==count+2 and not v['unresolved_intents']
    print(json.dumps(dict(events=count,verify=baseline,pending_receipt=timings,
                          database_bytes=p.stat().st_size,final_events=v['events']),
                     sort_keys=True),flush=True)

def main():
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    assert SIZES[-1]+2==MAX_EVENTS
    with tempfile.TemporaryDirectory() as tmp:
        for count in SIZES:bench(Path(tmp),count)
    print('AUDIT_SCAN_BENCHMARK_ACCEPTED sizes=5 samples_per_scan=5 capacity=100000 synthetic=true',flush=True)

if __name__=='__main__':main()
