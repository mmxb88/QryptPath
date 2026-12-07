"""Benchmark full active audit verification and actual durable appends.

Synthetic bulk rows are authenticated with the current active journal MAC.
Only append/pending/verify/reopen are timed, never fixture construction.
No relaxed durability, mocks, customer data or throughput extrapolation.
"""
import hashlib
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_service_audit import AuditJournal,MAX_EVENTS
from qryptpath.msp_audit_archive import create_archive
from qryptpath.msp_archive_chain import ZERO
from qryptpath.msp_archive_admission import admit_archive
from qryptpath.msp_audit_successor import prepare_successor
from qryptpath.msp_audit_retirement import retire_predecessor
from qryptpath.msp_audit_activation import activate_successor
from windows_audit_scan_benchmark_lab import fixture

SIZES=(100,1000,10000,50000,99998)
REPEATS=5

def measure(samples,fn):
    start=time.perf_counter_ns()
    result=fn()
    samples.append((time.perf_counter_ns()-start)/1_000_000)
    return result

def stats(samples):
    return dict(samples_ms=[round(v,3) for v in samples],
                median_ms=round(statistics.median(samples),3),max_ms=round(max(samples),3))

def active_fixture(j,count):
    previous=j._seed
    stamp='2026-12-06T00:00:00+00:00'
    rows=[]
    for seq in range(1,count+1):
        corr=f'{(seq+1)//2:032x}'
        state='intent' if seq%2 else 'success'
        mac=j.digest(seq,stamp,corr,'clients',state,previous)
        rows.append((seq,stamp,corr,'clients',state,previous,mac))
        previous=mac
    with j.connection() as db:
        db.execute('BEGIN IMMEDIATE')
        assert db.execute('SELECT COUNT(*) FROM audit').fetchone()==(0,)
        db.executemany('INSERT INTO audit VALUES(?,?,?,?,?,?,?)',rows)
        db.execute('UPDATE head SET seq=?,mac=? WHERE singleton=1',(count,previous))
    return previous.hex()

def bench(root,count):
    # Five real write pairs, ending at count+2. At the capacity boundary
    # use independent candidates rather than reset or truncate any history.
    totals={n:[] for n in ('verify','intent_commit','pending_receipt','terminal_commit','reopen')}
    sizes=[]
    for repetition in range(REPEATS):
        p=root/f'{count}-{repetition}'
        p.mkdir()
        src,arc,dst=(p/f'{n}.db' for n in ('source','archive','active'))
        sk,ak,ck,nk=(os.urandom(32) for _ in range(4))
        old=AuditJournal.create(src,sk)
        fixture(old,100)
        proof=create_archive(src,arc,sk,ak,authorized=True)
        archives=[(arc,sk,ak)]
        stream=os.urandom(32).hex()
        entries=admit_archive([],[],archives[0],ck,stream,expected_segments=0,
                              expected_tip=ZERO,expected_count=proof['events'],
                              expected_head=proof['head'],authorized=True)
        anchor=dict(expected_segments=1,expected_tip=entries[-1]['tag'],successor_id=os.urandom(32).hex())
        args=(src,dst,sk,nk,entries,archives,ck,stream)
        prepare_successor(*args,authorized=True,**anchor)
        retire_predecessor(*args,authorized=True,**anchor)
        def reopen():
            return activate_successor(*args,authorized=True,**anchor)
        j=reopen()
        archived=[hashlib.sha256(x.read_bytes()).digest() for x in (src,arc)]
        head=active_fixture(j,count)
        baseline=measure(totals['verify'],j.verify)
        assert baseline['events']==count and baseline['head']==head
        assert baseline['cumulative_events']==100+count and baseline['unresolved_intents']==0
        corr='f'*32
        seq=measure(totals['intent_commit'],lambda:j.append(corr,'save-receipt-v1','intent'))
        assert seq==count+1
        c,b,h=measure(totals['pending_receipt'],j.pending_receipt)
        assert c==corr and h[0]==seq and b==h[1].hex()
        seq=measure(totals['terminal_commit'],lambda:j.append(corr,'save-receipt-v1','success',expected_head=h))
        assert seq==count+2
        j=measure(totals['reopen'],reopen)
        final=j.verify()
        assert final['events']==count+2 and final['cumulative_events']==count+102 and final['unresolved_intents']==0
        if count+2==MAX_EVENTS:
            try:j.append('e'*32,'clients','intent')
            except ValueError:pass
            else:raise AssertionError('full journal accepted intent')
            assert j.verify()==final
        assert archived==[hashlib.sha256(x.read_bytes()).digest() for x in (src,arc)]
        sizes.append(dst.stat().st_size)
    print('ACTIVE_BENCH '+json.dumps(dict(events=count,final_events=count+2,database_bytes=sizes,
          timings={n:stats(v) for n,v in totals.items()}),sort_keys=True),flush=True)

def main():
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    assert SIZES[-1]+2==MAX_EVENTS
    with tempfile.TemporaryDirectory() as tmp:
        for count in SIZES:bench(Path(tmp),count)
    print('ACTIVE_AUDIT_BENCHMARK_ACCEPTED sizes=5 candidates=25 measurements=125 durable_write_pairs=25 capacity=100000 cleanup=true',flush=True)

if __name__=='__main__':main()
