"""Synthetic QryptPath register/export benchmark. No network or usage inference."""
import argparse
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import platform
import resource
import statistics
import subprocess
import sys
import tempfile
import time

from qryptpath.offline_observation_register import ObservationRegister, encode, MAX_ROWS
from qryptpath.offline_cbom import export_cbom

CHUNK=1000
SIZES=(1000,10000,100000)
TENANT='quality02-fixture'
OID='1.2.840.113549.1.1.1'
SIG='1.2.840.113549.1.1.11'

def source(start, count):
    expected={sha256(f'synthetic-quality02-{i}'.encode()).hexdigest() for i in range(start,start+count)}
    return encode(dict(schema='qryptpath-public-certificates-1', total=count,
        rows=[dict(sha256=fp, public_key_oid=OID, signature_oid=SIG) for fp in sorted(expected)])), expected

def work(root, total):
    # One register at a time, one output file per shard in this run.
    assert MAX_ROWS==10_000
    start_wall=time.perf_counter()
    start_cpu=time.process_time()
    verified=fp=miss=0
    shard_sizes=[]
    input_bytes=logical=allocated=0
    check_wall=0.0
    i=0
    for offset in range(0,total,MAX_ROWS):
        shard_size=min(MAX_ROWS,total-offset)
        shard_sizes.append(shard_size)
        r=ObservationRegister(TENANT)
        expected=set()
        for split in range(0,shard_size,CHUNK):
            raw, points=source(offset+split,min(CHUNK,shard_size-split))
            input_bytes+=len(raw)
            expected|=points
            assert r.add('fixture-machine',raw,authorized=True)
        out=root/f'cbom-{i}.json'
        export_cbom(r,out,plaintext_confirmed=True)
        stat=out.stat()
        logical+=stat.st_size
        allocated+=stat.st_blocks*512
        checking=time.perf_counter()
        bom=json.loads(out.read_bytes())
        assert bom['specVersion']=='1.6'
        keys=[c['bom-ref'] for c in bom['components']]
        assert len(set(keys))==len(keys)
        props={a['name']:a['value'] for a in bom['metadata']['properties']}
        assert props['qryptpath:evidence-verified']=='false'
        assert props['qryptpath:migration-authorized']=='false'
        assert props['qryptpath:tenant']==TENANT
        ct=[]
        keyset=set(keys)
        for c in bom['components']:
            cp=c.get('cryptoProperties',{}).get('certificateProperties')
            if cp:
                assert cp['signatureAlgorithmRef'] in keyset
                assert c['hashes'][0]['alg']=='SHA-256'
                ct.append(c['hashes'][0]['content'])
        assert len(ct)==len(set(ct))==len(expected)
        actual=set(ct)
        verified+=len(expected & actual); fp+=len(actual-expected); miss+=len(expected-actual)
        assert actual==expected
        check_wall+=time.perf_counter()-checking
        i+=1
    return dict(rows=total, shard_sizes=shard_sizes, verified=verified, extra=fp, missing=miss,
                input_bytes=input_bytes, cbom_logical_bytes=logical, cbom_allocated_bytes=allocated,
                time_seconds=time.perf_counter()-start_wall,cpu_seconds=time.process_time()-start_cpu,
                correctness_check_wall_seconds=check_wall,
                process_peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)

def limits():
    r=ObservationRegister(TENANT)
    for start in range(0,MAX_ROWS,CHUNK):
        assert r.add('fixture-machine',source(start,CHUNK)[0],authorized=True)
    before=sha256(r.serialize()).hexdigest()
    try:
        r.add('fixture-machine',source(MAX_ROWS,1)[0],authorized=True)
    except ValueError as e:
        assert str(e)=='register row limit'
    else:
        raise AssertionError('oversize accepted')
    assert before==sha256(r.serialize()).hexdigest()
    assert len(r.snapshot()['rows'])==MAX_ROWS
    return dict(single_register_rows_accepted=MAX_ROWS,single_register_next_row='refused',state_unchanged=True)

def stats(xs):
    return dict(median=statistics.median(xs),p95_nearest_rank=sorted(xs)[math.ceil(.95*len(xs))-1],minimum=min(xs),maximum=max(xs))

def summarize(samples):
    return {name:stats([i[name] for i in samples]) for name in
        ('time_seconds','cpu_seconds','process_peak_rss_kib','correctness_check_wall_seconds','cbom_logical_bytes','cbom_allocated_bytes')}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--samples',type=int,default=12)
    p.add_argument('--temp-root',type=Path,required=True)
    p.add_argument('--worker',type=int,choices=SIZES)
    p.add_argument('--soak-seconds',type=int,default=45)
    a=p.parse_args()
    if a.worker:
        with tempfile.TemporaryDirectory(prefix='quality02-synthetic-',dir=a.temp_root) as td:
            print(json.dumps(work(Path(td),a.worker),sort_keys=True))
        return
    assert 1<=a.samples<=30
    assert 0<=a.soak_seconds<=180
    results={}
    for n in SIZES:
        samples=[]
        for i in range(a.samples):
            r=subprocess.run([sys.executable,__file__,'--temp-root',str(a.temp_root),'--worker',str(n)],
                capture_output=True,text=True,check=True)
            samples.append(json.loads(r.stdout))
            print(f'{n}: {i+1}/{a.samples} {samples[-1]["time_seconds"]:.3f}s',file=sys.stderr,flush=True)
        results[str(n)]=dict(samples=samples,metrics=summarize(samples))
    soak=[]
    start=time.monotonic()
    # Short continuity exercise in one process; fresh registers each iteration, not day-long uptime.
    while time.monotonic()-start<a.soak_seconds:
        with tempfile.TemporaryDirectory(prefix='quality02-soak-',dir=a.temp_root) as td:
            soak.append(work(Path(td),1000))
    print(json.dumps(dict(
        applicability='synthetic reported certificate metadata; no native collection or validated chain',
        method='Sequential fresh subprocess per sample; measured from deterministic fixture construction to CBOM export and full readback. Nearest-rank p95, not a fleet SLA. Filesystem block accounting, not physical I/O. Temporary outputs deleted.',
        runtime=dict(python=sys.version.split()[0], platform=platform.platform(), cpus=len(os.sched_getaffinity(0))),
        limits=limits(), results=results, soak=dict(duration_seconds=time.monotonic()-start,
        completed=len(soak), verified=sum(x['verified'] for x in soak),
        first_peak_rss_kib=soak[0]['process_peak_rss_kib'] if soak else None,
        final_peak_rss_kib=soak[-1]['process_peak_rss_kib'] if soak else None,
        metrics=summarize(soak) if soak else None)),indent=2,sort_keys=True))
if __name__=='__main__':
    main()
