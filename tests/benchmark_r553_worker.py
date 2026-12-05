"""R5.53 paired benchmark worker, run in one exact checkout per process.

Synthetic workload, fresh witnessed SQLCipher portfolio, no network or IPC.
Output only aggregates and invariant counts; never export credentials or keys.
"""
import json
import resource
import statistics
import time
from pathlib import Path

from sqlcipher3 import dbapi2
from sqlcipher_anchored_portfolio_lab import MutationLab
from sqlcipher_root_replay_lab import LaboratoryWitness
from qryptpath.msp_root_replay_witness import WitnessedMutationAnchor, enroll_fresh
from qryptpath.msp_anchored_portfolio import AnchoredPortfolio
from test_msp_portfolio import document


def run():
    f = MutationLab('test_write_read_and_reopen')
    try:
        f.setUp()
        backend = LaboratoryWitness(f.root.parent/'witness.db', create=True)
        scope = enroll_fresh(f.anchor, backend)
        anchor = WitnessedMutationAnchor(f.root, f.identity, f.client, f.key,
                                         witness=backend)
        p = AnchoredPortfolio(f.f.path, f.f.a, f.f.s, f.f.clock,
                              anchor=anchor, context=f.context)
        db = dbapi2.connect(':memory:')
        try:
            version = db.execute('PRAGMA cipher_version').fetchone()[0]
        finally:
            db.close()
        if not version.startswith('4.20.0'):
            raise RuntimeError('unexpected SQLCipher version')
        times = {name:[] for name in ('read','put','assess')}
        start = time.process_time_ns()
        for i in range(30):
            ops = (
                ('read', lambda: p.read(f.f.token,'a')),
                ('put', lambda: p.put(f.f.token,'a',document('a'),i+1)),
                ('assess', lambda: p.assess(f.f.token,'a',[60,120])),
            )
            for name, op in ops:
                t = time.perf_counter_ns()
                result = op()
                times[name].append((time.perf_counter_ns()-t)/1e6)
                if name == 'put' and result != i+2:
                    raise RuntimeError('revision mismatch')
                if name == 'read' and result['revision'] != i+1:
                    raise RuntimeError('read mismatch')
        cpu = (time.process_time_ns()-start)/1e6
        cp = f.f.checkpoint()
        with anchor.guard(f.context,cp):
            pass
        if anchor.read()[0] != 90 or backend.read(scope)[0] != 180:
            raise RuntimeError('unexpected anchor transitions')
        if cp['sequence'] != f.old['sequence']+90:
            raise RuntimeError('unexpected audit count')
        return dict(version=version, operations=90,
            medians_ms={k:statistics.median(v) for k,v in times.items()},
            cpu_ms=cpu, peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            storage_bytes=sum(Path(x).stat().st_size for x in
                (f.f.path,f.root,backend.path)),
            audit_delta=90, root_generation=90, witness_counter=180)
    finally:
        f.doCleanups()


if __name__ == '__main__':
    print(json.dumps(run(),sort_keys=True))
