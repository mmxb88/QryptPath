"""One-hour synthetic mixed SQLCipher endurance, isolated native runner only."""
import argparse,json,secrets,tempfile,threading,time,resource,statistics
from hashlib import sha256
from pathlib import Path
from quality05_grouped_bench import fixture_actions
from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex
from mixed_index_04 import fp,STAMP

def main(root,duration):
    with tempfile.TemporaryDirectory(dir=root,prefix="qp05-endurance-") as td:
        db=Path(td)/"mixed.qpi"
        key=secrets.token_bytes(32)
        # The previously qualified workload's tenant is passed in from its fixture.
        from mixed_index_04 import TENANT
        def connect(create=False):
            return EncryptedQualityIndex(db,TENANT,create=create,key=key,authorized=True)
        failures=[]; read_ms=[]; write_ms=[]
        stop=threading.Event()
        start=time.monotonic(); cpu=time.process_time()
        def read():
            try:
                with connect() as ix:
                    while not stop.is_set():
                        t=time.perf_counter_ns()
                        rows=ix.related_certificate(fp(0,0))
                        if len(rows)!=4:raise AssertionError("linked evidence changed")
                        if not ix.certificate_decisions(fp(0,0),as_of=STAMP)["decisions"]:
                            raise AssertionError("missing decision")
                        read_ms.append((time.perf_counter_ns()-t)/1e6)
                        stop.wait(.5)
            except BaseException as e:
                failures.append(type(e).__name__+":"+str(e));stop.set()
        with connect(True) as ix:
            assert sum(ix.add_validated_batch(fixture_actions(0,True),authorized=True))==1000
        t=threading.Thread(target=read,daemon=True);t.start()
        groups=1
        try:
            with connect() as ix:
                while time.monotonic()-start<duration and not stop.is_set():
                    then=time.perf_counter_ns()
                    n=sum(ix.add_validated_batch(fixture_actions(groups,groups%20==0),authorized=True))
                    if n!=1000:raise AssertionError("batch row loss")
                    write_ms.append((time.perf_counter_ns()-then)/1e6)
                    groups+=1
                    if groups%10==0:
                        print(json.dumps(dict(elapsed_s=round(time.monotonic()-start,3),groups=groups,
                              reads=len(read_ms),db_bytes=db.stat().st_size)),flush=True)
                    stop.wait(max(0,min(30,duration-(time.monotonic()-start))))
        finally:
            stop.set();t.join(timeout=10)
        if t.is_alive() or failures:raise RuntimeError("concurrent reader failed: "+str(failures))
        with connect() as ix:
            expected=groups*1000
            counts=ix.counts()
            assert counts["observation"]==expected
            assert counts["provenance"]==expected+300*((groups+19)//20)
            rows=ix.related_certificate(fp(groups-1,0))
            assert len(rows)==4
            for d in {d for r in rows for d in r["sources"]}:
                assert sha256(ix.source_bytes(d,authorized=True)).hexdigest()==d
            ix.verify_integrity()
            cipher=ix.cipher_version
        def stat(a):
            a=sorted(a)
            return dict(n=len(a),median_ms=statistics.median(a),p95_ms=a[(len(a)*95+99)//100-1])
        print(json.dumps(dict(complete=True,elapsed_s=time.monotonic()-start,cpu_s=time.process_time()-cpu,
              rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,cipher=cipher,counts=counts,
              reader=stat(read_ms),writer=stat(write_ms),db_bytes=db.stat().st_size,synthetic=True),sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--tmp-root",type=Path,required=True);p.add_argument("--seconds",type=int,choices=[60,3600],default=3600)
    a=p.parse_args();main(a.tmp_root,a.seconds)
