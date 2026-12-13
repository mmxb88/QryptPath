"""Short local continuity test, not long-duration or production qualification."""
import argparse,json,resource,tempfile,time
from pathlib import Path
from benchmark_quality_index03 import batch
from qryptpath.quality_index_03 import QualityIndex

p=argparse.ArgumentParser()
p.add_argument("--seconds",type=int,default=75)
args=p.parse_args()
if not 5<=args.seconds<=3600:raise ValueError("bounded local duration required")
with tempfile.TemporaryDirectory(prefix="quality-index-soak-",dir=Path.cwd()) as td:
    db=Path(td)/"soak.db"
    start=time.monotonic()
    cpu=time.process_time()
    reads=reopen=i=0
    while time.monotonic()-start<args.seconds:
        with QualityIndex(db,"scope",create=i==0,authorized=True) as q:
            if i:reopen+=1
            for j in range(20):
                q.add_source("f","m",batch(i*20,i*20+20),tenant="scope",authorized=True)
                assert q.find("certificate",f"{i*20+19:064x}")[0]["identity"]==f"{i*20+19:064x}"
                reads+=1
                time.sleep(.2)
                if time.monotonic()-start>=args.seconds:
                    break
            i+=1
    with QualityIndex(db,"scope",authorized=True) as q:
        assert q.db.execute("PRAGMA integrity_check").fetchone()==("ok",)
        assert q.counts()["observation"]==i*20
    print(json.dumps(dict(seconds=time.monotonic()-start,cpu_s=time.process_time()-cpu,
           read_checks=reads,reopen_cycles=reopen+1,records=i*20,integrity="ok",
           peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,synthetic=True),indent=2))
