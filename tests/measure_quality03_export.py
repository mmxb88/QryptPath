"""Measure lossless gzip transport for the NDJSON evidence annex, not CBOM compression."""
import gzip,hashlib,json,os,tempfile,time
from pathlib import Path
from benchmark_quality_index03 import batch
from qryptpath.quality_index_03 import QualityIndex

def digest(stream):
    return hashlib.file_digest(stream,"sha256").hexdigest()

def write(q,path,compress):
    t=time.perf_counter()
    c=time.process_time()
    with path.open("xb") as f:
        if compress:
            with gzip.GzipFile(fileobj=f,mode="wb",compresslevel=3,filename="",mtime=0) as z:
                assert q.export_evidence(z,authorized=True)==100000
        else:
            assert q.export_evidence(f,authorized=True)==100000
        f.flush();os.fsync(f.fileno())
    return dict(bytes=path.stat().st_size,seconds=time.perf_counter()-t,cpu_seconds=time.process_time()-c)

with tempfile.TemporaryDirectory(prefix="qp03-compress-",dir=Path.cwd()) as folder:
    d=Path(folder)
    with QualityIndex(d/"one.db","lab",create=True,authorized=True) as q:
        for i in range(0,100000,1000):
            q.add_source("fleet","machine",batch(i,i+1000),tenant="lab",authorized=True)
        a,b=d/"evidence.ndjson",d/"evidence.ndjson.gz"
        original=write(q,a,False)
        packed=write(q,b,True)
        with a.open("rb") as before,gzip.open(b,"rb") as after:
            assert digest(before)==digest(after)
        print(json.dumps(dict(raw=original,gzip=packed,reduction_pct=(1-packed["bytes"]/original["bytes"])*100,
                              exact_round_trip=True,rows=100000,format="NDJSON evidence annex (not CBOM)"),indent=2))
