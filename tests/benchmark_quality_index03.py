"""Native SQLite workload, synthetic facts. Single DB each scale, no fleet claim."""
import argparse,json,math,os,resource,sqlite3,statistics,tempfile,time
from hashlib import sha256
from pathlib import Path
from qryptpath.offline_observation_register import encode
from qryptpath.quality_index_03 import QualityIndex,Q

def batch(start,end):
    return encode(dict(schema="qryptpath-public-certificates-1",total=end-start,rows=[
        dict(sha256=f"{i:064x}",public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")
        for i in range(start,end)]))

def stats(xs):
    return dict(median=statistics.median(xs),p95=sorted(xs)[math.ceil(len(xs)*.95)-1],n=len(xs))

def run(n,tmp):
    path=tmp/"index.db"
    with QualityIndex(path,"lab",create=True,authorized=True) as q:
        start=time.perf_counter()
        cpu0=time.process_time()
        imported=0
        for startrow in range(0,n,1000):
            imported+=q.add_source("fleet","machine",batch(startrow,min(startrow+1000,n)),tenant="lab",authorized=True)
        ingest=time.perf_counter()-start
        ingest_cpu=time.process_time()-cpu0
        assert imported==n
        q.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    with QualityIndex(path,"lab",authorized=True) as q:
        assert q.counts()["observation"]==q.counts()["provenance"]==n
        idx=[];scan=[]
        predicates="WHERE kind=? AND identity=? AND oid>? ORDER BY oid LIMIT ?"
        query=Q+predicates
        scan_query=Q.replace("FROM observation AS o ","FROM observation AS o NOT INDEXED ")+predicates.replace("oid>?","+o.oid>?")
        keys=[f"{(i*104729+123)%n:064x}" for i in range(21)]
        # Same SQLite connection, identical full row/provenance query. Order alternates.
        for i,key in enumerate(keys):
            params=("certificate",key,0,200)
            result={}
            for name,cmd,clocks in (("scan",scan_query,scan),("idx",query,idx))[::(-1 if i%2 else 1)]:
                t=time.perf_counter_ns()
                result[name]=q.db.execute(cmd,params).fetchall()
                clocks.append((time.perf_counter_ns()-t)/1000000)
            assert result["idx"]==result["scan"] and len(result["idx"])==1 and result["idx"][0][4]==key
        plans=[list(x) for x in q.db.execute("EXPLAIN QUERY PLAN "+query,params)]
        assert any("locate_observation" in x[-1] for x in plans)
        assert any("SCAN o" in x[-1] for x in q.db.execute("EXPLAIN QUERY PLAN "+scan_query,params))
        a=q.find("certificate",keys[0])[0]
        assert sha256(q.source_bytes(a["sources"][0],authorized=True)).hexdigest()==a["sources"][0]
        out=tmp/"evidence.ndjson"
        t=time.perf_counter(); c=time.process_time()
        with out.open("xb") as io:
            rows=q.export_evidence(io,authorized=True)
            io.flush(); os.fsync(io.fileno())
        ex_s=time.perf_counter()-t
        ex_cpu=time.process_time()-c
        with out.open("rb") as io:
            count=-2
            for line in io:count+=1
            assert json.loads(line)=={"complete":True,"rows":n}
        assert rows==count==n
        assert q.db.execute("PRAGMA quick_check").fetchone()==("ok",)
    return dict(rows=n,ingest_wall_s=ingest,ingest_cpu_s=ingest_cpu,index_ms=stats(idx),scan_ms=stats(scan),
                disk_db=path.stat().st_size,ndjson_bytes=out.stat().st_size,
                export_wall_s=ex_s,export_cpu_s=ex_cpu,peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                sqlite=sqlite3.sqlite_version,scope="one SQLite index, synthetic metadata under one tenant",
                reopening=True,readback_rows=count,precise_lookup=21,index_used=True)

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("records",type=int,choices=[100000,1000000])
    a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="qp03-index-",dir=Path.cwd()) as td:
        print(json.dumps(run(a.records,Path(td)),indent=2,sort_keys=True))
