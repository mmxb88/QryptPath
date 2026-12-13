"""Matched synthetic workload; compare SQLCipher FULL per-source vs grouped commit."""
import argparse,json,secrets,tempfile
from pathlib import Path
from mixed_index_04 import ingest,run
from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex
from qryptpath.offline_observation_register import normalize

def fixture_actions(group,overlap):
    class FixtureCollector:
        def __init__(self):
            self.ops=[]
            self.seen=set()
        def add_source(self,fleet,machine,raw,*,tenant,authorized):
            self.ops.append(("source",fleet,machine,(raw,tenant)))
            code=(fleet,machine,raw.strip())
            if code in self.seen:return 0
            self.seen.add(code)
            return len(normalize(raw))
        def add_tls_capture(self,fleet,machine,raw,*,as_of,authorized):
            self.ops.append(("tls",fleet,machine,(raw,as_of)))
            return 1
        def add_ssh_batch(self,fleet,machine,raw,*,as_of,authorized):
            self.ops.append(("ssh",fleet,machine,(raw,as_of)))
            return len(json.loads(raw))
    b=FixtureCollector()
    if ingest(b,group,overlap=overlap)!=1000:
        raise AssertionError("expected synthetic mix")
    return b.ops

def compare(rows,root):
    import mixed_index_04 as driver
    import time,statistics
    key=secrets.token_bytes(32)
    def factory(path,tenant,*,create=False,authorized=False):
        return EncryptedQualityIndex(path,tenant,key=key,create=create,authorized=authorized)
    # The identical materials are prepared independently of either timed write path.
    material=[fixture_actions(i,i%20==0) for i in range(rows//1000)]
    def write(index,g,overlap=False):
        out=[]
        for kind,fleet,machine,(raw,scope) in material[g]:
            if kind=="source":
                out.append(index.add_source(fleet,machine,raw,tenant=scope,authorized=True))
            elif kind=="tls":
                out.append(index.add_tls_capture(fleet,machine,raw,as_of=scope,authorized=True))
            else:
                out.append(index.add_ssh_batch(fleet,machine,raw,as_of=scope,authorized=True))
        return sum(out)
    def batch(index,g,overlap=False):
        return sum(index.add_validated_batch(material[g],authorized=True))
    original=driver.ingest
    reports=[]
    # Alternate the order to reduce systematic warm-cache placement.
    for order in (("individual","batch"),("batch","individual")):
        for tag in order:
            with tempfile.TemporaryDirectory(dir=root,prefix="qrypt-grouped-") as temp:
                try:
                    driver.ingest=write if tag=="individual" else batch
                    evidence=run(factory,rows,0,Path(temp),require_cipher=True)
                    reports.append(dict(mode=tag,**evidence))
                finally:
                    driver.ingest=original
    assert len({(r["exact_provenance_links"],str(r["counts_by_kind"]),r["cipher_version"]) for r in reports})==1
    by={tag:statistics.median([r["ingest_wall_s"] for r in reports if r["mode"]==tag]) for tag in ("individual","batch")}
    return dict(rows=rows,loads="identical shuffled-order pair; SQLCipher FULL, memory/security unchanged",median_wall_s=by,runs=reports)
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--records",type=int,choices=[10000,100000],default=100000)
    p.add_argument("--tmp-root",type=Path,required=True)
    a=p.parse_args();print(json.dumps(compare(a.records,a.tmp_root),indent=2,sort_keys=True))
