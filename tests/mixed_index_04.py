"""Deterministic diverse synthetic observations through native QryptPath index public APIs."""
import argparse
from collections import Counter
from hashlib import sha256
import importlib
import json
import math
from pathlib import Path
import platform
import resource
import sqlite3
import statistics
import tempfile
import threading
import time

from qryptpath.offline_observation_register import encode
from qryptpath.offline_tls_acquisition import TLSAcquisition
from qryptpath.quality_index_03 import QualityIndex
from qryptpath.ssh_evidence_v1 import METHODS, VERSION
from qryptpath.tls_session_comparison_06 import content_digest

TENANT="lab-pq04"
STAMP="2026-12-13T20:00:00Z"
OLD="2026-12-10T20:00:00Z"
RSA="1.2.840.113549.1.1.1"
ECDSA="1.2.840.10045.2.1"
RSA_SIG="1.2.840.113549.1.1.11"
ECDSA_SIG="1.2.840.10045.4.3.2"
LIBS=("libssl.so.3","libcrypto.so.3","libgnutls.so.30","libgcrypt.so.20",
      "libsodium.so.23","libnettle.so.8","libhogweed.so.6","libnss3.so")
DEB=("openssl","libssl3t64","gnutls-bin","libgnutls30t64","libgcrypt20","libsodium23",
     "libnettle8","libhogweed6","libnss3","openssh-client")
RPM=("openssl","openssl-libs","gnutls","libgcrypt","libsodium","nettle","nss",
     "nss-softokn","openssh-clients","krb5-libs")
EXPECTED={"certificate":300,"pki":240,"ssh-key":200,"mapping":160,"component":60,
          "tls":32,"tls-lab-report":2,"ssh-import":6}
assert sum(EXPECTED.values())==1000

def fp(group, item):
    return sha256(f"synthetic-qryptpath-quality04-{group}-{item}".encode()).hexdigest()

def origin(group):
    return f"fleet-{group%4}",f"host-{group%137:03d}"

def tls(group,item):
    host=f"endpoint-{group}-{item}.invalid"
    group_name="X25519" if item%3==0 else "X25519MLKEM768" if item%3==1 else "not-observed"
    class_={"X25519":"classical-group-observed","X25519MLKEM768":"hybrid-pqc-group-observed",
            "not-observed":"unknown"}[group_name]
    return dict(schema="qryptpath-msp-tls-observation-1",host=host,port=443,observed_at=OLD if item%5==0 else STAMP,
                protocol="TLSv1.3",cipher_suite="TLS_AES_256_GCM_SHA384",certificate_sha256=fp(group,item),
                trust_profile="runtime-default-trust",certificate_hostname_verified=True,handshake_completed=True,
                cipher_classification="symmetric-policy-review",negotiated_key_exchange=group_name,
                server_handshake_signature="not-observed",key_exchange_classification=class_,
                certificate_signature_algorithm="not-observed",pqc_status="unknown",migration_authorized=False,
                coverage="one-successful-handshake-only",limitations="Synthetic imported record; no network was contacted.")

def capture(group,item):
    # Structurally valid synthetic captured report, not a handshake or attestation.
    d=dict(schema="qryptpath-tls-loopback-evidence-04",tenant=TENANT,asset=f"gateway-{group}-{item}",context="synthetic",
           source="same-connection-openssl-handshake",protocol="TLSv1.3",capture_id=fp(group,item)[:32],
           endpoint={"host":"127.0.0.1","port":14443+item},observed_at=STAMP,group_id=4588,
           group="X25519MLKEM768",group_classification="hybrid-pqc-group-observed",
           handshake_signature="ecdsa_secp256r1_sha256",handshake_signature_id=1027,
           handshake_signature_classification="classical-signature-observed",leaf_certificate_signature_oid=ECDSA_SIG,
           leaf_sha256=fp(group,item))
    return d|dict(capture_sha256=content_digest(d))

def ingest(index, group, overlap=False):
    fleet,machine=origin(group)
    def source(x):
        return index.add_source(fleet,machine,encode(x),tenant=TENANT,authorized=True)
    cert=dict(schema="qryptpath-public-certificates-1",total=300,rows=[
        dict(sha256=fp(group,i),public_key_oid=RSA if i%2==0 else ECDSA,
             signature_oid=RSA_SIG if i%2==0 else ECDSA_SIG) for i in range(300)])
    n=source(cert)
    if overlap:
        assert source(cert)==0
        distinct=encode(cert)+b"\n"
        assert index.add_source(fleet,machine,distinct,tenant=TENANT,authorized=True)==0
    # Two contradictions per group: key OID for cert 0, signature OID for the same cert's TLS capture.
    n+=source(dict(schema="qryptpath-windows-pki-1",location="LocalMachine",store="Root",total=240,rows=[
        dict(sha256=fp(group,i),public_key_oid=RSA if i%2==0 and i!=0 else ECDSA,
             signature_oid=RSA_SIG if i%2==0 else ECDSA_SIG,key_bits=2048 if i%2==0 and i!=0 else 256,
             not_before="2025-12-13T20:00:00Z",not_after="2027-12-13T20:00:00Z",ca_declared=bool(i%2),
             key_usage_mask=128) for i in range(240)]))
    n+=source(dict(schema="qryptpath-ssh-public-keys-1",total=200,rows=[
        dict(sha256=fp(group,i+300),key_type="ssh-ed25519",algorithm="ED25519",bits=256)
        for i in range(200)]))
    for app in range(20):
        n+=source(dict(schema="qryptpath-process-crypto-mappings-1",application=f"app-{group}-{app}",
                       total=8,rows=[dict(library=x,deleted=False) for x in LIBS]))
    pkgs=[]
    for source_name,names in (("debian-dpkg",DEB),("rpm-query",RPM)):
        for name in names:
            for arch in ("amd64","arm64","i386") if source_name=="debian-dpkg" else ("x86_64","aarch64","i686"):
                version=(f"3.{group}.0-1" if source_name=="debian-dpkg" else f"0:3.{group}.0-1.fc43")
                pkgs.append(dict(source=source_name,name=name,version=version,architecture=arch))
    n+=source(dict(schema="qryptpath-crypto-components-1",total=60,rows=pkgs))
    endpoints=[]
    for i in range(32):
        observation=tls(group,i)
        model=TLSAcquisition(lambda *a,**kw:observation)
        model.collect(observation["host"],443,authorized=True)
        endpoints.append(dict(host=observation["host"],port=443,status="observed",observation=observation,
                              draft=model.draft()))
    n+=source(dict(schema="qryptpath-tls-list-observations-1",requested=32,attempted=32,completed=32,complete=True,
                   rows=endpoints,migration_authorized=False,coverage="explicit-list-only"))
    for i in range(2):
        n+=index.add_tls_capture(fleet,machine,encode(capture(group,i)),as_of=STAMP,authorized=True)
    ssh=[dict(schema=VERSION,tenant=TENANT,asset=f"ssh-{group}-{i}",context="synthetic",collector="offline-fixture",
              source="negotiation",method=METHODS["negotiation"],observed_at=STAMP,
              extract="debug1: kex: algorithm: mlkem768x25519-sha256") for i in range(6)]
    return n+index.add_ssh_batch(fleet,machine,encode(ssh),as_of=STAMP,authorized=True)

def stats(ns):
    ys=sorted(ns)
    return dict(n=len(ns),median_ms=round(statistics.median(ys),6),p95_ms=round(ys[math.ceil(len(ys)*.95)-1],6))

def concurrency(factory,path,seconds):
    if seconds<=0:return {"performed":False}
    start=time.monotonic()
    writer_ms=[];reader_ms=[];failures=[]
    stop=threading.Event()
    alive=threading.Barrier(2,timeout=15)
    def reader():
        try:
            with factory(path,TENANT,authorized=True) as index:
                alive.wait()
                while not stop.is_set():
                    t=time.perf_counter()
                    result=index.related_certificate(fp(0,0))
                    assert len(result)==4
                    reader_ms.append((time.perf_counter()-t)*1000)
                    stop.wait(.04)
        except Exception as exc:
            failures.append(repr(exc));stop.set()
    thread=threading.Thread(target=reader)
    thread.start()
    try:
        with factory(path,TENANT,authorized=True) as index:
            alive.wait()
            i=0
            while not stop.is_set() and time.monotonic()-start<seconds:
                source=encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[
                    dict(sha256=fp(-1,i),public_key_oid=RSA,signature_oid=RSA_SIG)]))
                t=time.perf_counter()
                assert index.add_source("concurrent","writer",source,tenant=TENANT,authorized=True)==1
                writer_ms.append((time.perf_counter()-t)*1000)
                i+=1
                stop.wait(.12)
    finally:
        stop.set()
        thread.join(timeout=10)
    assert not thread.is_alive() and not failures and reader_ms and writer_ms,failures
    return dict(performed=True,seconds_elapsed=time.monotonic()-start,
                committed_writes=len(writer_ms),reader=stats(reader_ms),writer=stats(writer_ms))

def run(factory,n,seconds,tmp,require_cipher=False):
    path=tmp/"mixed.db"
    groups=n//1000
    samples=[]
    wall=time.perf_counter()
    cpu=time.process_time()
    with factory(path,TENANT,create=True,authorized=True) as index:
        sqlite=index.db.execute("SELECT sqlite_version()").fetchone()[0]
        cipher=index.db.execute("PRAGMA cipher_version").fetchone()
        cipher_version=cipher[0] if cipher else None
        if require_cipher and not cipher_version:
            raise RuntimeError("SQLCipher run refused: supplied factory did not expose an active cipher build")
        accepted=0
        for group in range(groups):
            t=time.perf_counter()
            assert ingest(index,group,overlap=(group%20==0))==1000,group
            accepted+=1000
            samples.append((time.perf_counter()-t)*1000)
        assert accepted==n
        counts=index.counts()
        assert counts["observation"]==n
        assert counts["provenance"]==n+300*math.ceil(groups/20)
        kinds=dict(index.db.execute("SELECT kind,count(*) FROM observation GROUP BY kind"))
        assert kinds=={k:v*groups for k,v in EXPECTED.items()},kinds
        samples_cpu=time.process_time()-cpu
        samples_wall=time.perf_counter()-wall
        wal=Path(str(path)+"-wal")
        sizes=dict(db=path.stat().st_size,wal=wal.stat().st_size if wal.exists() else 0)
        index.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        compact_db=path.stat().st_size
    measures={k:[] for k in ("linked_certificate","decision","mapped_applications","ssh_claim")}
    distinct_origins=set()
    with factory(path,TENANT,authorized=True) as index:
        assert index.counts()==counts
        for j in range(30):
            i=(j*97)%groups
            f=fp(i,0)
            t=time.perf_counter()
            links=index.related_certificate(f)
            measures["linked_certificate"].append((time.perf_counter()-t)*1000)
            assert {row["kind"] for row in links}=={"certificate","pki","tls","tls-lab-report"}
            distinct_origins.update((r["fleet"],r["machine"]) for r in links)
            t=time.perf_counter()
            decisions=index.certificate_decisions(f,as_of=STAMP)["decisions"]
            measures["decision"].append((time.perf_counter()-t)*1000)
            assert {row["state"] for row in decisions}=={"conflict","stale","partial","verify"}
            t=time.perf_counter()
            mappings=index.shared_library_name("libssl.so.3",limit=50)
            measures["mapped_applications"].append((time.perf_counter()-t)*1000)
            assert all(m["kind"]=="mapping" for m in mappings)
            t=time.perf_counter()
            imported=index.find("ssh-import",f"ssh-{i}-0")
            measures["ssh_claim"].append((time.perf_counter()-t)*1000)
            assert imported[0]["detail"]["provenance"]=="caller-supplied-unverified"
        records=index.related_certificate(fp(0,0))
        cert_record=next(r for r in records if r["kind"]=="certificate")
        assert len(cert_record["sources"])==2
        for digest in cert_record["sources"]:
            assert sha256(index.source_bytes(digest,authorized=True)).hexdigest()==digest
    concurrent=concurrency(factory,path,seconds)
    with factory(path,TENANT,authorized=True) as index:
        assert index.counts()["observation"]==n+concurrent.get("committed_writes",0)
        assert index.db.execute("PRAGMA quick_check").fetchone()==("ok",)
    return dict(sqlite=sqlite,cipher_version=cipher_version,python=platform.python_version(),platform=platform.system(),
                records=n,scope="synthetic product schemas, no service/process/package acquisition",
                counts_by_kind=kinds,verified_relational_queries={k:stats(v) for k,v in measures.items()},
                unique_fleet_machine_count=len({origin(i) for i in range(groups)}),
                exact_provenance_links=counts["provenance"],ingest_wall_s=samples_wall,ingest_cpu_s=samples_cpu,
                ingest_group_statistics=stats(samples),storage_bytes_before_checkpoint=sizes,
                database_bytes_after_checkpoint=compact_db,integrity="ok",controlled_concurrency=concurrent,
                query_samples_distinct_fleet_machines=len(distinct_origins),
                peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--records",type=int,choices=(1000,10000,100000,1000000),default=100000)
    p.add_argument("--backend",choices=("sqlite","cipher"),default="sqlite")
    p.add_argument("--factory",help="module:function(path,tenant,*,create=False,authorized=True)")
    p.add_argument("--seconds",type=int,default=0,choices=range(0,121))
    p.add_argument("--temp-root",type=Path,default=Path(__file__).resolve().parent)
    args=p.parse_args()
    if args.backend=="cipher":
        if not args.factory:raise SystemExit("encrypted tests require an explicit factory: no fallback")
        mod,fn=args.factory.split(":",maxsplit=1)
        factory=getattr(importlib.import_module(mod),fn)
    else:
        if args.factory:raise SystemExit("plaintext uses the exact QualityIndex baseline")
        factory=QualityIndex
    with tempfile.TemporaryDirectory(prefix="pq04-mixed-",dir=args.temp_root) as td:
        out=run(factory,args.records,args.seconds,Path(td),require_cipher=args.backend=="cipher")
        out["requested_backend"]=args.backend
        print(json.dumps(out,indent=2,sort_keys=True))

if __name__=="__main__":
    main()
