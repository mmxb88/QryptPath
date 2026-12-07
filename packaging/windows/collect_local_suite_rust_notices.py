"""Collect notice candidates for the exact locked Rust components without executing code."""
import concurrent.futures
import hashlib
import io
import json
import re
import tarfile
import tomllib
import urllib.request
from pathlib import Path
import sys

MAX_ARCHIVE=32*1024*1024
MAX_NOTICE=2*1024*1024
BASE=Path(__file__).resolve().parent/"local-suite-notice-review"
REGISTRY="registry+https://github.com/rust-lang/crates.io-index"

def load_lock(path):
    return {(p["name"],p["version"]):p for p in tomllib.loads(path.read_text(encoding="utf-8"))["package"]}

def collect(job):
    (name,version),row,destination=job
    if not re.fullmatch(r"[a-zA-Z0-9_-]+",name) or not re.fullmatch(r"[0-9.]+",version):
        raise ValueError("unsafe crate identity")
    url=f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    with urllib.request.urlopen(url,timeout=30) as response:
        if response.geturl()!=url:raise ValueError("unexpected crate redirect")
        raw=response.read(MAX_ARCHIVE+1)
    if len(raw)>MAX_ARCHIVE or hashlib.sha256(raw).hexdigest()!=row["checksum"]:
        raise ValueError("crate digest mismatch: "+name)
    folder=destination/(name+"-"+version);folder.mkdir()
    notices=[]
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as archive:
        count=0
        for m in archive:
            count+=1
            if count>20000:raise ValueError("crate entry limit")
            parts=m.name.split("/")
            if not parts or parts[0]!=name+"-"+version or ".." in parts:
                raise ValueError("crate member refused")
            last=parts[-1].lower()
            if not m.isfile() or not (last.startswith(("license","copying","copyright","notice","unlicense")) or "licenses" in [p.lower() for p in parts]):
                continue
            if m.size>MAX_NOTICE or len(notices)>=128:raise ValueError("notice capacity")
            stream=archive.extractfile(m)
            if stream is None:raise ValueError("notice stream unavailable")
            with stream:body=stream.read(MAX_NOTICE+1)
            if len(body)!=m.size:raise ValueError("notice size mismatch")
            dst=folder/("notice-"+str(len(notices)+1)+".txt")
            with dst.open("xb") as f:f.write(body)
            notices.append(dict(member=m.name,file=dst.relative_to(destination).as_posix(),
                                bytes=len(body),sha256=hashlib.sha256(body).hexdigest()))
    return dict(name=name,version=version,archive_sha256=row["checksum"],notices=notices)

def main(sbom_dir,out):
    out=Path(out);out.mkdir(exist_ok=False)
    d=json.loads((Path(sbom_dir)/"component-review.json").read_text(encoding="utf-8"))
    if d["wheel_sha256"]!="4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854":
        raise ValueError("unexpected wheel")
    sbom=d["reports"][0]
    if sbom["sha256"]!="07209067e21905b499e4767ae9b5b4e8088dcca66839f41803a02fa5c6f8f079":
        raise ValueError("unexpected Rust SBOM")
    tag=load_lock(BASE/"cryptography-51.0.1-tag-Cargo.lock")
    source=load_lock(BASE/"cryptography-51.0.1-Cargo.lock")
    registry={key:p for key,p in tag.items() if p.get("source")==REGISTRY}
    registry2={key:p for key,p in source.items() if p.get("source")==REGISTRY}
    if len(registry)!=33 or {k:v["checksum"] for k,v in registry.items()}!={k:v["checksum"] for k,v in registry2.items()}:
        raise ValueError("registry locks disagree")
    components={(c["name"],c["version"]):c for c in sbom["components"]}
    if len(components)!=40 or not set(registry)<=set(components) or not set(components)<=set(tag):
        raise ValueError("SBOM coverage mismatch")
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        rows=list(pool.map(collect,[(key,row,out) for key,row in sorted(registry.items())]))
    for r in rows:
        r["declared_licenses"]=components[(r["name"],r["version"])]["licenses"]
    openssl=(BASE/"OpenSSL-4.1.1-LICENSE.txt").read_bytes()
    (out/"OpenSSL-4.1.1-LICENSE.txt").write_bytes(openssl)
    result=dict(schema="qryptpath-rust-notice-candidates-1",registry_components=rows,
        local_components=[components[k] for k in sorted(set(components)-set(registry))],
        missing_notice_candidates=[r["name"]+"@"+r["version"] for r in rows if not r["notices"]],
        openssl_license_sha256=hashlib.sha256(openssl).hexdigest(),
        upstream_lock_internal_versions_differ=True,
        license_review_complete=False,redistribution_authorized=False)
    (out/"rust-notice-review.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print("RUST_NOTICE_REVIEW_OK crates="+str(len(rows))+" notices="+str(sum(len(r["notices"]) for r in rows))+" missing="+str(len(result["missing_notice_candidates"]))+" redistribution_authorized=false")
if __name__=="__main__":main(*sys.argv[1:])
