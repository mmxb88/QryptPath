"""Assemble the reviewed notice candidates with a qualified Security R1 build.
Lab candidate only: no approval, installation or binary upload.
"""
import hashlib,json,os,stat,sys,zipfile,shutil
from pathlib import Path,PurePosixPath
SOURCE="c78f3c0aaa89136de55a70b22ec264bbe13de1af"
SECURITY_SHA="921370dfa409bb62033383e44db99b19890a902645da9a0c4627bd0123ab92f2"
RUST_SHA="e844f0a6ef5b51cf1633d7ba0c8f789e0cd79649e253096aad9a02319a2e0984"
GENERATED={"QryptPath-MSP-Local.exe","_internal/base_library.zip"}

def require(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def read_zip(p,digest):
    p=Path(p)
    require(p.stat().st_size<=16*1024*1024 and sha(p.read_bytes())==digest,"evidence ZIP digest mismatch")
    z=zipfile.ZipFile(p)
    entries=z.infolist()
    require(len(entries)==len({m.filename for m in entries}) and len(entries)<=200,"evidence inventory")
    for m in entries:
        n=PurePosixPath(m.filename)
        require(not n.is_absolute() and ".." not in n.parts and ":" not in m.filename and "\\" not in m.filename and not m.is_dir() and m.file_size<=8*1024*1024,"evidence entry refused")
    require(sum(m.file_size for m in entries)<=16*1024*1024,"evidence capacity")
    return z
def doc(z,n):return json.loads(z.read(n))
def safe_name(n):
    p=PurePosixPath(n)
    require(n and not p.is_absolute() and ".." not in p.parts and "\\" not in n and ":" not in n,"unsafe notice path")
    return p
def collect(security,rust):
    with read_zip(security,SECURITY_SHA) as a,read_zip(rust,RUST_SHA) as b:
        review=doc(a,"distribution-review/redistribution-review.json")
        prior=doc(a,"system-runtime.json")
        require(review["source"]==prior["source"]==SOURCE and review["retained_files"]==prior["retained"],"source binding")
        require(review["system_runtime_sha256"]==sha(a.read("system-runtime.json")) and review["requirements_sha256"]==sha(a.read("requirements-locked.txt")),"report binding")
        entries={}
        def add(z,source,name,record):
            safe_name(name)
            require(name not in entries,"duplicate notice")
            raw=z.read(source)
            require(len(raw)==record["bytes"] and sha(raw)==record["sha256"],"notice mismatch")
            entries[name]=raw
        prefix="distribution-review/notice-candidates/"
        for name,w in review["wheels"].items():
            for r in w["notices"]:add(a,prefix+r["file"],"wheels/"+name+"/"+r["file"],r)
        for r in review["repository_notice_candidates"]:add(a,prefix+r["file"],"repository/"+r["file"],r)
        rust_review=doc(b,"rust-notice-evidence/rust-notice-review.json")
        require(len(rust_review["registry_components"])==33 and not rust_review["missing_notice_candidates"],"Rust coverage")
        for c in rust_review["registry_components"]:
            for r in c["notices"]:add(b,"rust-notice-evidence/"+r["file"],"rust/"+r["file"],r)
        raw=b.read("rust-notice-evidence/OpenSSL-4.1.1-LICENSE.txt")
        require(sha(raw)==rust_review["openssl_license_sha256"],"OpenSSL notice mismatch")
        entries["openssl/OpenSSL-4.1.1-LICENSE.txt"]=raw
        require(len(entries)==113,"notice coverage")
        sbom=doc(b,"sbom-evidence/component-review.json")
        require(sbom["wheel_sha256"]==review["wheels"]["cryptography"]["sha256"],"wheel binding")
        for r in sbom["reports"]:
            require(sha(b.read("sbom-evidence/"+r["name"]))==r["sha256"],"SBOM binding")
        return entries,prior,a.read("requirements-locked.txt")

def assemble(package,runtime,lock,security,rust,destination,report):
    # Import the established inventory routine from the exact qualified source.
    from derive_local_suite_runtime import inventory
    package=Path(package).absolute()
    destination=Path(destination).absolute()
    report=Path(report).absolute()
    runtime=Path(runtime)
    new=json.loads(runtime.read_text(encoding="utf-8"))
    notices,prior,old_lock=collect(security,rust)
    require(Path(lock).read_bytes()==old_lock,"release lock changed")
    require(new["source"]==SOURCE and new["redistribution_authorized"] is False and new["diagnostic"]==prior["diagnostic"],"candidate scope")
    current=inventory(package)
    require(current==new["retained"] and set(current)==set(prior["retained"]) and len(current)==48,"candidate inventory")
    changed={n for n in current if current[n]!=prior["retained"][n]}
    require(changed<=GENERATED,"reviewed runtime files changed")
    require(not destination.exists() and destination!=package and package not in destination.parents and destination not in package.parents,"separate new destination required")
    require(report!=destination and destination not in report.parents and package not in report.parents,"separate report required")
    shutil.copytree(package,destination)
    require(inventory(destination)==current,"candidate copy mismatch")
    for name,raw in notices.items():
        path=destination/"THIRD-PARTY-NOTICES"/safe_name(name)
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open("xb") as f:f.write(raw)
    with (destination/"LICENSE").open("xb") as f:f.write(notices["repository/repo-LICENSE"])
    text=("QryptPath MSP Local Security R1 — synthetic evaluation candidate\n"
          "Not approved for redistribution or production. Unsigned.\n"
          "Windows x64, compatible Microsoft Visual C++ v14 x64 system runtime required.\n"
          "Keep _internal beside the executable. Use only fictional data, a trusted operator, private ACLs and exclusive access.\n"
          "Run QryptPath-MSP-Local.exe --synthetic-only --diagnostics before opening with --synthetic-only.\n"
          "The THIRD-PARTY-NOTICES directory is a technical review collection, not a final legal clearance.\n"
          "Source: https://github.com/mmxb88/QryptPath/tree/"+SOURCE+"\n")
    with (destination/"PREVIEW-README.txt").open("x",encoding="utf-8") as f:f.write(text)
    manifest=dict(schema="qryptpath-notice-assembly-1",source=SOURCE,
        security_evidence_sha256=SECURITY_SHA,rust_evidence_sha256=RUST_SHA,
        notices=[dict(path=n,bytes=len(raw),sha256=sha(raw)) for n,raw in sorted(notices.items())],
        generated_differences=sorted(changed),license_review_complete=False,redistribution_authorized=False)
    with (destination/"THIRD-PARTY-NOTICES"/"NOTICE-MANIFEST.json").open("x",encoding="utf-8") as f:json.dump(manifest,f,sort_keys=True,indent=2)
    rows=inventory(destination)
    require(len(rows)==48+113+3 and all(rows[n]==r for n,r in current.items()),"assembled file coverage")
    require(inventory(package)==current,"original package changed")
    for n,raw in notices.items():
        require(rows["THIRD-PARTY-NOTICES/"+n]==dict(size=len(raw),sha256=sha(raw)),"assembled notice mismatch")
    result=dict(schema="qryptpath-notice-assembly-evidence-1",source=SOURCE,
       diagnostic=new["diagnostic"],retained=rows,notices=113,original_files=48,
       generated_differences=sorted(changed),license_review_complete=False,redistribution_authorized=False)
    with report.open("x",encoding="utf-8") as f:json.dump(result,f,sort_keys=True,indent=2)
    print("NOTICE_ASSEMBLY_OK files="+str(len(rows))+" notices=113 unchanged_runtime="+str(48-len(changed))+" redistribution_authorized=false")

if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="--check-evidence":
        n,_,_=collect(*sys.argv[2:])
        print("NOTICE_INPUTS_OK notices="+str(len(n)))
    elif len(sys.argv)==8:assemble(*sys.argv[1:])
    else:raise SystemExit("provide --check-evidence SECURITY_ZIP RUST_ZIP or seven assembly paths")
