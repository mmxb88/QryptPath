"""ZIP roundtrip of the notice-bearing laboratory candidate, no binary upload."""
import hashlib,json,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath
from derive_local_suite_runtime import inventory,restricted_environment

def require(ok,msg):
    if not ok:raise ValueError(msg)
def main(package,receipt,out,smoke):
    package=Path(package).absolute()
    receipt=Path(receipt).absolute()
    out=Path(out).absolute()
    smoke=Path(smoke).absolute()
    report=json.loads(receipt.read_text(encoding="utf-8"))
    expected=report["retained"]
    require(report["redistribution_authorized"] is False and report["notices"]==115 and len(expected)==167 and inventory(package)==expected,"assembled package mismatch")
    require(report["schema"]=="qryptpath-notice-assembly-evidence-2" and report["license_review_complete"] is False,"R2 review scope")
    require(expected["THIRD-PARTY-NOTICES/ATTRIBUTION.txt"]["sha256"]==report["attribution_sha256"],"attribution binding")
    out.mkdir(exist_ok=False)
    archive=out/"QryptPath-MSP-Local-Security-R2-notice-candidate.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n in sorted(expected):z.write(package/n,n)
    extracted=out/"extracted";extracted.mkdir()
    with zipfile.ZipFile(archive) as z:
        members=z.infolist()
        require(len(members)==len(expected) and {m.filename for m in members}==set(expected),"ZIP inventory mismatch")
        for m in members:
            n=PurePosixPath(m.filename)
            require(not n.is_absolute() and ".." not in n.parts and ":" not in m.filename and "\\" not in m.filename and not m.is_dir() and m.file_size==expected[m.filename]["size"],"invalid ZIP member")
            p=extracted/n;p.parent.mkdir(parents=True,exist_ok=True)
            with z.open(m) as a,p.open("xb") as b:
                for chunk in iter(lambda:a.read(1024*1024),b""):b.write(chunk)
    require(inventory(extracted)==expected,"ZIP roundtrip mismatch")
    exe=extracted/"QryptPath-MSP-Local.exe"
    env=restricted_environment()
    p=subprocess.run([str(exe),"--synthetic-only","--diagnostics"],cwd=extracted,env=env,capture_output=True,text=True,timeout=90,check=True)
    require(json.loads(p.stdout)==report["diagnostic"],"extracted diagnostic mismatch")
    subprocess.run([sys.executable,"-I","-B",str(smoke),str(exe)],cwd=extracted,env=env,check=True,timeout=90)
    require(inventory(extracted)==expected and inventory(package)==expected,"candidate mutated")
    with archive.open("rb") as f:digest=hashlib.file_digest(f,"sha256").hexdigest()
    result=dict(schema="qryptpath-notice-bearing-zip-2",source=report["source"],files=len(expected),notices=115,
        archive=dict(name=archive.name,bytes=archive.stat().st_size,sha256=digest),
        diagnostic=report["diagnostic"],native_window_smoke=True,notices_included=True,
        assembly_report_sha256=hashlib.sha256(receipt.read_bytes()).hexdigest(),
        license_review_complete=False,redistribution_authorized=False,binaries_uploaded=False)
    (out/"notice-candidate.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print("NOTICE_CANDIDATE_ZIP_OK files=167 notices=115 bytes="+str(archive.stat().st_size)+" sha256="+digest+" redistribution_authorized=false")
if __name__=="__main__":main(*sys.argv[1:])
