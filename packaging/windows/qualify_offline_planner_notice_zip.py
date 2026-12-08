"""Assemble and exercise the exact standalone notice-bearing portable lab ZIP.

No binary upload or redistribution clearance. Only nonbinary receipts retained.
"""
import hashlib,json,os,shutil,subprocess,sys,zipfile
from pathlib import Path,PurePosixPath
from derive_local_suite_runtime import inventory,restricted_environment
from assemble_security_r1_notice_candidate import require,sha,safe_name
from review_offline_planner_notice_continuity import review

def main(package,receipt,distribution,current,security,rust,folder,output):
    package=Path(package).resolve();receipt=Path(receipt);distribution=Path(distribution);out=Path(output).absolute()
    require(package not in out.parents and out not in package.parents and package!=out,"separate output required")
    p=json.loads(receipt.read_bytes());d=json.loads(distribution.read_bytes())
    expected=p["retained"]
    require(p["redistribution_authorized"] is False and d["redistribution_authorized"] is False and p["source"]==d["source"],"scope mismatch")
    require(len(expected)==38 and len(p["omitted"])==45 and inventory(package)==expected,"portable package mismatch")
    out.mkdir(exist_ok=False)
    review(current,security,rust,folder,out/"historical-review")
    historical=json.loads((out/"historical-review/review.json").read_bytes())
    require(historical["notice_count"]==114 and historical["redistribution_authorized"] is False,"notice review mismatch")
    # Rebind current build to the exact historical retained native bytes.
    with zipfile.ZipFile(current) as z:
        prior=json.loads(z.read("portable-runtime.json"))
        old=json.loads(z.read("distribution-review/redistribution-review.json"))
    require(set(expected)==set(prior["retained"]),"runtime set changed")
    for n,rec in expected.items():
        if n not in ("QryptPath.exe","_internal/base_library.zip"):
            require(rec==prior["retained"][n],"runtime changed: "+n)
    require(p["diagnostic"]==prior["diagnostic"],"diagnostic changed")
    require({n:(w["sha256"],w["version"],w["notices"]) for n,w in d["wheels"].items()}=={n:(w["sha256"],w["version"],w["notices"]) for n,w in old["wheels"].items()},"wheel notices changed")
    require(d["repository_notice_candidates"]==old["repository_notice_candidates"],"repository notices changed")
    stage=out/"candidate";shutil.copytree(package,stage)
    require(inventory(stage)==expected,"copy mismatch")
    notices={}
    with zipfile.ZipFile(out/"historical-review/standalone-notice-review.zip") as z:
        for rec in historical["files"]:
            name=rec["path"];safe_name(name)
            raw=z.read("NOTICE-CANDIDATES/"+name)
            require(len(raw)==rec["bytes"] and sha(raw)==rec["sha256"] and name not in notices,"notice mismatch")
            notices[name]=raw
    for name,raw in notices.items():
        dest=stage/"THIRD-PARTY-NOTICES"/safe_name(name);dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open("xb") as f:f.write(raw)
    with (stage/"LICENSE").open("xb") as f:f.write(notices["repository/repo-LICENSE"])
    with (stage/"LAB-README.txt").open("x",encoding="utf-8") as f:
        f.write("QryptPath standalone portable — laboratory candidate only. Unsigned. Not approved for production or redistribution. Windows x64 and compatible installed Microsoft Visual C++ v14 x64 runtime required. Keep _internal beside QryptPath.exe. Use only fictional diagnostic data and a private trusted workspace. THIRD-PARTY-NOTICES contains technical notice candidates; applicability and legal sufficiency remain under review. Source: https://github.com/mmxb88/QryptPath/tree/"+p["source"]+"\n")
    with (stage/"THIRD-PARTY-NOTICES/REVIEW.json").open("x",encoding="utf-8") as f:json.dump(historical,f,sort_keys=True,indent=2)
    files=inventory(stage)
    require(len(files)==38+114+3 and all(files[n]==r for n,r in expected.items()),"assembly coverage")
    archive=out/"QryptPath-standalone-portable-LAB.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n in sorted(files):z.write(stage/n,n)
    dest=out/"extracted";dest.mkdir()
    with zipfile.ZipFile(archive) as z:
        entries=z.infolist()
        require(len(entries)==len(files) and {x.filename for x in entries}==set(files),"ZIP inventory")
        for m in entries:
            name=safe_name(m.filename)
            require(not m.is_dir() and m.file_size==files[m.filename]["size"],"ZIP member mismatch")
            target=dest/name;target.parent.mkdir(parents=True,exist_ok=True)
            with z.open(m) as a,target.open("xb") as b:shutil.copyfileobj(a,b)
    require(inventory(dest)==files,"ZIP extraction mismatch")
    diagnostic=out/"extracted-diagnostic.json"
    subprocess.run([str(dest/"QryptPath.exe"),"--synthetic-diagnostic",str(diagnostic)],cwd=dest,env=restricted_environment(),check=True,timeout=120)
    require(json.loads(diagnostic.read_bytes())==p["diagnostic"],"extracted diagnostic mismatch")
    require(inventory(dest)==files and inventory(stage)==files and inventory(package)==expected,"runtime mutation")
    with archive.open("rb") as f:digest=hashlib.file_digest(f,"sha256").hexdigest()
    result=dict(schema="qryptpath-standalone-notice-zip-lab-1",source=p["source"],archive=dict(name=archive.name,bytes=archive.stat().st_size,sha256=digest),files=files,notice_count=114,runtime_files=38,diagnostic=p["diagnostic"],license_review_complete=False,redistribution_authorized=False,binaries_uploaded=False)
    with (out/"zip-receipt.json").open("x",encoding="utf-8") as f:json.dump(result,f,sort_keys=True,indent=2)
    print("OFFLINE_NOTICE_ZIP_OK files="+str(len(files))+" notices=114 bytes="+str(archive.stat().st_size)+" sha256="+digest+" redistribution_authorized=false")
if __name__=="__main__":
    require(os.name=="nt" and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted","hosted Windows lab only")
    main(*sys.argv[1:])
