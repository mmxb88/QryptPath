"""Review-ready R2 supplement. Never publishes or approves binaries."""
import hashlib,json,re,sys,zipfile
from pathlib import Path
from assemble_security_r1_notice_candidate import collect,require,sha

SUPPLEMENT={
"Tcl-9.0.4.0-vendored-zlib-LICENSE.txt":"b7a69d058e616651eae27b3f90c0b7fd36c099b2",
"Tcl-9.0.4.0-vendored-libtommath-LICENSE.txt":"b23b3c8672b1937923c7f800b5f1d0ddd1c6cc28",
"ATTRIBUTION-SECURITY-R1.txt":"a791b9dfc7a82b3c9f3801ff3ec732da93061954",
}
def git_blob(raw):
    return hashlib.sha1(("blob "+str(len(raw))+"\0").encode("ascii")+raw).hexdigest()

def supplement(notices,folder):
    require(len(notices)==113,"R1 notice count")
    folder=Path(folder)
    result=dict(notices)
    for name,h in SUPPLEMENT.items():
        raw=(folder/name).read_bytes()
        require(git_blob(raw)==h,"supplement source blob mismatch: "+name)
        if name.startswith("ATTRIBUTION"):
            index=raw
        else:
            result["supplemental/"+name]=raw
    require(len(result)==115,"R2 notice count")
    refs=[line.strip() for line in index.decode("utf-8").splitlines()
          if re.match(r"^  (repository|supplemental|wheels|rust|openssl)/",line)]
    for name in refs:
        require(any(k.startswith(name) for k in result) if name.endswith("/") else name in result,
                "broken attribution reference: "+name)
    return result,index,refs

def review(security,rust,folder,output):
    notices,prior,lock=collect(security,rust)
    notices,index,refs=supplement(notices,folder)
    report=dict(schema="qryptpath-notice-r2-review-1",source=prior["source"],
        runtime_files=len(prior["retained"]),notices=115,index_references=refs,
        attribution_sha256=sha(index),license_review_complete=False,
        redistribution_authorized=False,expected_candidate_files=167,
        files=[dict(path=n,size=len(v),sha256=sha(v)) for n,v in sorted(notices.items())])
    output=Path(output)
    output.mkdir(exist_ok=False)
    archive=output/"QryptPath-Security-R2-notices.zip"
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED) as z:
        for name,raw in sorted(notices.items()):z.writestr("THIRD-PARTY-NOTICES/"+name,raw)
        z.writestr("THIRD-PARTY-NOTICES/ATTRIBUTION.txt",index)
        z.writestr("REVIEW.json",json.dumps(report,indent=2,sort_keys=True)+"\n")
    with zipfile.ZipFile(archive) as z:
        require(len(z.infolist())==117,"review archive count")
        for name,raw in notices.items():require(z.read("THIRD-PARTY-NOTICES/"+name)==raw,"notice roundtrip mismatch")
        require(z.read("THIRD-PARTY-NOTICES/ATTRIBUTION.txt")==index,"index mismatch")
    report["review_archive_sha256"]=sha(archive.read_bytes())
    (output/"review.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print("NOTICE_R2_REVIEW_OK notices=115 index_refs="+str(len(refs))+" runtime_files=48 expected_candidate_files=167 redistribution_authorized=false")
if __name__=="__main__":review(*sys.argv[1:])
