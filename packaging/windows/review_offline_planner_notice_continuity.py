"""Review standalone notices against exact qualified portable evidence (nonbinary only)."""
import hashlib,json,sys,zipfile
from pathlib import Path
from assemble_security_r1_notice_candidate import collect,read_zip,doc,require,sha,RUST_SHA
from prepare_security_r2_notice_review import SUPPLEMENT,git_blob

SOURCE="d37a3fd0bfb44263703f0fcdd175b00aabf9c5ef"
CURRENT_SHA="b8de5eef541629be3f067b351e0bf22c12933ed566921ae1e99be7d423ed32fd"

def review(current,security,rust,folder,output):
    historical,prior,_=collect(security,rust)
    with read_zip(current,CURRENT_SHA) as z,read_zip(rust,RUST_SHA) as b:
        runtime=doc(z,"runtime.json")
        portable=doc(z,"portable-runtime.json")
        report=doc(z,"distribution-review/redistribution-review.json")
        require(runtime["source_commit"]==portable["source"]==report["source"]==SOURCE,"source mismatch")
        require(runtime["native_window"] is True and all(x["redistribution_authorized"] is False for x in (runtime,portable,report)),"review scope")
        require(portable["source_receipt_sha256"]==report["system_runtime_sha256"]==sha(z.read("runtime.json")),"receipt mismatch")
        original={r["path"]:dict(size=r["bytes"],sha256=r["sha256"]) for r in runtime["files"]}
        retained=portable["retained"];omitted=portable["omitted"]
        require(len(original)==83 and len(retained)==38 and len(omitted)==45 and not set(retained)&set(omitted),"file count")
        require(original==report["retained_files"]==dict(retained,**omitted),"runtime inventory mismatch")
        require(portable["diagnostic"]==doc(z,"diagnostic.json")==doc(z,"portable-diagnostic.json"),"diagnostic parity")
        key="_internal/cryptography/hazmat/bindings/_rust.pyd"
        require(retained[key]==prior["retained"][key],"Rust native bytes changed")
        sbom=doc(b,"sbom-evidence/component-review.json")
        require(sbom["wheel_sha256"]==report["wheels"]["cryptography"]["sha256"],"Rust wheel mismatch")
        native=[r for r in report["native"] if r["path"] in retained]
        require(len(native)==24,"native count")
        for r in native:
            require(retained[r["path"]]==dict(size=r["size"],sha256=r["sha256"]),"native receipt mismatch")
            if r["path"]!="QryptPath.exe":
                require(r["path"] in prior["retained"] and retained[r["path"]]==prior["retained"][r["path"]],"native continuity failed")
        notices={k:v for k,v in historical.items() if k.startswith(("rust/","openssl/"))}
        require(len(notices)==65,"Rust/OpenSSL notice coverage")
        prefix="distribution-review/notice-candidates/"
        def add(n,r):
            require(n not in notices,"duplicate notice")
            data=z.read(prefix+r["file"])
            require(len(data)==r["bytes"] and sha(data)==r["sha256"],"notice digest")
            notices[n]=data
        for name,w in report["wheels"].items():
            for r in w["notices"]:add("wheels/"+name+"/"+r["file"],r)
        for r in report["repository_notice_candidates"]:
            add("repository/"+r["file"],r)
        for name,h in SUPPLEMENT.items():
            if not name.startswith("Tcl-"):continue
            raw=(Path(folder)/name).read_bytes()
            require(git_blob(raw)==h,"Tcl supplement mismatch")
            notices["supplemental/"+name]=raw
        require(len(notices)==114,"notice candidate count")
        result=dict(schema="qryptpath-standalone-notice-continuity-1",source=SOURCE,
                    evidence_sha256=CURRENT_SHA,rust_evidence_sha256=RUST_SHA,
                    retained_files=38,native_files=24,unchanged_native_files=23,
                    cryptography_native_sha256=retained[key]["sha256"],
                    cryptography_wheel_sha256=sbom["wheel_sha256"],notice_count=len(notices),
                    license_review_complete=False,redistribution_authorized=False,
                    limitations=["Historical and build-only notices are candidates; some do not apply to the standalone runtime.",
                                 "Byte continuity and notice hashes do not establish legal sufficiency.",
                                 "Independent Windows compatibility and unsigned executable review remain required."],
                    files=[dict(path=n,bytes=len(raw),sha256=sha(raw)) for n,raw in sorted(notices.items())])
    out=Path(output);out.mkdir(exist_ok=False)
    with zipfile.ZipFile(out/"standalone-notice-review.zip","x",compression=zipfile.ZIP_DEFLATED) as z:
        for n,raw in sorted(notices.items()):z.writestr("NOTICE-CANDIDATES/"+n,raw)
        z.writestr("REVIEW.json",json.dumps(result,sort_keys=True,indent=2)+"\n")
    (out/"review.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print("STANDALONE_NOTICE_CONTINUITY_OK notices=114 native_unchanged=23 redistribution_authorized=false")

if __name__=="__main__":review(*sys.argv[1:])
